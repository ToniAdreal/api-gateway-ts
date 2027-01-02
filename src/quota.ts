/**
 * Multi-tenant usage quotas.
 *
 * Rate limiting and quotas answer different questions: the token bucket
 * bounds a key's instantaneous request rate on one route, while a tenant
 * quota bounds the tenant's total admitted requests inside a billing
 * period. Every API key belongs to exactly one tenant; keys created
 * without a tenant land in the built-in `default` tenant, which is
 * unlimited unless the operator configures a quota for it explicitly.
 *
 * Windows are fixed and epoch-aligned: a quota with `windowMs` W covers
 * `[floor(now / W) * W, floor(now / W) * W + W)`, so the reset instant
 * is predictable from the clock alone and a request at exactly the
 * reset instant already belongs to the next window. The clock is the
 * gateway's injectable `now`, so window rolls are tested by advancing
 * time, never by sleeping.
 *
 * Admission is two-phase so billing counts only requests the gateway
 * actually admits toward an upstream: `check()` decides (and records a
 * hard rejection) before the token bucket, and `commit()` counts the
 * request once it has also passed the breaker and the bucket. A
 * schema violation, an open circuit, or a rate-limited attempt never
 * consumes quota; an admitted request counts even if the upstream
 * then answers 5xx, because the upstream work was spent.
 *
 * State is in-process only: multiple gateway instances do not share
 * quota counters, so a multi-instance deployment needs shared storage
 * with the same window arithmetic.
 */

export type QuotaOveragePolicy = "hard" | "soft";

export interface TenantQuotaConfig {
  /**
   * Maximum admitted requests per window. A request that brings usage
   * exactly to the limit is admitted; the next one is over quota.
   * `0` blocks the tenant entirely under the hard policy.
   */
  limit: number;
  /** Fixed, epoch-aligned window length in milliseconds. */
  windowMs: number;
  /**
   * `hard` (default) rejects over-quota requests with
   * `429 QUOTA_EXCEEDED`; `soft` admits them and marks the response
   * with `x-quota-exceeded: true` so billing can meter the overage.
   */
  overage?: QuotaOveragePolicy;
}

export interface TenantConfig {
  /** URL-safe tenant id (`[A-Za-z0-9._-]`), e.g. `"acme"`. */
  id: string;
  label?: string;
  /** Omit for an unlimited tenant (usage is still metered). */
  quota?: TenantQuotaConfig;
}

export interface ResolvedTenantQuota {
  limit: number;
  windowMs: number;
  overage: QuotaOveragePolicy;
}

export interface ResolvedTenant {
  id: string;
  label: string;
  quota: ResolvedTenantQuota | undefined;
}

export interface TenantQuotaSnapshot {
  tenantId: string;
  label: string;
  /** Configured per-window limit, or `null` for an unlimited tenant. */
  limit: number | null;
  /** Admitted requests in the current window (lifetime if unlimited). */
  used: number;
  /** `max(0, limit - used)`, or `null` for an unlimited tenant. */
  remaining: number | null;
  overage: QuotaOveragePolicy | null;
  /** True once admitted usage is past the limit (soft overage). */
  exceeded: boolean;
  windowStartedAt: number | null;
  /** Epoch milliseconds at which the current window rolls. */
  resetAt: number | null;
  /** Hard over-quota rejections since construction (not window-scoped). */
  quotaRejections: number;
}

export interface TenantKeyUsage {
  keyId: string;
  /** Admitted requests by this key in the tenant's current window. */
  used: number;
}

export interface TenantUsage extends TenantQuotaSnapshot {
  keys: TenantKeyUsage[];
}

export interface QuotaCheck {
  allowed: boolean;
  snapshot: TenantQuotaSnapshot;
}

/** Tenant that keys without an explicit tenant belong to. */
export const DEFAULT_TENANT_ID = "default";

export class QuotaConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "QuotaConfigError";
  }
}

function isPositiveFinite(n: unknown): n is number {
  return typeof n === "number" && Number.isFinite(n) && n > 0;
}

const TENANT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

/**
 * Validate and resolve tenant declarations. The `default` tenant is
 * always present afterwards: configured explicitly it keeps its quota,
 * otherwise it is added unlimited so legacy keys keep working.
 * Unknown option keys fail closed so a typo (`limt`) cannot silently
 * turn a quota into an unlimited tenant.
 */
export function resolveTenants(
  tenants: TenantConfig[] | undefined,
): Map<string, ResolvedTenant> {
  const resolved = new Map<string, ResolvedTenant>();
  if (tenants !== undefined) {
    if (!Array.isArray(tenants)) {
      throw new QuotaConfigError("tenants must be an array when set");
    }
    for (const tenant of tenants) {
      if (typeof tenant !== "object" || tenant === null || Array.isArray(tenant)) {
        throw new QuotaConfigError("each tenant must be an object");
      }
      for (const key of Object.keys(tenant)) {
        if (key !== "id" && key !== "label" && key !== "quota") {
          throw new QuotaConfigError(`tenant: unknown option "${key}"`);
        }
      }
      if (typeof tenant.id !== "string" || !TENANT_ID_PATTERN.test(tenant.id)) {
        throw new QuotaConfigError(
          `tenant id must match ${TENANT_ID_PATTERN}: ${String(tenant.id)}`,
        );
      }
      if (resolved.has(tenant.id)) {
        throw new QuotaConfigError(`duplicate tenant id: ${tenant.id}`);
      }
      if (tenant.label !== undefined && typeof tenant.label !== "string") {
        throw new QuotaConfigError(`tenant ${tenant.id}: label must be a string when set`);
      }
      let quota: ResolvedTenantQuota | undefined;
      if (tenant.quota !== undefined) {
        const q = tenant.quota;
        if (typeof q !== "object" || q === null || Array.isArray(q)) {
          throw new QuotaConfigError(`tenant ${tenant.id}: quota must be an object`);
        }
        for (const key of Object.keys(q)) {
          if (key !== "limit" && key !== "windowMs" && key !== "overage") {
            throw new QuotaConfigError(`tenant ${tenant.id} quota: unknown option "${key}"`);
          }
        }
        if (!Number.isInteger(q.limit) || q.limit < 0) {
          throw new QuotaConfigError(
            `tenant ${tenant.id} quota: limit must be an integer >= 0`,
          );
        }
        if (!isPositiveFinite(q.windowMs)) {
          throw new QuotaConfigError(
            `tenant ${tenant.id} quota: windowMs must be a positive finite number`,
          );
        }
        if (q.overage !== undefined && q.overage !== "hard" && q.overage !== "soft") {
          throw new QuotaConfigError(
            `tenant ${tenant.id} quota: overage must be "hard" or "soft"`,
          );
        }
        quota = { limit: q.limit, windowMs: q.windowMs, overage: q.overage ?? "hard" };
      }
      resolved.set(tenant.id, {
        id: tenant.id,
        label: tenant.label ?? "",
        quota,
      });
    }
  }
  if (!resolved.has(DEFAULT_TENANT_ID)) {
    resolved.set(DEFAULT_TENANT_ID, { id: DEFAULT_TENANT_ID, label: "", quota: undefined });
  }
  return resolved;
}

interface TenantState {
  windowStartedAt: number | null;
  used: number;
  quotaRejections: number;
  perKeyUsed: Map<string, number>;
}

/**
 * Per-tenant quota counters. `check` + `commit` are both synchronous,
 * and the gateway runs them with no `await` in between on the admitted
 * path, so concurrent `handle()` calls in one process cannot both
 * slip past a hard limit.
 */
export class TenantQuotaTracker {
  private readonly tenants: Map<string, ResolvedTenant>;
  private readonly states = new Map<string, TenantState>();

  constructor(tenants: Map<string, ResolvedTenant>) {
    this.tenants = tenants;
    for (const id of tenants.keys()) {
      this.states.set(id, {
        windowStartedAt: null,
        used: 0,
        quotaRejections: 0,
        perKeyUsed: new Map(),
      });
    }
  }

  has(tenantId: string): boolean {
    return this.tenants.has(tenantId);
  }

  tenantIds(): string[] {
    return [...this.tenants.keys()];
  }

  /**
   * Decide whether a request may proceed, without counting it. A hard
   * over-quota decision records one rejection; a soft tenant is always
   * allowed and its snapshot reports `exceeded` once past the limit.
   * `units` is what admission will charge (default 1): a hard tenant
   * is over quota when `used + units` would pass the limit, so a
   * multi-unit charge is never partially admitted.
   */
  check(tenantId: string, nowMs: number, units = 1): QuotaCheck {
    const tenant = this.tenant(tenantId);
    const state = this.rollWindow(tenant, nowMs);
    if (
      tenant.quota !== undefined &&
      tenant.quota.overage === "hard" &&
      state.used + units > tenant.quota.limit
    ) {
      state.quotaRejections += 1;
      return { allowed: false, snapshot: this.snapshotOf(tenant, state) };
    }
    return { allowed: true, snapshot: this.snapshotOf(tenant, state) };
  }

  /**
   * Count one admitted request against the tenant and the key.
   * `units` defaults to 1; a GraphQL route folding query complexity
   * into the quota charges more (see `graphql.ts`). Usage that lands
   * exactly on the limit is admitted; the next unit is over quota.
   */
  commit(
    tenantId: string,
    keyId: string,
    nowMs: number,
    units = 1,
  ): TenantQuotaSnapshot {
    const tenant = this.tenant(tenantId);
    const state = this.rollWindow(tenant, nowMs);
    state.used += units;
    state.perKeyUsed.set(keyId, (state.perKeyUsed.get(keyId) ?? 0) + units);
    return this.snapshotOf(tenant, state);
  }

  snapshot(tenantId: string, nowMs: number): TenantQuotaSnapshot {
    const tenant = this.tenant(tenantId);
    return this.snapshotOf(tenant, this.rollWindow(tenant, nowMs));
  }

  /** Snapshot plus per-key admitted counts for the current window. */
  usage(tenantId: string, nowMs: number): TenantUsage {
    const tenant = this.tenant(tenantId);
    const state = this.rollWindow(tenant, nowMs);
    return {
      ...this.snapshotOf(tenant, state),
      keys: [...state.perKeyUsed.entries()].map(([keyId, used]) => ({ keyId, used })),
    };
  }

  private tenant(tenantId: string): ResolvedTenant {
    const tenant = this.tenants.get(tenantId);
    if (tenant === undefined) {
      throw new QuotaConfigError(`unknown tenant id: ${tenantId}`);
    }
    return tenant;
  }

  /**
   * Advance the tenant into the window containing `nowMs`, resetting
   * counters when the window changed. Unlimited tenants never roll:
   * their `used` is a lifetime admitted count.
   */
  private rollWindow(tenant: ResolvedTenant, nowMs: number): TenantState {
    const state = this.states.get(tenant.id)!;
    if (tenant.quota === undefined) return state;
    const windowStartedAt = Math.floor(nowMs / tenant.quota.windowMs) * tenant.quota.windowMs;
    if (state.windowStartedAt !== windowStartedAt) {
      state.windowStartedAt = windowStartedAt;
      state.used = 0;
      state.perKeyUsed.clear();
    }
    return state;
  }

  private snapshotOf(tenant: ResolvedTenant, state: TenantState): TenantQuotaSnapshot {
    if (tenant.quota === undefined) {
      return {
        tenantId: tenant.id,
        label: tenant.label,
        limit: null,
        used: state.used,
        remaining: null,
        overage: null,
        exceeded: false,
        windowStartedAt: null,
        resetAt: null,
        quotaRejections: state.quotaRejections,
      };
    }
    const windowStartedAt = state.windowStartedAt ?? 0;
    return {
      tenantId: tenant.id,
      label: tenant.label,
      limit: tenant.quota.limit,
      used: state.used,
      remaining: Math.max(0, tenant.quota.limit - state.used),
      overage: tenant.quota.overage,
      exceeded: state.used > tenant.quota.limit,
      windowStartedAt,
      resetAt: windowStartedAt + tenant.quota.windowMs,
      quotaRejections: state.quotaRejections,
    };
  }
}

/**
 * Response headers for a quota snapshot. Unlimited tenants get none:
 * there is no limit to advertise. `x-quota-reset` is epoch seconds
 * (ceil, so it never promises a reset earlier than the real one);
 * `x-quota-exceeded: true` appears only on soft overage.
 */
export function quotaHeaders(snapshot: TenantQuotaSnapshot): Record<string, string> {
  if (snapshot.limit === null || snapshot.remaining === null || snapshot.resetAt === null) {
    return {};
  }
  const headers: Record<string, string> = {
    "x-quota-limit": String(snapshot.limit),
    "x-quota-remaining": String(snapshot.remaining),
    "x-quota-reset": String(Math.ceil(snapshot.resetAt / 1000)),
    "x-quota-tenant": snapshot.tenantId,
  };
  if (snapshot.exceeded) headers["x-quota-exceeded"] = "true";
  return headers;
}
