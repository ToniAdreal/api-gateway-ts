/**
 * Weighted fair queuing for tenant isolation.
 *
 * Quotas and rate limits bound how much a tenant may send in total,
 * but neither stops one tenant's burst from occupying every upstream
 * concurrency slot while another tenant's requests wait behind a
 * global FIFO. This scheduler gives each tenant its own queue and
 * admits queued requests by weighted fair queuing (WFQ) virtual
 * finish tags, so under contention a tenant's share of admissions
 * tracks its declared weight and a noisy neighbor cannot starve the
 * others.
 *
 * Scheduling rule (pinned): every admitted-or-queued request takes a
 * start tag `max(virtualTime, tenantLastFinishTag)` and a finish tag
 * `startTag + 1 / weight`; the tenant's last finish tag advances to
 * the new finish tag. When a slot frees, the eligible per-tenant
 * queue head with the smallest finish tag is admitted next (ties by
 * arrival order). Per-tenant FIFO is strict: only a tenant's head is
 * ever eligible. `virtualTime` advances to the start tag of each
 * admission, so a tenant that was idle returns at the current
 * virtual time and banks no credit for its absence. When the system
 * drains completely, tags reset to zero.
 *
 * Two concurrency caps compose: a global cap on in-flight requests
 * and a per-tenant cap. A tenant at its per-tenant cap is skipped
 * (its head stays queued) while other tenants use the free slots —
 * the scheduler is work-conserving, never idling a slot that an
 * eligible tenant could use. Each tenant's waiting queue is bounded;
 * overflow is rejected by name (`TENANT_QUEUE_FULL`) instead of
 * queueing unboundedly, and a rejected request consumes no virtual
 * service (its tag is never assigned).
 *
 * State is in-process only: multiple gateway instances each run
 * their own scheduler, so fairness holds per instance, not across a
 * fleet. A distributed fair queue needs shared scheduling state.
 */

export interface FairQueueConfig {
  /** Global in-flight cap across all tenants (positive integer). */
  maxConcurrent: number;
  /**
   * Per-tenant in-flight cap. Defaults to `maxConcurrent`; must not
   * exceed it. Set it below the global cap to reserve headroom other
   * tenants can always use.
   */
  perTenantMaxConcurrent?: number;
  /**
   * Maximum waiting (not in-flight) requests per tenant. Defaults to
   * 100. `0` means no waiting: a request that cannot start at once
   * is rejected `TENANT_QUEUE_FULL`.
   */
  perTenantQueueLimit?: number;
  /** Weight for tenants not listed in `weights`. Defaults to 1. */
  defaultWeight?: number;
  /**
   * Per-tenant scheduling weights, e.g. `{ acme: 3, beta: 1 }` admits
   * roughly three acme requests per beta request under contention.
   * Weights are relative shares, not rates: only ratios matter.
   */
  weights?: Record<string, number>;
  /**
   * A tenant whose oldest queued request has waited at least this
   * long is reported as starving in the snapshot. Defaults to
   * 30_000 ms. Reporting only; scheduling already bounds waits by
   * weight, this surfaces pathological backlogs to operators.
   */
  starvationThresholdMs?: number;
}

export interface ResolvedFairQueueConfig {
  maxConcurrent: number;
  perTenantMaxConcurrent: number;
  perTenantQueueLimit: number;
  defaultWeight: number;
  weights: Record<string, number>;
  starvationThresholdMs: number;
}

export interface FairQueueTenantStats {
  tenantId: string;
  weight: number;
  /** Requests currently holding a slot. */
  inflight: number;
  /** Requests waiting in this tenant's queue. */
  queued: number;
  /** Lifetime admissions from the queue (immediate or after waiting). */
  admitted: number;
  /** Lifetime slot releases. */
  completed: number;
  /** Lifetime `TENANT_QUEUE_FULL` rejections. */
  rejected: number;
  totalWaitMs: number;
  maxWaitMs: number;
  /** `totalWaitMs / admitted`, or 0 before any admission. */
  averageWaitMs: number;
  /**
   * This tenant's share of lifetime admissions across all tenants
   * the scheduler has seen (0 when nothing has been admitted).
   */
  throughputShare: number;
  /**
   * Weight share among tenants the scheduler has seen — the share
   * `throughputShare` converges to while every tenant is backlogged.
   */
  expectedShare: number;
  /** Wait of the oldest queued request, or null when not queued. */
  oldestQueuedWaitMs: number | null;
  /** Oldest queued wait has reached the starvation threshold. */
  starving: boolean;
}

export interface FairQueueSnapshot {
  enabled: boolean;
  maxConcurrent: number | null;
  perTenantMaxConcurrent: number | null;
  perTenantQueueLimit: number | null;
  starvationThresholdMs: number | null;
  inflight: number;
  queued: number;
  /** Current WFQ virtual time (0 when disabled or drained). */
  virtualTime: number;
  tenants: FairQueueTenantStats[];
  /** Tenant ids currently past the starvation threshold. */
  starvingTenants: string[];
}

export type FairQueueAdmission =
  | {
      admitted: true;
      /** Milliseconds spent waiting for a slot (0 = immediate). */
      waitedMs: number;
      /** Release the slot. Idempotent; admits the next queued head. */
      release: () => void;
    }
  | {
      admitted: false;
      code: "TENANT_QUEUE_FULL";
      /** Waiting requests for this tenant at rejection time. */
      queued: number;
      queueLimit: number;
    };

export class FairQueueConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FairQueueConfigError";
  }
}

const CONFIG_KEYS = new Set([
  "maxConcurrent",
  "perTenantMaxConcurrent",
  "perTenantQueueLimit",
  "defaultWeight",
  "weights",
  "starvationThresholdMs",
]);

const MAX_CONCURRENT = 10_000;
const MAX_QUEUE_LIMIT = 100_000;
const MAX_WEIGHT = 1_000;

function positiveInt(value: unknown, field: string, max: number): number {
  if (
    typeof value !== "number" ||
    !Number.isInteger(value) ||
    value < 1 ||
    value > max
  ) {
    throw new FairQueueConfigError(
      `${field} must be an integer between 1 and ${max}: ${String(value)}`,
    );
  }
  return value;
}

function validWeight(value: unknown, field: string): number {
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    value <= 0 ||
    value > MAX_WEIGHT
  ) {
    throw new FairQueueConfigError(
      `${field} must be a finite number in (0, ${MAX_WEIGHT}]: ${String(value)}`,
    );
  }
  return value;
}

/** Validate and resolve a fair-queue declaration, failing closed. */
export function resolveFairQueueConfig(
  config: FairQueueConfig,
  context = "fairQueue",
): ResolvedFairQueueConfig {
  if (typeof config !== "object" || config === null || Array.isArray(config)) {
    throw new FairQueueConfigError(`${context} must be an object`);
  }
  for (const key of Object.keys(config)) {
    if (!CONFIG_KEYS.has(key)) {
      throw new FairQueueConfigError(`${context} has unknown field: ${key}`);
    }
  }
  const maxConcurrent = positiveInt(
    config.maxConcurrent,
    `${context}.maxConcurrent`,
    MAX_CONCURRENT,
  );
  const perTenantMaxConcurrent =
    config.perTenantMaxConcurrent === undefined
      ? maxConcurrent
      : positiveInt(
          config.perTenantMaxConcurrent,
          `${context}.perTenantMaxConcurrent`,
          MAX_CONCURRENT,
        );
  if (perTenantMaxConcurrent > maxConcurrent) {
    throw new FairQueueConfigError(
      `${context}.perTenantMaxConcurrent (${perTenantMaxConcurrent}) must not exceed maxConcurrent (${maxConcurrent})`,
    );
  }
  let perTenantQueueLimit = 100;
  if (config.perTenantQueueLimit !== undefined) {
    const value = config.perTenantQueueLimit;
    if (
      typeof value !== "number" ||
      !Number.isInteger(value) ||
      value < 0 ||
      value > MAX_QUEUE_LIMIT
    ) {
      throw new FairQueueConfigError(
        `${context}.perTenantQueueLimit must be an integer between 0 and ${MAX_QUEUE_LIMIT}: ${String(value)}`,
      );
    }
    perTenantQueueLimit = value;
  }
  const defaultWeight =
    config.defaultWeight === undefined
      ? 1
      : validWeight(config.defaultWeight, `${context}.defaultWeight`);
  const weights: Record<string, number> = {};
  if (config.weights !== undefined) {
    if (
      typeof config.weights !== "object" ||
      config.weights === null ||
      Array.isArray(config.weights)
    ) {
      throw new FairQueueConfigError(`${context}.weights must be an object`);
    }
    for (const [tenantId, weight] of Object.entries(config.weights)) {
      if (tenantId.length === 0) {
        throw new FairQueueConfigError(
          `${context}.weights keys must be non-empty tenant ids`,
        );
      }
      weights[tenantId] = validWeight(
        weight,
        `${context}.weights.${tenantId}`,
      );
    }
  }
  let starvationThresholdMs = 30_000;
  if (config.starvationThresholdMs !== undefined) {
    const value = config.starvationThresholdMs;
    if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
      throw new FairQueueConfigError(
        `${context}.starvationThresholdMs must be a positive finite number: ${String(value)}`,
      );
    }
    starvationThresholdMs = value;
  }
  return {
    maxConcurrent,
    perTenantMaxConcurrent,
    perTenantQueueLimit,
    defaultWeight,
    weights,
    starvationThresholdMs,
  };
}

interface Ticket {
  tenantId: string;
  seq: number;
  enqueuedAt: number;
  startTag: number;
  finishTag: number;
  resolve: (admission: FairQueueAdmission) => void;
}

interface TenantState {
  queue: Ticket[];
  inflight: number;
  lastFinishTag: number;
  admitted: number;
  completed: number;
  rejected: number;
  totalWaitMs: number;
  maxWaitMs: number;
}

export class FairQueueScheduler {
  private readonly config: ResolvedFairQueueConfig;
  private readonly tenants = new Map<string, TenantState>();
  private inflight = 0;
  private queuedTotal = 0;
  private virtualTime = 0;
  private nextSeq = 0;

  constructor(config: ResolvedFairQueueConfig) {
    this.config = config;
  }

  private tenantState(tenantId: string): TenantState {
    let state = this.tenants.get(tenantId);
    if (state === undefined) {
      state = {
        queue: [],
        inflight: 0,
        lastFinishTag: 0,
        admitted: 0,
        completed: 0,
        rejected: 0,
        totalWaitMs: 0,
        maxWaitMs: 0,
      };
      this.tenants.set(tenantId, state);
    }
    return state;
  }

  weightOf(tenantId: string): number {
    return this.config.weights[tenantId] ?? this.config.defaultWeight;
  }

  /**
   * Request a concurrency slot for a tenant. Resolves immediately
   * when a slot is free and the tenant is under its cap, after a
   * fair wait when queued, or at once with a named rejection when
   * the tenant's waiting queue is full. `now` is the caller's clock
   * (the gateway's injectable `now`), read at enqueue and admission.
   */
  acquire(tenantId: string, now: () => number): Promise<FairQueueAdmission> {
    const state = this.tenantState(tenantId);
    const canStartNow =
      this.inflight < this.config.maxConcurrent &&
      state.inflight < this.config.perTenantMaxConcurrent;
    if (!canStartNow && state.queue.length >= this.config.perTenantQueueLimit) {
      state.rejected += 1;
      return Promise.resolve({
        admitted: false,
        code: "TENANT_QUEUE_FULL",
        queued: state.queue.length,
        queueLimit: this.config.perTenantQueueLimit,
      });
    }
    // A drained system resets virtual time so tags stay small and no
    // tenant carries service history into a fresh contention epoch.
    if (this.inflight === 0 && this.queuedTotal === 0) {
      this.virtualTime = 0;
      for (const tenant of this.tenants.values()) tenant.lastFinishTag = 0;
    }
    const startTag = Math.max(this.virtualTime, state.lastFinishTag);
    const finishTag = startTag + 1 / this.weightOf(tenantId);
    state.lastFinishTag = finishTag;
    return new Promise<FairQueueAdmission>((resolve) => {
      const ticket: Ticket = {
        tenantId,
        seq: this.nextSeq++,
        enqueuedAt: now(),
        startTag,
        finishTag,
        resolve,
      };
      state.queue.push(ticket);
      this.queuedTotal += 1;
      this.pump(now);
    });
  }

  /** Admit eligible queue heads while global slots remain. */
  private pump(now: () => number): void {
    while (this.inflight < this.config.maxConcurrent) {
      let best: Ticket | undefined;
      for (const state of this.tenants.values()) {
        if (state.inflight >= this.config.perTenantMaxConcurrent) continue;
        const head = state.queue[0];
        if (head === undefined) continue;
        // Tags accumulate 1/weight increments, so exact ties (a
        // weight-3 tenant's sixth tag vs a weight-1 tenant's second)
        // can differ by float dust; compare with a relative epsilon
        // and break true ties by arrival order.
        const epsilon =
          best === undefined
            ? 0
            : 1e-9 * Math.max(1, Math.abs(head.finishTag), Math.abs(best.finishTag));
        if (
          best === undefined ||
          head.finishTag < best.finishTag - epsilon ||
          (Math.abs(head.finishTag - best.finishTag) <= epsilon &&
            head.seq < best.seq)
        ) {
          best = head;
        }
      }
      if (best === undefined) return;
      const ticket = best;
      const state = this.tenants.get(ticket.tenantId)!;
      state.queue.shift();
      this.queuedTotal -= 1;
      this.inflight += 1;
      state.inflight += 1;
      state.admitted += 1;
      const waitedMs = Math.max(0, now() - ticket.enqueuedAt);
      state.totalWaitMs += waitedMs;
      if (waitedMs > state.maxWaitMs) state.maxWaitMs = waitedMs;
      if (ticket.startTag > this.virtualTime) {
        this.virtualTime = ticket.startTag;
      }
      let released = false;
      ticket.resolve({
        admitted: true,
        waitedMs,
        release: () => {
          if (released) return;
          released = true;
          this.inflight -= 1;
          state.inflight -= 1;
          state.completed += 1;
          this.pump(now);
        },
      });
    }
  }

  snapshot(nowMs: number): FairQueueSnapshot {
    const totalAdmitted = [...this.tenants.values()].reduce(
      (sum, state) => sum + state.admitted,
      0,
    );
    const totalWeight = [...this.tenants.keys()].reduce(
      (sum, tenantId) => sum + this.weightOf(tenantId),
      0,
    );
    const tenants: FairQueueTenantStats[] = [...this.tenants.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([tenantId, state]) => {
        const head = state.queue[0];
        const oldestQueuedWaitMs =
          head === undefined ? null : Math.max(0, nowMs - head.enqueuedAt);
        return {
          tenantId,
          weight: this.weightOf(tenantId),
          inflight: state.inflight,
          queued: state.queue.length,
          admitted: state.admitted,
          completed: state.completed,
          rejected: state.rejected,
          totalWaitMs: state.totalWaitMs,
          maxWaitMs: state.maxWaitMs,
          averageWaitMs:
            state.admitted === 0 ? 0 : state.totalWaitMs / state.admitted,
          throughputShare:
            totalAdmitted === 0 ? 0 : state.admitted / totalAdmitted,
          expectedShare:
            totalWeight === 0 ? 0 : this.weightOf(tenantId) / totalWeight,
          oldestQueuedWaitMs,
          starving:
            oldestQueuedWaitMs !== null &&
            oldestQueuedWaitMs >= this.config.starvationThresholdMs,
        };
      });
    return {
      enabled: true,
      maxConcurrent: this.config.maxConcurrent,
      perTenantMaxConcurrent: this.config.perTenantMaxConcurrent,
      perTenantQueueLimit: this.config.perTenantQueueLimit,
      starvationThresholdMs: this.config.starvationThresholdMs,
      inflight: this.inflight,
      queued: this.queuedTotal,
      virtualTime: this.virtualTime,
      tenants,
      starvingTenants: tenants.filter((t) => t.starving).map((t) => t.tenantId),
    };
  }
}

/** Snapshot shape when no fair queue is configured. */
export function disabledFairQueueSnapshot(): FairQueueSnapshot {
  return {
    enabled: false,
    maxConcurrent: null,
    perTenantMaxConcurrent: null,
    perTenantQueueLimit: null,
    starvationThresholdMs: null,
    inflight: 0,
    queued: 0,
    virtualTime: 0,
    tenants: [],
    starvingTenants: [],
  };
}
