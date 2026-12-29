/**
 * Canary traffic splitting with deterministic principal cohorts,
 * declared per route and resolved once at construction.
 *
 *   canary: {
 *     upstream: "api-v2",        // or pool: { members: [...] }
 *     percent: 10,               // 0..100, fractional allowed
 *     fallbackToStable: false,   // default: named 503, never silent
 *     salt: "checkout-v2",       // optional cohort namespace
 *   }
 *
 * The route's own `upstream` (or its `pool`) is the stable variant;
 * the canary declaration names the challenger, as a single upstream
 * or as its own pool with the same passive-health semantics as a
 * stable pool. Selection semantics, pinned by behavior tests:
 *
 * - Cohort assignment is a pure function of (salt, route prefix,
 *   principal id): SHA-256 over the three, first four bytes read
 *   big-endian, reduced modulo 10000 to a bucket in [0, 10000).
 *   The same principal therefore lands on the same variant on every
 *   request, across restarts and instances, with no stored state.
 *   The salt defaults to the route prefix; declaring one re-rolls
 *   the cohort (a new experiment namespace) without touching code.
 * - A principal is canary when bucket < percent * 100, so percent
 *   has 0.01 granularity. Raising the percent is monotone: it only
 *   ever moves principals stable -> canary, never back, because the
 *   threshold only grows over fixed buckets. Lowering it moves the
 *   most recently admitted principals back first (highest buckets),
 *   which is the deterministic rollback order.
 * - The percent is runtime-adjustable (admin surface or
 *   `setCanaryPercent`); an out-of-range or non-finite value fails
 *   closed and leaves the running percent untouched.
 * - Metering is per variant: requests and errors (final outcome
 *   timeout / throw / status >= 500) count separately for stable
 *   and canary, with the error rate derived, never stored. The
 *   serving variant is named on the response as `x-variant`.
 * - Composition with pool ejection is explicit. When the canary
 *   variant is a pool and every member is ejected, the default is
 *   a named `503 CANARY_POOL_EXHAUSTED` — traffic assigned to the
 *   canary is never silently served by stable, because that would
 *   corrupt the experiment's error comparison. Only an explicit
 *   `fallbackToStable: true` reroutes those requests, and each
 *   reroute is counted and marked `x-canary-fallback: true`.
 *
 * Honest boundary: the split is in-process configuration. There is
 * no automatic rollback judgment — per-variant error rates are
 * reported for a human or an external controller to act on, and
 * the gateway never moves the percent by itself. Cohort hashing
 * gives a statistically uniform split over many principals, not
 * an exact percentage for a handful of callers.
 */

import { createHash } from "node:crypto";
import type { PoolConfig } from "./pool.js";

export type CanaryVariant = "stable" | "canary";

export interface CanaryConfig {
  /**
   * Name of an entry in the gateway's `upstreams` serving the
   * canary variant. Exactly one of `upstream` / `pool` is required.
   */
  upstream?: string;
  /**
   * Canary variant as its own upstream pool (weighted members,
   * passive health ejection, slow start — see `pool.ts`).
   * Exactly one of `upstream` / `pool` is required.
   */
  pool?: PoolConfig;
  /**
   * Percentage of principals assigned to the canary, 0..100.
   * Fractional values are honored at 0.01 granularity.
   */
  percent: number;
  /**
   * When the canary pool is fully ejected, serve stable instead of
   * answering `503 CANARY_POOL_EXHAUSTED`. Default false: assigned
   * canary traffic is never silently rerouted.
   */
  fallbackToStable?: boolean;
  /**
   * Cohort namespace mixed into the assignment hash. Defaults to
   * the route prefix; changing it re-rolls every assignment.
   */
  salt?: string;
}

export interface ResolvedCanaryConfig {
  /** Canary upstream name, or null when the canary is a pool. */
  upstream: string | null;
  /** Raw canary pool declaration, or null for a single upstream. */
  pool: PoolConfig | null;
  percent: number;
  fallbackToStable: boolean;
  salt: string;
}

export class CanaryConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CanaryConfigError";
  }
}

export interface VariantStats {
  /** Requests whose final outcome was served by this variant. */
  requests: number;
  /** Of those, final outcomes that timed out, threw, or answered >= 500. */
  errors: number;
  /** errors / requests; 0 when no requests yet. Derived, never stored. */
  errorRate: number;
}

export interface CanarySnapshot {
  percent: number;
  fallbackToStable: boolean;
  salt: string;
  stable: VariantStats;
  canary: VariantStats;
  /** Canary-assigned requests rerouted to stable under the fallback policy. */
  fallbacks: number;
  /** Canary-assigned requests rejected `503 CANARY_POOL_EXHAUSTED`. */
  exhaustedRejections: number;
  /** Runtime percent changes applied since construction. */
  rampChanges: number;
}

const KNOWN_KEYS = new Set([
  "upstream",
  "pool",
  "percent",
  "fallbackToStable",
  "salt",
]);

/** Buckets per percent point: percent granularity is 0.01. */
export const BUCKETS_PER_PERCENT = 100;
/** Total cohort buckets; a bucket is an integer in [0, 10000). */
export const COHORT_BUCKETS = 100 * BUCKETS_PER_PERCENT;

function assertPercent(percent: unknown, where: string): number {
  if (
    typeof percent !== "number" ||
    !Number.isFinite(percent) ||
    percent < 0 ||
    percent > 100
  ) {
    throw new CanaryConfigError(
      `${where} must be a finite number between 0 and 100`,
    );
  }
  return percent;
}

/**
 * Validate a route's canary declaration and apply defaults. Upstream
 * names (single or pool members) are checked against the gateway's
 * handler table by the caller, which owns that table; the pool
 * declaration itself is resolved by `resolvePoolConfig`.
 */
export function resolveCanaryConfig(
  config: CanaryConfig,
  where: string,
  routePrefix: string,
): ResolvedCanaryConfig {
  if (typeof config !== "object" || config === null || Array.isArray(config)) {
    throw new CanaryConfigError(`${where}: canary must be an object`);
  }
  for (const key of Object.keys(config)) {
    if (!KNOWN_KEYS.has(key)) {
      throw new CanaryConfigError(`${where}: unknown canary option "${key}"`);
    }
  }
  const hasUpstream = config.upstream !== undefined;
  const hasPool = config.pool !== undefined;
  if (hasUpstream === hasPool) {
    throw new CanaryConfigError(
      `${where}: canary requires exactly one of "upstream" or "pool"`,
    );
  }
  if (
    hasUpstream &&
    (typeof config.upstream !== "string" || config.upstream.length === 0)
  ) {
    throw new CanaryConfigError(
      `${where}: canary.upstream must be a non-empty string`,
    );
  }
  const percent = assertPercent(config.percent, `${where}: canary.percent`);
  const fallbackToStable = config.fallbackToStable ?? false;
  if (typeof fallbackToStable !== "boolean") {
    throw new CanaryConfigError(
      `${where}: canary.fallbackToStable must be a boolean`,
    );
  }
  const salt = config.salt ?? routePrefix;
  if (typeof salt !== "string" || salt.length === 0) {
    throw new CanaryConfigError(`${where}: canary.salt must be a non-empty string`);
  }
  return {
    upstream: hasUpstream ? config.upstream! : null,
    pool: hasPool ? config.pool! : null,
    percent,
    fallbackToStable,
    salt,
  };
}

/**
 * Deterministic cohort bucket for one principal on one route, an
 * integer in [0, 10000). Pure: same inputs, same bucket, in any
 * process, forever. Exported so operators can predict which side a
 * principal lands on before ramping.
 */
export function cohortBucket(
  salt: string,
  routePrefix: string,
  principalId: string,
): number {
  const digest = createHash("sha256")
    .update(`${salt}\n${routePrefix}\n${principalId}`, "utf8")
    .digest();
  return digest.readUInt32BE(0) % COHORT_BUCKETS;
}

/** Variant for a bucket at a percent: canary iff bucket < percent * 100. */
export function variantForBucket(bucket: number, percent: number): CanaryVariant {
  return bucket < percent * BUCKETS_PER_PERCENT ? "canary" : "stable";
}

interface VariantCounters {
  requests: number;
  errors: number;
}

/**
 * Live canary state for one route: the running percent (mutable
 * under operator control) and the per-variant metering. Assignment
 * itself is stateless hashing; this object only counts.
 */
export class CanarySplit {
  private readonly config: ResolvedCanaryConfig;
  private percent: number;
  private readonly counters: Record<CanaryVariant, VariantCounters> = {
    stable: { requests: 0, errors: 0 },
    canary: { requests: 0, errors: 0 },
  };
  private fallbacks = 0;
  private exhaustedRejections = 0;
  private rampChanges = 0;

  constructor(config: ResolvedCanaryConfig) {
    this.config = config;
    this.percent = config.percent;
  }

  /** Variant this principal is assigned to at the running percent. */
  decide(routePrefix: string, principalId: string): CanaryVariant {
    return variantForBucket(
      cohortBucket(this.config.salt, routePrefix, principalId),
      this.percent,
    );
  }

  /**
   * Move the ramp. Fail-closed: an invalid percent throws and the
   * running percent is untouched. Returns the previous percent.
   */
  setPercent(percent: number): number {
    const next = assertPercent(percent, "canary percent");
    const previous = this.percent;
    this.percent = next;
    this.rampChanges += 1;
    return previous;
  }

  get currentPercent(): number {
    return this.percent;
  }

  get fallbackToStable(): boolean {
    return this.config.fallbackToStable;
  }

  /** Canary upstream name, or null when the canary variant is a pool. */
  get canaryUpstream(): string | null {
    return this.config.upstream;
  }

  /** Count one request's final outcome against its serving variant. */
  recordOutcome(variant: CanaryVariant, error: boolean): void {
    const counters = this.counters[variant];
    counters.requests += 1;
    if (error) counters.errors += 1;
  }

  recordFallback(): void {
    this.fallbacks += 1;
  }

  recordExhaustedRejection(): void {
    this.exhaustedRejections += 1;
  }

  snapshot(): CanarySnapshot {
    const stats = (variant: CanaryVariant): VariantStats => {
      const { requests, errors } = this.counters[variant];
      return {
        requests,
        errors,
        errorRate: requests === 0 ? 0 : errors / requests,
      };
    };
    return {
      percent: this.percent,
      fallbackToStable: this.config.fallbackToStable,
      salt: this.config.salt,
      stable: stats("stable"),
      canary: stats("canary"),
      fallbacks: this.fallbacks,
      exhaustedRejections: this.exhaustedRejections,
      rampChanges: this.rampChanges,
    };
  }

  /** Zero the metering counters. The running percent is kept. */
  reset(): void {
    this.counters.stable = { requests: 0, errors: 0 };
    this.counters.canary = { requests: 0, errors: 0 };
    this.fallbacks = 0;
    this.exhaustedRejections = 0;
    this.rampChanges = 0;
  }
}
