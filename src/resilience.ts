/**
 * Upstream resilience primitives: a per-route circuit breaker plus the
 * timeout/retry policy types the gateway applies around upstream calls.
 *
 * The breaker is a classic three-state machine driven by an injectable
 * clock (the gateway passes its `now` in; this module never reads the wall
 * clock itself):
 *
 *   closed ── failure rate ≥ threshold over ≥ minSamples ──▶ open
 *   open ── cooldown elapsed ──▶ half-open (single probe admitted)
 *   half-open ── probe succeeds ──▶ closed (window cleared)
 *   half-open ── probe fails ──▶ open (fresh cooldown)
 *
 * While open (or while a probe is already in flight) requests are
 * fast-failed without touching the upstream. A "failure" is a final
 * upstream outcome of status ≥ 500, a thrown error, or a timeout; 4xx
 * responses mean the upstream answered and count as successes.
 *
 * State is in-process only: multiple gateway instances do not share
 * breaker state.
 */

export interface ResilienceConfig {
  /** Failure ratio (0..1] over the window at or above which the breaker opens. */
  failureRateThreshold: number;
  /** Minimum final outcomes in the window before the rate is judged. */
  minSamples: number;
  /** Sliding window the failure rate observes, in milliseconds. */
  windowMs: number;
  /** How long the breaker stays open before admitting a probe, in ms. */
  cooldownMs: number;
  /** Per-attempt upstream timeout in ms. Omit for no timeout. */
  timeoutMs?: number;
  /** Extra attempts after the first failure (idempotent methods only). */
  maxRetries: number;
  /** First retry delay in ms; doubles per attempt before jitter/cap. */
  retryBaseDelayMs: number;
  /** Cap for the exponential part of the retry delay, in ms. */
  retryMaxDelayMs: number;
}

export const DEFAULT_RESILIENCE: ResilienceConfig = {
  failureRateThreshold: 0.5,
  minSamples: 10,
  windowMs: 60_000,
  cooldownMs: 30_000,
  maxRetries: 0,
  retryBaseDelayMs: 100,
  retryMaxDelayMs: 2_000,
};

export type CircuitState = "closed" | "open" | "half-open";

export interface CircuitSnapshot {
  state: CircuitState;
  windowSamples: number;
  windowFailures: number;
  /** Failures / samples in the window; 0 when the window is empty. */
  failureRate: number;
  /** When the breaker last opened (ms epoch), or null while closed. */
  openedAt: number | null;
  /** Milliseconds until a probe is admitted; 0 unless open. */
  cooldownRemainingMs: number;
  /** Requests fast-failed without touching the upstream. */
  fastFailures: number;
  /** Times the breaker has opened. */
  opens: number;
  /** Half-open probes admitted. */
  probes: number;
}

/** Methods safe to retry: repeating them has the same intended effect. */
const IDEMPOTENT_METHODS = new Set(["GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"]);

export function isIdempotentMethod(method: string): boolean {
  return IDEMPOTENT_METHODS.has(method.toUpperCase());
}

/**
 * Delay before retry `attempt` (0 = first retry): exponential growth from
 * `retryBaseDelayMs`, capped at `retryMaxDelayMs`, plus uniform jitter in
 * [0, retryBaseDelayMs) drawn from the injectable `random` source.
 */
export function retryDelayMs(
  config: ResilienceConfig,
  attempt: number,
  random: () => number,
): number {
  const exponential = config.retryBaseDelayMs * 2 ** attempt;
  const jitter = Math.floor(random() * config.retryBaseDelayMs);
  return Math.min(config.retryMaxDelayMs, exponential + jitter);
}

export class CircuitBreaker {
  private readonly config: ResilienceConfig;
  private outcomes: { ts: number; failure: boolean }[] = [];
  private openedAt: number | null = null;
  private probeInFlight = false;
  private fastFailures = 0;
  private opens = 0;
  private probes = 0;

  constructor(config: ResilienceConfig) {
    this.config = config;
  }

  /**
   * Ask permission to call the upstream. `probe: true` marks the single
   * half-open trial request; its outcome decides the next state. Denied
   * requests are counted as fast failures.
   */
  tryAcquire(nowMs: number): { allowed: boolean; probe: boolean } {
    if (this.openedAt === null) return { allowed: true, probe: false };
    if (nowMs < this.openedAt + this.config.cooldownMs || this.probeInFlight) {
      this.fastFailures += 1;
      return { allowed: false, probe: false };
    }
    this.probeInFlight = true;
    this.probes += 1;
    return { allowed: true, probe: true };
  }

  /**
   * Give back an admitted probe that never reached the upstream (e.g. the
   * request was rate-limited after acquiring). The breaker stays ready to
   * admit the next probe; no outcome is recorded.
   */
  releaseProbe(): void {
    this.probeInFlight = false;
  }

  /** Record a request's final outcome (after any retries). */
  recordOutcome(nowMs: number, failure: boolean, probe: boolean): void {
    if (probe) {
      this.probeInFlight = false;
      this.outcomes = [];
      if (failure) {
        this.openedAt = nowMs;
        this.opens += 1;
      } else {
        this.openedAt = null;
      }
      return;
    }
    if (this.openedAt !== null) return; // late outcome from before opening
    this.outcomes.push({ ts: nowMs, failure });
    this.prune(nowMs);
    if (this.outcomes.length < this.config.minSamples) return;
    const failures = this.outcomes.filter((o) => o.failure).length;
    if (failures / this.outcomes.length >= this.config.failureRateThreshold) {
      this.openedAt = nowMs;
      this.opens += 1;
      this.outcomes = [];
    }
  }

  snapshot(nowMs: number): CircuitSnapshot {
    this.prune(nowMs);
    const samples = this.outcomes.length;
    const failures = this.outcomes.filter((o) => o.failure).length;
    let state: CircuitState = "closed";
    let cooldownRemainingMs = 0;
    if (this.openedAt !== null) {
      cooldownRemainingMs = Math.max(0, this.openedAt + this.config.cooldownMs - nowMs);
      state = cooldownRemainingMs > 0 ? "open" : "half-open";
    }
    return {
      state,
      windowSamples: samples,
      windowFailures: failures,
      failureRate: samples === 0 ? 0 : failures / samples,
      openedAt: this.openedAt,
      cooldownRemainingMs,
      fastFailures: this.fastFailures,
      opens: this.opens,
      probes: this.probes,
    };
  }

  /** Force the breaker closed with a clean window. Counters are kept. */
  reset(): void {
    this.openedAt = null;
    this.probeInFlight = false;
    this.outcomes = [];
  }

  private prune(nowMs: number): void {
    const cutoff = nowMs - this.config.windowMs;
    this.outcomes = this.outcomes.filter((o) => o.ts > cutoff);
  }
}
