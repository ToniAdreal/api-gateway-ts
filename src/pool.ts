/**
 * Upstream pool load balancing with passive health ejection,
 * declared per route and resolved once at construction.
 *
 *   pool: {
 *     members: [
 *       { upstream: "api-a", weight: 3 },
 *       { upstream: "api-b" },              // weight defaults to 1
 *     ],
 *     strategy: "weighted-round-robin",     // or "least-connections"
 *     failureThreshold: 3,                  // consecutive failures to eject
 *     ejectionCooldownMs: 30_000,           // minimum dwell out of rotation
 *     slowStartMs: 30_000,                  // weight ramp after returning
 *   }
 *
 * Selection semantics, pinned by behavior tests:
 *
 * - Weighted round-robin is the smooth (nginx-style) variant: every
 *   eligible member accrues its effective weight, the highest total
 *   wins (ties go to declaration order), and the winner pays back
 *   the eligible total. Over any whole number of weight cycles the
 *   split is exact, and picks interleave instead of bursting.
 * - Least-connections picks the eligible member minimizing
 *   in-flight / effective weight (ties: higher effective weight,
 *   then declaration order), so a member with double the weight
 *   carries roughly double the concurrency before it looks busy.
 * - Health is passive: only real attempt outcomes count. A failure
 *   is a thrown handler, a timeout, or a status >= 500; a 4xx means
 *   the member answered and counts as success. `failureThreshold`
 *   consecutive failures eject the member for
 *   `ejectionCooldownMs`; successes reset the consecutive count.
 *   Late outcomes from attempts started before an ejection never
 *   lift or extend the ejection early.
 * - After the cooldown the member re-enters under slow start: its
 *   effective weight ramps linearly from a 1% floor to full weight
 *   over `slowStartMs` (0 disables the ramp), so a returning member
 *   proves itself on a trickle before taking its full share. A
 *   failure during slow start that reaches the threshold re-ejects
 *   it for a fresh cooldown.
 * - Selection may exclude members (the gateway excludes members
 *   already tried by the current request's retries). Excluded and
 *   ejected members accrue no round-robin credit, and ejection
 *   zeroes a member's accrued credit, so nobody bursts to "catch
 *   up" after time out of rotation.
 *
 * Honest boundary: passive health only — there is no active
 * probing, so a member that fails while receiving no traffic stays
 * in rotation until traffic proves it bad, and a recovered member
 * is only discovered when its cooldown expires and traffic returns.
 * State is in-process; gateway instances do not share pool health.
 */

export type PoolStrategy = "weighted-round-robin" | "least-connections";

export interface PoolMemberConfig {
  /** Name of an entry in the gateway's `upstreams`. */
  upstream: string;
  /** Relative share of traffic / concurrency. Default 1. */
  weight?: number;
}

export interface PoolConfig {
  /** Pool members, in declaration order (the tie-break order). */
  members: PoolMemberConfig[];
  /** Selection strategy. Default "weighted-round-robin". */
  strategy?: PoolStrategy;
  /** Consecutive attempt failures that eject a member. Default 3. */
  failureThreshold?: number;
  /** Minimum time an ejected member stays out, in ms. Default 30000. */
  ejectionCooldownMs?: number;
  /**
   * Weight ramp window after a member returns from ejection, in
   * ms. Default 30000; 0 returns the member at full weight.
   */
  slowStartMs?: number;
}

export interface ResolvedPoolMember {
  upstream: string;
  weight: number;
}

export interface ResolvedPoolConfig {
  members: ResolvedPoolMember[];
  strategy: PoolStrategy;
  failureThreshold: number;
  ejectionCooldownMs: number;
  slowStartMs: number;
}

export class PoolConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PoolConfigError";
  }
}

export type PoolMemberState = "healthy" | "ejected" | "slow-start";

export interface PoolMemberSnapshot {
  upstream: string;
  weight: number;
  /** Weight after slow-start scaling; 0 while ejected. */
  effectiveWeight: number;
  state: PoolMemberState;
  /** Attempts currently running against this member. */
  inFlight: number;
  consecutiveFailures: number;
  selections: number;
  successes: number;
  failures: number;
  ejections: number;
  /** When the current ejection ends (ms epoch), or null. */
  ejectedUntilMs: number | null;
  /** Milliseconds until the member re-enters rotation; 0 unless ejected. */
  ejectionRemainingMs: number;
}

export interface PoolSnapshot {
  strategy: PoolStrategy;
  failureThreshold: number;
  ejectionCooldownMs: number;
  slowStartMs: number;
  eligibleMembers: number;
  ejectedMembers: number;
  /** Selections that found no eligible member at all. */
  exhaustedSelections: number;
  members: PoolMemberSnapshot[];
}

const KNOWN_KEYS = new Set([
  "members",
  "strategy",
  "failureThreshold",
  "ejectionCooldownMs",
  "slowStartMs",
]);
const MEMBER_KEYS = new Set(["upstream", "weight"]);

/** Slow-start weight floor, as a fraction of full weight. */
const SLOW_START_FLOOR = 0.01;

function isPositiveFinite(n: unknown): n is number {
  return typeof n === "number" && Number.isFinite(n) && n > 0;
}

/**
 * Validate a route's pool declaration and apply defaults. Member
 * upstream names are checked against the gateway's handler table
 * by the caller, which owns that table.
 */
export function resolvePoolConfig(config: PoolConfig, where: string): ResolvedPoolConfig {
  if (typeof config !== "object" || config === null || Array.isArray(config)) {
    throw new PoolConfigError(`${where}: pool must be an object`);
  }
  for (const key of Object.keys(config)) {
    if (!KNOWN_KEYS.has(key)) {
      throw new PoolConfigError(`${where}: unknown pool option "${key}"`);
    }
  }
  if (!Array.isArray(config.members) || config.members.length === 0) {
    throw new PoolConfigError(`${where}: pool.members must be a non-empty array`);
  }
  const seen = new Set<string>();
  const members: ResolvedPoolMember[] = config.members.map((member, i) => {
    const at = `${where}: pool.members[${i}]`;
    if (typeof member !== "object" || member === null || Array.isArray(member)) {
      throw new PoolConfigError(`${at} must be an object`);
    }
    for (const key of Object.keys(member)) {
      if (!MEMBER_KEYS.has(key)) {
        throw new PoolConfigError(`${at}: unknown pool member option "${key}"`);
      }
    }
    if (typeof member.upstream !== "string" || member.upstream.length === 0) {
      throw new PoolConfigError(`${at}.upstream must be a non-empty string`);
    }
    if (seen.has(member.upstream)) {
      throw new PoolConfigError(
        `${where}: duplicate pool member upstream "${member.upstream}"`,
      );
    }
    seen.add(member.upstream);
    const weight = member.weight ?? 1;
    if (!isPositiveFinite(weight)) {
      throw new PoolConfigError(`${at}.weight must be a positive finite number`);
    }
    return { upstream: member.upstream, weight };
  });
  const strategy = config.strategy ?? "weighted-round-robin";
  if (strategy !== "weighted-round-robin" && strategy !== "least-connections") {
    throw new PoolConfigError(
      `${where}: pool.strategy must be "weighted-round-robin" or "least-connections"`,
    );
  }
  const failureThreshold = config.failureThreshold ?? 3;
  if (!Number.isInteger(failureThreshold) || failureThreshold < 1) {
    throw new PoolConfigError(`${where}: pool.failureThreshold must be an integer >= 1`);
  }
  const ejectionCooldownMs = config.ejectionCooldownMs ?? 30_000;
  if (!isPositiveFinite(ejectionCooldownMs)) {
    throw new PoolConfigError(
      `${where}: pool.ejectionCooldownMs must be a positive finite number`,
    );
  }
  const slowStartMs = config.slowStartMs ?? 30_000;
  if (
    typeof slowStartMs !== "number" ||
    !Number.isFinite(slowStartMs) ||
    slowStartMs < 0
  ) {
    throw new PoolConfigError(`${where}: pool.slowStartMs must be a finite number >= 0`);
  }
  return { members, strategy, failureThreshold, ejectionCooldownMs, slowStartMs };
}

interface MemberState {
  upstream: string;
  weight: number;
  /** Smooth round-robin credit. */
  currentWeight: number;
  inFlight: number;
  consecutiveFailures: number;
  ejectedUntilMs: number | null;
  slowStartStartedAtMs: number | null;
  selections: number;
  successes: number;
  failures: number;
  ejections: number;
}

export class UpstreamPool {
  private readonly config: ResolvedPoolConfig;
  private readonly members: MemberState[];
  private exhaustedSelections = 0;

  constructor(config: ResolvedPoolConfig) {
    this.config = config;
    this.members = config.members.map((m) => ({
      upstream: m.upstream,
      weight: m.weight,
      currentWeight: 0,
      inFlight: 0,
      consecutiveFailures: 0,
      ejectedUntilMs: null,
      slowStartStartedAtMs: null,
      selections: 0,
      successes: 0,
      failures: 0,
      ejections: 0,
    }));
  }

  /**
   * Pick the next member to try, marking it in-flight. Returns the
   * upstream name, or `undefined` when every member is ejected or
   * excluded. The caller must report the attempt through
   * `recordOutcome` exactly once per selection.
   */
  select(nowMs: number, exclude?: ReadonlySet<string>): string | undefined {
    const eligible = this.members.filter(
      (m) => this.stateOf(m, nowMs) !== "ejected",
    );
    if (eligible.length === 0) {
      this.exhaustedSelections += 1;
      return undefined;
    }
    const candidates =
      exclude === undefined
        ? eligible
        : eligible.filter((m) => !exclude.has(m.upstream));
    if (candidates.length === 0) return undefined;

    let picked: MemberState;
    if (this.config.strategy === "least-connections") {
      picked = candidates[0]!;
      for (const m of candidates.slice(1)) {
        const score = m.inFlight / this.effectiveWeight(m, nowMs);
        const bestScore = picked.inFlight / this.effectiveWeight(picked, nowMs);
        if (
          score < bestScore ||
          (score === bestScore &&
            this.effectiveWeight(m, nowMs) > this.effectiveWeight(picked, nowMs))
        ) {
          picked = m;
        }
      }
    } else {
      let total = 0;
      for (const m of candidates) {
        const w = this.effectiveWeight(m, nowMs);
        m.currentWeight += w;
        total += w;
      }
      picked = candidates[0]!;
      for (const m of candidates.slice(1)) {
        if (m.currentWeight > picked.currentWeight) picked = m;
      }
      picked.currentWeight -= total;
    }
    picked.inFlight += 1;
    picked.selections += 1;
    return picked.upstream;
  }

  /**
   * Report one selected attempt's outcome. Success resets the
   * consecutive-failure count; failure increments it and ejects
   * the member at the threshold. Neither lifts nor extends an
   * ejection already in force (late outcomes from pre-ejection
   * attempts).
   */
  recordOutcome(upstream: string, success: boolean, nowMs: number): void {
    const member = this.members.find((m) => m.upstream === upstream);
    if (member === undefined) return;
    if (member.inFlight > 0) member.inFlight -= 1;
    if (success) {
      member.successes += 1;
      member.consecutiveFailures = 0;
      return;
    }
    member.failures += 1;
    member.consecutiveFailures += 1;
    const ejected = this.stateOf(member, nowMs) === "ejected";
    if (!ejected && member.consecutiveFailures >= this.config.failureThreshold) {
      member.ejectedUntilMs = nowMs + this.config.ejectionCooldownMs;
      member.slowStartStartedAtMs = null;
      member.currentWeight = 0;
      member.ejections += 1;
    }
  }

  /** Health snapshot of every member, in declaration order. */
  snapshot(nowMs: number): PoolSnapshot {
    const members = this.members.map((m) => {
      const state = this.stateOf(m, nowMs);
      return {
        upstream: m.upstream,
        weight: m.weight,
        effectiveWeight: this.effectiveWeight(m, nowMs),
        state,
        inFlight: m.inFlight,
        consecutiveFailures: m.consecutiveFailures,
        selections: m.selections,
        successes: m.successes,
        failures: m.failures,
        ejections: m.ejections,
        ejectedUntilMs: state === "ejected" ? m.ejectedUntilMs : null,
        ejectionRemainingMs:
          state === "ejected" && m.ejectedUntilMs !== null
            ? Math.max(0, m.ejectedUntilMs - nowMs)
            : 0,
      };
    });
    const ejectedMembers = members.filter((m) => m.state === "ejected").length;
    return {
      strategy: this.config.strategy,
      failureThreshold: this.config.failureThreshold,
      ejectionCooldownMs: this.config.ejectionCooldownMs,
      slowStartMs: this.config.slowStartMs,
      eligibleMembers: members.length - ejectedMembers,
      ejectedMembers,
      exhaustedSelections: this.exhaustedSelections,
      members,
    };
  }

  /** Force every member healthy with clean counters. In-flight is kept. */
  reset(): void {
    for (const m of this.members) {
      m.currentWeight = 0;
      m.consecutiveFailures = 0;
      m.ejectedUntilMs = null;
      m.slowStartStartedAtMs = null;
      m.selections = 0;
      m.successes = 0;
      m.failures = 0;
      m.ejections = 0;
    }
    this.exhaustedSelections = 0;
  }

  /**
   * Member state at `nowMs`, applying lazy transitions: an expired
   * ejection becomes slow start (or healthy when the ramp is off),
   * and a finished ramp becomes healthy.
   */
  private stateOf(member: MemberState, nowMs: number): PoolMemberState {
    if (member.ejectedUntilMs !== null) {
      if (nowMs < member.ejectedUntilMs) return "ejected";
      // Cooldown elapsed exactly at ejectedUntilMs: re-enter.
      member.slowStartStartedAtMs =
        this.config.slowStartMs > 0 ? member.ejectedUntilMs : null;
      member.ejectedUntilMs = null;
    }
    if (member.slowStartStartedAtMs !== null) {
      if (nowMs - member.slowStartStartedAtMs >= this.config.slowStartMs) {
        member.slowStartStartedAtMs = null;
        return "healthy";
      }
      return "slow-start";
    }
    return "healthy";
  }

  private effectiveWeight(member: MemberState, nowMs: number): number {
    const state = this.stateOf(member, nowMs);
    if (state === "ejected") return 0;
    if (state === "slow-start" && member.slowStartStartedAtMs !== null) {
      const elapsed = Math.max(0, nowMs - member.slowStartStartedAtMs);
      const factor = Math.max(
        SLOW_START_FLOOR,
        Math.min(1, elapsed / this.config.slowStartMs),
      );
      return member.weight * factor;
    }
    return member.weight;
  }
}
