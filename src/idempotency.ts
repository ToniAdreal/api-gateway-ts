import { createHash } from "node:crypto";

/**
 * Idempotency-Key dedupe for unsafe methods (POST/PATCH retries).
 *
 * A client that cannot tell whether its first attempt landed (timeout,
 * dropped connection) retries with the same `Idempotency-Key`. The
 * gateway fingerprints the request (method + path + body), executes
 * the first attempt, and stores the response; a retry with the same
 * key and the same fingerprint replays the stored response instead of
 * re-executing, and the same key with a different fingerprint is
 * rejected — the key was reused for a different operation.
 *
 * Scope and honesty bounds:
 * - Entries are scoped per (API key, route, idempotency key), so two
 *   clients may use the same key string independently.
 * - Only responses that reached the upstream and came back below 500
 *   are stored. Upstream 5xx, timeouts, and gateway-side rejections
 *   (schema, rate limit, open circuit) release the key, so a later
 *   retry may still execute — storing a failure would make the retry
 *   replay the failure forever.
 * - A duplicate that arrives while the first attempt is still
 *   executing gets `409 IDEMPOTENCY_IN_PROGRESS`; the client retries
 *   after a short delay and then replays the completed response.
 * - Storage is in-process and bounded (TTL + oldest-first eviction).
 *   A multi-instance deployment needs shared storage; this store is
 *   the single-instance semantics, pinned by tests.
 */

export interface IdempotencyConfig {
  /**
   * How long a completed response is replayable, in milliseconds.
   * At the exact expiry instant the entry is already gone and the
   * key may be reused. Defaults to 24 hours (the payments-industry
   * convention).
   */
  ttlMs?: number;
  /**
   * Maximum stored entries (completed + in-flight) across the whole
   * gateway. Expired entries are pruned first, then the oldest
   * completed entries are evicted; in-flight entries are never
   * evicted. Defaults to 1000.
   */
  maxEntries?: number;
}

export interface ResolvedIdempotency {
  ttlMs: number;
  maxEntries: number;
}

export const DEFAULT_IDEMPOTENCY: ResolvedIdempotency = {
  ttlMs: 86_400_000,
  maxEntries: 1000,
};

/** The replayable part of a completed upstream response. */
export interface StoredIdempotentResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export interface IdempotencyStats {
  /** Entries currently held (completed + in-flight), after pruning. */
  entries: number;
  /** Entries whose first attempt is still executing. */
  inFlight: number;
  /** Responses stored for replay since construction. */
  stored: number;
  /** Retries answered from the store without an upstream call. */
  replays: number;
  /** Same-key/different-fingerprint rejections. */
  conflicts: number;
  /** Duplicates rejected while the first attempt was in flight. */
  inProgressRejections: number;
  /** Entries dropped because their TTL elapsed. */
  expirations: number;
  /** Completed entries evicted to enforce `maxEntries`. */
  evictions: number;
}

export type IdempotencyLookup =
  | { kind: "miss" }
  | { kind: "replay"; response: StoredIdempotentResponse }
  | { kind: "conflict" }
  | { kind: "in-progress" };

interface Entry {
  fingerprint: string;
  state: "in-flight" | "completed";
  response?: StoredIdempotentResponse;
  createdAt: number;
  expiresAt: number;
}

/**
 * Fingerprint of the operation an idempotency key stands for: method,
 * path (query stripped, matching routing), and the exact body bytes.
 * Any difference is a different operation.
 */
export function requestFingerprint(method: string, path: string, body: string): string {
  return createHash("sha256")
    .update(method, "utf8")
    .update("\n", "utf8")
    .update(path, "utf8")
    .update("\n", "utf8")
    .update(body, "utf8")
    .digest("hex");
}

export class IdempotencyStore {
  private readonly entries = new Map<string, Entry>();
  private stored = 0;
  private replays = 0;
  private conflicts = 0;
  private inProgressRejections = 0;
  private expirations = 0;
  private evictions = 0;

  constructor(private readonly config: ResolvedIdempotency) {}

  /**
   * Claim or resolve `scopeKey` for a request with `fingerprint`.
   * On a miss the scope is marked in-flight; the caller must later
   * call exactly one of `complete` / `release`.
   */
  begin(
    scopeKey: string,
    fingerprint: string,
    nowMs: number,
    ttlMs: number = this.config.ttlMs,
  ): IdempotencyLookup {
    this.pruneExpired(nowMs);
    const existing = this.entries.get(scopeKey);
    if (existing !== undefined) {
      if (existing.fingerprint !== fingerprint) {
        this.conflicts += 1;
        return { kind: "conflict" };
      }
      if (existing.state === "in-flight") {
        this.inProgressRejections += 1;
        return { kind: "in-progress" };
      }
      this.replays += 1;
      const stored = existing.response!;
      return {
        kind: "replay",
        response: { status: stored.status, headers: { ...stored.headers }, body: stored.body },
      };
    }
    this.enforceBound();
    this.entries.set(scopeKey, {
      fingerprint,
      state: "in-flight",
      createdAt: nowMs,
      expiresAt: nowMs + ttlMs,
    });
    return { kind: "miss" };
  }

  /** Store the completed response for replay. No-op if already released. */
  complete(
    scopeKey: string,
    fingerprint: string,
    response: StoredIdempotentResponse,
    nowMs: number,
    ttlMs: number = this.config.ttlMs,
  ): void {
    const existing = this.entries.get(scopeKey);
    if (existing === undefined || existing.fingerprint !== fingerprint) return;
    existing.state = "completed";
    existing.response = {
      status: response.status,
      headers: { ...response.headers },
      body: response.body,
    };
    // The replay window runs from completion, not from first sight.
    existing.expiresAt = nowMs + ttlMs;
    this.stored += 1;
  }

  /**
   * Drop an in-flight claim without storing a response (the attempt
   * failed or was rejected before executing), so the key can be
   * retried as a fresh execution.
   */
  release(scopeKey: string, fingerprint: string): void {
    const existing = this.entries.get(scopeKey);
    if (existing === undefined || existing.fingerprint !== fingerprint) return;
    if (existing.state === "in-flight") this.entries.delete(scopeKey);
  }

  stats(nowMs: number): IdempotencyStats {
    this.pruneExpired(nowMs);
    let inFlight = 0;
    for (const entry of this.entries.values()) {
      if (entry.state === "in-flight") inFlight += 1;
    }
    return {
      entries: this.entries.size,
      inFlight,
      stored: this.stored,
      replays: this.replays,
      conflicts: this.conflicts,
      inProgressRejections: this.inProgressRejections,
      expirations: this.expirations,
      evictions: this.evictions,
    };
  }

  private pruneExpired(nowMs: number): void {
    for (const [scopeKey, entry] of this.entries) {
      if (nowMs >= entry.expiresAt) {
        this.entries.delete(scopeKey);
        this.expirations += 1;
      }
    }
  }

  private enforceBound(): void {
    // Map iteration is insertion-ordered: evict oldest completed first.
    // In-flight entries are skipped — evicting one would silently
    // allow a duplicate execution, which is the failure this store
    // exists to prevent. If everything is in flight the bound is
    // exceeded until completions land; in-flight count is bounded by
    // concurrent requests, not by client key churn.
    while (this.entries.size >= this.config.maxEntries) {
      let evicted = false;
      for (const [scopeKey, entry] of this.entries) {
        if (entry.state === "completed") {
          this.entries.delete(scopeKey);
          this.evictions += 1;
          evicted = true;
          break;
        }
      }
      if (!evicted) return;
    }
  }
}
