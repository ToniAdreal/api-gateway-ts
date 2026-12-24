import { createHash } from "node:crypto";

/**
 * Per-route HTTP response caching with conditional requests, declared
 * on a route and resolved once at construction.
 *
 *   cache: {
 *     ttlMs: 60_000,
 *     maxEntries: 512,
 *     varyHeaders: ["accept-language"],
 *     cachePrivateResponses: false,
 *   }
 *
 * Semantics follow RFC 9111 (caching) and RFC 9110 §13 (conditional
 * requests) for the subset a gateway can honestly implement:
 *
 * - Only `GET` responses are stored, keyed by method + full path
 *   (query string included) + the values of the declared
 *   `varyHeaders`. A fresh entry is served without touching the
 *   upstream, the quota, the breaker, or the token bucket — but only
 *   after authentication, route permission, ban, and version gates,
 *   so a cached body never leaks to a caller who could not have
 *   fetched it live.
 * - Every cacheable response carries a strong `ETag` (SHA-256 of the
 *   body, unless the upstream supplied its own validator, which is
 *   kept verbatim). `If-None-Match` is judged with the weak
 *   comparison function RFC 9110 mandates for that header, `*`
 *   included; a match answers `304` with an empty body, on a cache
 *   hit and on a fresh upstream answer alike.
 * - Private responses are excluded by default: a request carrying
 *   `Authorization` or `Cookie`, or a response carrying
 *   `Set-Cookie`, is never stored — the cache is shared across
 *   callers, so storing a personalized body would serve it to the
 *   next caller. `cachePrivateResponses: true` is the explicit,
 *   named override for routes whose upstream is known to ignore
 *   those headers. An upstream `Cache-Control: no-store | private |
 *   no-cache` is always respected, override or not, as is a
 *   `Vary: *` or a `Vary` naming headers outside the declared
 *   `varyHeaders` (the gateway cannot key what it did not declare).
 * - Invalidation is TTL expiry only: an entry stored at T is fresh
 *   strictly before T + ttlMs and expired at the exact instant.
 *   There is no purge API and no stale-while-revalidate.
 *
 * Honest boundary: the cache is process-local. Multiple gateway
 * instances do not share entries, so hit rates and invalidation
 * lag differ per instance; routes whose upstream personalizes by
 * API key or tenant must not enable caching unless the response is
 * caller-independent (the private-response exclusion covers
 * `Authorization`/`Cookie` personalization, not key-based
 * personalization the gateway cannot see).
 */

export interface CacheConfig {
  /** Freshness lifetime of a stored response, in milliseconds. */
  ttlMs: number;
  /** Bounded store size per route (LRU eviction). Default 512. */
  maxEntries?: number;
  /**
   * Request headers whose values partition the cache key (e.g.
   * `accept-language`). Credential headers (`authorization`,
   * `cookie`, `x-api-key`, `idempotency-key`) are rejected: varying
   * on a credential would store per-caller bodies in a shared cache.
   */
  varyHeaders?: string[];
  /**
   * Explicit override: store responses to requests carrying
   * `Authorization`/`Cookie` and responses carrying `Set-Cookie`.
   * Default false (private responses are never stored). Upstream
   * `Cache-Control: no-store | private | no-cache` is respected
   * even when this is true.
   */
  cachePrivateResponses?: boolean;
  /**
   * Upstream statuses eligible for storage. Default `[200]`.
   * Each must be an integer in 200-299.
   */
  cacheableStatuses?: number[];
}

/** A validated cache policy with defaults applied. */
export interface ResolvedCachePolicy {
  ttlMs: number;
  maxEntries: number;
  /** Lowercase, deduplicated, declaration order. */
  varyHeaders: string[];
  cachePrivateResponses: boolean;
  cacheableStatuses: number[];
}

export class CacheConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CacheConfigError";
  }
}

const KNOWN_KEYS = new Set([
  "ttlMs",
  "maxEntries",
  "varyHeaders",
  "cachePrivateResponses",
  "cacheableStatuses",
]);

const CREDENTIAL_HEADERS = new Set([
  "authorization",
  "cookie",
  "x-api-key",
  "idempotency-key",
]);

const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9a-z]+$/;

export function resolveCachePolicy(
  config: CacheConfig,
  where: string,
): ResolvedCachePolicy {
  if (typeof config !== "object" || config === null || Array.isArray(config)) {
    throw new CacheConfigError(`${where}: cache must be an object`);
  }
  for (const key of Object.keys(config)) {
    if (!KNOWN_KEYS.has(key)) {
      throw new CacheConfigError(`${where}: unknown cache option "${key}"`);
    }
  }
  if (
    typeof config.ttlMs !== "number" ||
    !Number.isFinite(config.ttlMs) ||
    config.ttlMs <= 0
  ) {
    throw new CacheConfigError(`${where}: ttlMs must be a positive finite number`);
  }
  const maxEntries = config.maxEntries ?? 512;
  if (!Number.isInteger(maxEntries) || maxEntries < 1) {
    throw new CacheConfigError(`${where}: maxEntries must be an integer >= 1`);
  }
  const varyHeaders: string[] = [];
  if (config.varyHeaders !== undefined) {
    if (!Array.isArray(config.varyHeaders)) {
      throw new CacheConfigError(`${where}: varyHeaders must be an array of header names`);
    }
    for (const raw of config.varyHeaders) {
      if (typeof raw !== "string" || raw.length === 0) {
        throw new CacheConfigError(`${where}: varyHeaders entries must be non-empty strings`);
      }
      const name = raw.toLowerCase();
      if (!HEADER_NAME.test(name)) {
        throw new CacheConfigError(`${where}: invalid vary header name "${raw}"`);
      }
      if (CREDENTIAL_HEADERS.has(name)) {
        throw new CacheConfigError(
          `${where}: varyHeaders must not name the credential header "${name}" (per-caller bodies do not belong in a shared cache)`,
        );
      }
      if (!varyHeaders.includes(name)) varyHeaders.push(name);
    }
  }
  if (
    config.cachePrivateResponses !== undefined &&
    typeof config.cachePrivateResponses !== "boolean"
  ) {
    throw new CacheConfigError(`${where}: cachePrivateResponses must be a boolean`);
  }
  let cacheableStatuses = [200];
  if (config.cacheableStatuses !== undefined) {
    if (
      !Array.isArray(config.cacheableStatuses) ||
      config.cacheableStatuses.length === 0 ||
      config.cacheableStatuses.some(
        (s) => !Number.isInteger(s) || s < 200 || s > 299,
      )
    ) {
      throw new CacheConfigError(
        `${where}: cacheableStatuses must be a non-empty array of integers in 200-299`,
      );
    }
    cacheableStatuses = [...new Set(config.cacheableStatuses)];
  }
  return {
    ttlMs: config.ttlMs,
    maxEntries,
    varyHeaders,
    cachePrivateResponses: config.cachePrivateResponses ?? false,
    cacheableStatuses,
  };
}

/** Strong validator for a response body: `"<sha256-hex>"`. */
export function strongEtag(body: string): string {
  return `"${createHash("sha256").update(body, "utf8").digest("hex")}"`;
}

/**
 * RFC 9110 §13.1.2: `If-None-Match` uses the weak comparison
 * function — `W/"x"` matches `"x"` — and `*` matches any current
 * representation. Malformed list entries simply never match.
 */
export function ifNoneMatchMatches(
  headerValue: string | undefined,
  etag: string,
): boolean {
  if (headerValue === undefined) return false;
  const opaque = (tag: string): string => tag.trim().replace(/^W\//, "");
  const target = opaque(etag);
  for (const candidate of headerValue.split(",")) {
    const trimmed = candidate.trim();
    if (trimmed === "*") return true;
    if (trimmed.length > 0 && opaque(trimmed) === target) return true;
  }
  return false;
}

/**
 * Why a response must not enter the shared cache, or `undefined`
 * when it may be stored. `private` is the Authorization/Cookie/
 * Set-Cookie exclusion (overridable by named config); the rest are
 * upstream directives the gateway always honors.
 */
export type CacheSkipReason = "private" | "no-store" | "vary";

export function cacheSkipReason(
  policy: ResolvedCachePolicy,
  requestHeaders: Record<string, string>,
  responseHeaders: Record<string, string>,
): CacheSkipReason | undefined {
  const lower: Record<string, string> = {};
  for (const [name, value] of Object.entries(responseHeaders)) {
    lower[name.toLowerCase()] = value;
  }
  const directives = (lower["cache-control"] ?? "")
    .split(",")
    .map((d) => d.trim().toLowerCase().split("=")[0] ?? "");
  if (
    directives.includes("no-store") ||
    directives.includes("private") ||
    directives.includes("no-cache")
  ) {
    return "no-store";
  }
  const vary = lower["vary"];
  if (vary !== undefined) {
    for (const token of vary.split(",")) {
      const name = token.trim().toLowerCase();
      if (name.length === 0) continue;
      if (name === "*" || !policy.varyHeaders.includes(name)) return "vary";
    }
  }
  if (!policy.cachePrivateResponses) {
    if (
      requestHeaders["authorization"] !== undefined ||
      requestHeaders["cookie"] !== undefined ||
      lower["set-cookie"] !== undefined
    ) {
      return "private";
    }
  }
  return undefined;
}

/** Cache key: method + full path (query included) + vary values. */
export function cacheKeyFor(
  policy: ResolvedCachePolicy,
  method: string,
  rawPath: string,
  requestHeaders: Record<string, string>,
): string {
  const parts = [method.toUpperCase(), rawPath];
  for (const name of policy.varyHeaders) {
    parts.push(`${name}=${requestHeaders[name] ?? ""}`);
  }
  return parts.join("\n");
}

export interface CachedResponse {
  status: number;
  /** Upstream headers as stored (gateway decision headers excluded). */
  headers: Record<string, string>;
  body: string;
  etag: string;
  storedAtMs: number;
  expiresAtMs: number;
}

/**
 * Bounded LRU store for one route. Freshness is judged against the
 * caller's clock: an entry is expired at its exact expiry instant.
 */
export class ResponseCacheStore {
  private readonly entries = new Map<string, CachedResponse>();
  private expirations = 0;
  private evictions = 0;

  constructor(private readonly policy: ResolvedCachePolicy) {}

  get(key: string, nowMs: number): CachedResponse | undefined {
    const entry = this.entries.get(key);
    if (entry === undefined) return undefined;
    if (nowMs >= entry.expiresAtMs) {
      this.entries.delete(key);
      this.expirations += 1;
      return undefined;
    }
    // LRU touch: re-insert so eviction order tracks recent use.
    this.entries.delete(key);
    this.entries.set(key, entry);
    return entry;
  }

  set(key: string, entry: CachedResponse, nowMs: number): void {
    // Prune expired entries before evicting live ones.
    for (const [k, v] of this.entries) {
      if (nowMs >= v.expiresAtMs) {
        this.entries.delete(k);
        this.expirations += 1;
      }
    }
    this.entries.delete(key);
    this.entries.set(key, entry);
    while (this.entries.size > this.policy.maxEntries) {
      const oldest = this.entries.keys().next().value as string;
      this.entries.delete(oldest);
      this.evictions += 1;
    }
  }

  stats(nowMs: number): { entries: number; expirations: number; evictions: number } {
    let live = 0;
    for (const entry of this.entries.values()) {
      if (nowMs < entry.expiresAtMs) live += 1;
    }
    return { entries: live, expirations: this.expirations, evictions: this.evictions };
  }
}

/** Per-route cache counters, as exposed to operators. */
export interface CacheRouteStats {
  route: string;
  ttlMs: number;
  maxEntries: number;
  varyHeaders: string[];
  cachePrivateResponses: boolean;
  /** Live (unexpired) entries currently stored. */
  entries: number;
  hits: number;
  misses: number;
  /** Conditional requests answered 304 (hit or fresh upstream). */
  notModified: number;
  stores: number;
  /** Responses kept out of the cache as private (no override). */
  privateSkips: number;
  /** Responses kept out by upstream no-store/private/no-cache. */
  noStoreSkips: number;
  /** Responses kept out by an undeclared upstream Vary. */
  varySkips: number;
  expirations: number;
  evictions: number;
}
