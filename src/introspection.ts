import { createHash } from "node:crypto";

/**
 * OAuth 2.0 token introspection (RFC 7662) for opaque bearer tokens.
 *
 * JWTs verify locally (see `jwt.ts`), but many identity providers issue
 * opaque reference tokens whose validity — above all, revocation — only
 * the issuer knows. This module is the resource-server half of that
 * track: the caller injects the transport that asks the introspection
 * endpoint, and the gateway judges the answer fail-closed:
 *
 * - `active` must be a boolean; anything else (non-object body, missing
 *   or mistyped fields) is `INTROSPECTION_MALFORMED`, never a guess.
 * - `active: false` is `TOKEN_INACTIVE` (RFC 7662 does not distinguish
 *   revoked, expired, and unknown tokens, so neither do we). Negative
 *   answers are never cached and evict any cached positive entry, so a
 *   revocation the endpoint reports takes effect on that request.
 * - `active: true` answers are still cross-checked locally: `exp` in
 *   the past is `TOKEN_EXPIRED`, a future `nbf` is
 *   `TOKEN_NOT_YET_VALID`, and configured `iss`/`aud` allowlists must
 *   match — an endpoint (or a stale replica of one) saying "active"
 *   does not override the token's own lifetime.
 * - Positive answers are cached under the token's SHA-256 hash (the raw
 *   token is never stored), for at most `cacheTtlMs` and never past
 *   the token's `exp` — whichever ends first. That bound is the
 *   revocation latency of this track: a token revoked at the issuer
 *   may ride the cache until the bound, which is why the default TTL
 *   is short and `invalidate()` exists for revocation webhooks.
 *   Concurrent requests carrying the same token share one in-flight
 *   introspection (single-flight) instead of stampeding the endpoint.
 * - A transport failure (the injected function throws) is
 *   `INTROSPECTION_UNAVAILABLE` and fails closed: an unreachable
 *   endpoint never degrades into "probably fine".
 *
 * Honest boundary: the transport is caller-injected — this module
 * never opens a socket, never sees the client credentials the endpoint
 * usually requires, and cannot verify the endpoint is really the
 * issuer. Wiring `introspect` to an authenticated RFC 7662 endpoint
 * (form-encoded `token` POST, client auth, TLS) is the operator's
 * half of the contract.
 */

/** Caller-injected transport: ask the issuer about one token. */
export type IntrospectFn = (token: string) => Promise<unknown> | unknown;

export interface OAuthIntrospectionConfig {
  /**
   * Transport to the RFC 7662 introspection endpoint. Receives the raw
   * bearer token, returns the endpoint's parsed JSON body. Throwing
   * signals the endpoint is unreachable (`INTROSPECTION_UNAVAILABLE`).
   */
  introspect: IntrospectFn;
  /**
   * How long a positive answer may be cached, in milliseconds
   * (default 30_000). The effective cache lifetime is also bounded by
   * the token's `exp`. `0` disables caching (every request
   * introspects; revocation is immediate, endpoint load is maximal).
   */
  cacheTtlMs?: number;
  /** Maximum cached positive answers, LRU-evicted (default 1000). */
  maxCacheEntries?: number;
  /** Allowed `iss` values. Omit to accept any issuer. */
  issuer?: string | string[];
  /** Allowed `aud` values; the token's audience must intersect. Omit to accept any. */
  audience?: string | string[];
  /**
   * Clock-skew tolerance in seconds applied to `exp`/`nbf` (default 0).
   * A token is expired once `now >= exp + tolerance` and not yet valid
   * while `now + tolerance < nbf`.
   */
  clockToleranceSec?: number;
  /**
   * Introspection field carrying the caller's tenant id (default
   * `"tenant_id"`, an extension field many providers echo). When
   * present it must name a declared tenant; absent means the
   * gateway's `default` tenant.
   */
  tenantClaim?: string;
}

/** The verified identity an active introspection answer establishes. */
export interface OAuthIdentity {
  /** `sub`, falling back to `client_id` for client-credentials tokens. */
  subject: string;
  /** `client_id` the token was issued to, when the endpoint reports it. */
  clientId: string | undefined;
  /** Tenant field value, when present. */
  tenantId: string | undefined;
  /** Granted scopes parsed from the space-delimited `scope` field. */
  scopes: string[];
  /** The full introspection response, as returned by the endpoint. */
  claims: Record<string, unknown>;
  /** `exp` (seconds since epoch), when the endpoint reports it. */
  expiresAtSec: number | undefined;
  /** True when this answer came from the positive cache, not the endpoint. */
  fromCache: boolean;
}

export type IntrospectionErrorCode =
  | "TOKEN_INACTIVE"
  | "TOKEN_EXPIRED"
  | "TOKEN_NOT_YET_VALID"
  | "TOKEN_ISSUER_MISMATCH"
  | "TOKEN_AUDIENCE_MISMATCH"
  | "OAUTH_MISSING_SUBJECT"
  | "INTROSPECTION_MALFORMED"
  | "INTROSPECTION_UNAVAILABLE";

/** A presented token failed introspection. `code` is safe to return to clients. */
export class IntrospectionError extends Error {
  readonly code: IntrospectionErrorCode;
  /** 401 when the token is at fault, 503 when the endpoint is. */
  readonly httpStatus: 401 | 503;
  constructor(code: IntrospectionErrorCode, message: string) {
    super(message);
    this.name = "IntrospectionError";
    this.code = code;
    this.httpStatus =
      code === "INTROSPECTION_MALFORMED" || code === "INTROSPECTION_UNAVAILABLE"
        ? 503
        : 401;
  }
}

/** The introspection configuration itself is invalid; thrown at construction. */
export class IntrospectionConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IntrospectionConfigError";
  }
}

export interface OAuthIntrospectionStats {
  enabled: boolean;
  /** Requests authenticated by this track (cache hits included). */
  authenticated: number;
  /** Actual calls to the injected transport. */
  introspections: number;
  cacheHits: number;
  cacheMisses: number;
  /** Requests that joined an identical in-flight introspection. */
  coalesced: number;
  /** Positive entries currently cached. */
  cacheSize: number;
  cacheEvictions: number;
  /** Rejections by error code. */
  rejections: Record<string, number>;
}

export const DEFAULT_INTROSPECTION_CACHE_TTL_MS = 30_000;
export const DEFAULT_INTROSPECTION_MAX_CACHE_ENTRIES = 1000;

interface ResolvedConfig {
  introspect: IntrospectFn;
  cacheTtlMs: number;
  maxCacheEntries: number;
  issuers: ReadonlySet<string> | undefined;
  audiences: ReadonlySet<string> | undefined;
  clockToleranceSec: number;
  tenantClaim: string;
}

function resolveStringSet(
  value: string | string[] | undefined,
  where: string,
): ReadonlySet<string> | undefined {
  if (value === undefined) return undefined;
  const list = typeof value === "string" ? [value] : value;
  if (
    !Array.isArray(list) ||
    list.length === 0 ||
    list.some((v) => typeof v !== "string" || v.length === 0)
  ) {
    throw new IntrospectionConfigError(
      `${where} must be a non-empty string or a non-empty array of non-empty strings`,
    );
  }
  return new Set(list);
}

/** Validate an `OAuthIntrospectionConfig`; throws on any malformed field. */
export function resolveIntrospectionConfig(
  config: OAuthIntrospectionConfig,
): ResolvedConfig {
  if (typeof config !== "object" || config === null) {
    throw new IntrospectionConfigError("oauthIntrospection config must be an object");
  }
  if (typeof config.introspect !== "function") {
    throw new IntrospectionConfigError(
      "oauthIntrospection.introspect must be a function (the RFC 7662 transport)",
    );
  }
  const cacheTtlMs = config.cacheTtlMs ?? DEFAULT_INTROSPECTION_CACHE_TTL_MS;
  if (
    typeof cacheTtlMs !== "number" ||
    !Number.isFinite(cacheTtlMs) ||
    cacheTtlMs < 0
  ) {
    throw new IntrospectionConfigError(
      "oauthIntrospection.cacheTtlMs must be a finite number >= 0",
    );
  }
  const maxCacheEntries =
    config.maxCacheEntries ?? DEFAULT_INTROSPECTION_MAX_CACHE_ENTRIES;
  if (!Number.isInteger(maxCacheEntries) || maxCacheEntries < 1) {
    throw new IntrospectionConfigError(
      "oauthIntrospection.maxCacheEntries must be an integer >= 1",
    );
  }
  const clockToleranceSec = config.clockToleranceSec ?? 0;
  if (
    typeof clockToleranceSec !== "number" ||
    !Number.isFinite(clockToleranceSec) ||
    clockToleranceSec < 0
  ) {
    throw new IntrospectionConfigError(
      "oauthIntrospection.clockToleranceSec must be a finite number >= 0",
    );
  }
  const tenantClaim = config.tenantClaim ?? "tenant_id";
  if (typeof tenantClaim !== "string" || tenantClaim.length === 0) {
    throw new IntrospectionConfigError(
      "oauthIntrospection.tenantClaim must be a non-empty string",
    );
  }
  return {
    introspect: config.introspect,
    cacheTtlMs,
    maxCacheEntries,
    issuers: resolveStringSet(config.issuer, "oauthIntrospection.issuer"),
    audiences: resolveStringSet(config.audience, "oauthIntrospection.audience"),
    clockToleranceSec,
    tenantClaim,
  };
}

function malformed(message: string): IntrospectionError {
  return new IntrospectionError("INTROSPECTION_MALFORMED", message);
}

function optionalString(
  claims: Record<string, unknown>,
  name: string,
): string | undefined {
  const value = claims[name];
  if (value === undefined) return undefined;
  if (typeof value !== "string" || value.length === 0) {
    throw malformed(`introspection field "${name}" must be a non-empty string`);
  }
  return value;
}

function optionalNumber(
  claims: Record<string, unknown>,
  name: string,
): number | undefined {
  const value = claims[name];
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw malformed(
      `introspection field "${name}" must be a number (seconds since epoch)`,
    );
  }
  return value;
}

interface CacheEntry {
  identity: Omit<OAuthIdentity, "fromCache">;
  /** Cache valid while `nowMs < cachedUntilMs` (equality re-introspects). */
  cachedUntilMs: number;
}

/**
 * Stateful introspection client: positive-answer cache (hash-keyed,
 * TTL- and `exp`-bounded, LRU), single-flight coalescing, and named
 * fail-closed errors. One instance per gateway.
 */
export class TokenIntrospector {
  private readonly config: ResolvedConfig;
  private readonly cache = new Map<string, CacheEntry>();
  private readonly inFlight = new Map<string, Promise<OAuthIdentity>>();
  private readonly counters = {
    authenticated: 0,
    introspections: 0,
    cacheHits: 0,
    cacheMisses: 0,
    coalesced: 0,
    cacheEvictions: 0,
    rejections: {} as Record<string, number>,
  };

  constructor(config: OAuthIntrospectionConfig) {
    this.config = resolveIntrospectionConfig(config);
  }

  /**
   * Authenticate one opaque token at `nowMs` (the gateway's injectable
   * clock). Returns the identity on success; throws
   * `IntrospectionError` with a client-safe `code` on any failure.
   */
  async authenticate(token: string, nowMs: number): Promise<OAuthIdentity> {
    if (typeof token !== "string" || token.length === 0) {
      throw this.reject(
        new IntrospectionError("TOKEN_INACTIVE", "token is empty"),
      );
    }
    const key = createHash("sha256").update(token, "utf8").digest("hex");
    const cached = this.cache.get(key);
    if (cached !== undefined) {
      if (nowMs < cached.cachedUntilMs) {
        // LRU touch: re-insert as most-recently-used.
        this.cache.delete(key);
        this.cache.set(key, cached);
        this.counters.cacheHits += 1;
        this.counters.authenticated += 1;
        return { ...cached.identity, scopes: [...cached.identity.scopes], fromCache: true };
      }
      this.cache.delete(key);
    }
    const pending = this.inFlight.get(key);
    if (pending !== undefined) {
      this.counters.coalesced += 1;
      try {
        const identity = await pending;
        this.counters.authenticated += 1;
        return identity;
      } catch (err) {
        // The originator already counted this rejection; joiners share
        // the verdict without double-counting the endpoint's answer.
        throw err;
      }
    }
    this.counters.cacheMisses += 1;
    const flight = this.introspectAndJudge(token, key, nowMs);
    this.inFlight.set(key, flight);
    try {
      const identity = await flight;
      this.counters.authenticated += 1;
      return identity;
    } finally {
      if (this.inFlight.get(key) === flight) this.inFlight.delete(key);
    }
  }

  /**
   * Drop a token's cached positive answer (e.g. a revocation webhook
   * just named it). Returns true when an entry was present. The next
   * request carrying the token re-introspects immediately.
   */
  invalidate(token: string): boolean {
    if (typeof token !== "string" || token.length === 0) return false;
    const key = createHash("sha256").update(token, "utf8").digest("hex");
    return this.cache.delete(key);
  }

  /** Drop every cached positive answer. */
  clearCache(): void {
    this.cache.clear();
  }

  stats(): OAuthIntrospectionStats {
    return {
      enabled: true,
      authenticated: this.counters.authenticated,
      introspections: this.counters.introspections,
      cacheHits: this.counters.cacheHits,
      cacheMisses: this.counters.cacheMisses,
      coalesced: this.counters.coalesced,
      cacheSize: this.cache.size,
      cacheEvictions: this.counters.cacheEvictions,
      rejections: { ...this.counters.rejections },
    };
  }

  private reject(err: IntrospectionError): IntrospectionError {
    this.counters.rejections[err.code] =
      (this.counters.rejections[err.code] ?? 0) + 1;
    return err;
  }

  private async introspectAndJudge(
    token: string,
    key: string,
    nowMs: number,
  ): Promise<OAuthIdentity> {
    this.counters.introspections += 1;
    let body: unknown;
    try {
      body = await this.config.introspect(token);
    } catch {
      throw this.reject(
        new IntrospectionError(
          "INTROSPECTION_UNAVAILABLE",
          "token introspection endpoint is unavailable",
        ),
      );
    }
    let identity: Omit<OAuthIdentity, "fromCache">;
    try {
      identity = this.judge(body, nowMs);
    } catch (err) {
      if (err instanceof IntrospectionError) {
        // A negative or unusable answer evicts any cached positive:
        // the endpoint just told us this token is not (or no longer)
        // good, and the cache must not outvote it.
        this.cache.delete(key);
        throw this.reject(err);
      }
      throw err;
    }
    const ttlMs = this.cacheLifetimeMs(identity, nowMs);
    if (ttlMs > 0) {
      this.cache.delete(key);
      this.cache.set(key, { identity, cachedUntilMs: nowMs + ttlMs });
      while (this.cache.size > this.config.maxCacheEntries) {
        const oldest = this.cache.keys().next().value as string;
        this.cache.delete(oldest);
        this.counters.cacheEvictions += 1;
      }
    }
    return { ...identity, scopes: [...identity.scopes], fromCache: false };
  }

  /** Cache lifetime: the configured TTL, never past the token's `exp`. */
  private cacheLifetimeMs(
    identity: Omit<OAuthIdentity, "fromCache">,
    nowMs: number,
  ): number {
    let ttl = this.config.cacheTtlMs;
    if (identity.expiresAtSec !== undefined) {
      const untilExpMs =
        (identity.expiresAtSec + this.config.clockToleranceSec) * 1000 - nowMs;
      ttl = Math.min(ttl, untilExpMs);
    }
    return ttl;
  }

  /** Validate one introspection response body; throws named errors. */
  private judge(
    body: unknown,
    nowMs: number,
  ): Omit<OAuthIdentity, "fromCache"> {
    if (typeof body !== "object" || body === null || Array.isArray(body)) {
      throw malformed("introspection response must be a JSON object");
    }
    const claims = body as Record<string, unknown>;
    const active = claims["active"];
    if (typeof active !== "boolean") {
      throw malformed('introspection response must carry a boolean "active"');
    }
    if (!active) {
      // RFC 7662: when active is false, other fields are undefined —
      // judge nothing else, and never cache the negative.
      throw new IntrospectionError(
        "TOKEN_INACTIVE",
        "token is not active (revoked, expired, or unknown)",
      );
    }
    const nowSec = nowMs / 1000;
    const tolerance = this.config.clockToleranceSec;
    const exp = optionalNumber(claims, "exp");
    if (exp !== undefined && nowSec >= exp + tolerance) {
      throw new IntrospectionError(
        "TOKEN_EXPIRED",
        "token is expired (introspection exp is in the past)",
      );
    }
    const nbf = optionalNumber(claims, "nbf");
    if (nbf !== undefined && nowSec + tolerance < nbf) {
      throw new IntrospectionError(
        "TOKEN_NOT_YET_VALID",
        "token is not yet valid (introspection nbf is in the future)",
      );
    }
    optionalNumber(claims, "iat"); // shape-checked when present, not enforced
    const issuer = optionalString(claims, "iss");
    if (
      this.config.issuers !== undefined &&
      (issuer === undefined || !this.config.issuers.has(issuer))
    ) {
      throw new IntrospectionError(
        "TOKEN_ISSUER_MISMATCH",
        `issuer "${issuer ?? "(missing)"}" is not accepted`,
      );
    }
    const audienceClaim = claims["aud"];
    let audiences: string[] = [];
    if (typeof audienceClaim === "string") {
      audiences = [audienceClaim];
    } else if (Array.isArray(audienceClaim)) {
      if (audienceClaim.some((a) => typeof a !== "string")) {
        throw malformed('introspection field "aud" must be a string or an array of strings');
      }
      audiences = audienceClaim as string[];
    } else if (audienceClaim !== undefined) {
      throw malformed('introspection field "aud" must be a string or an array of strings');
    }
    if (
      this.config.audiences !== undefined &&
      !audiences.some((a) => this.config.audiences!.has(a))
    ) {
      throw new IntrospectionError(
        "TOKEN_AUDIENCE_MISMATCH",
        "token audience does not include this gateway",
      );
    }
    const scopeValue = claims["scope"];
    if (scopeValue !== undefined && typeof scopeValue !== "string") {
      throw malformed('introspection field "scope" must be a space-delimited string');
    }
    const scopes =
      typeof scopeValue === "string"
        ? scopeValue.split(/\s+/).filter((s) => s.length > 0)
        : [];
    const subject = optionalString(claims, "sub");
    const clientId = optionalString(claims, "client_id");
    optionalString(claims, "token_type");
    optionalString(claims, "username");
    optionalString(claims, "jti");
    const tenantId = optionalString(claims, this.config.tenantClaim);
    const principal = subject ?? clientId;
    if (principal === undefined) {
      throw new IntrospectionError(
        "OAUTH_MISSING_SUBJECT",
        'active token carries neither "sub" nor "client_id"',
      );
    }
    return {
      subject: principal,
      clientId,
      tenantId,
      scopes,
      claims: { ...claims },
      expiresAtSec: exp,
    };
  }
}
