import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  assertValidJsonSchema,
  generateOpenApi,
  SchemaConfigError,
  validateAgainstSchema,
  type JsonSchema,
  type OpenApiDocument,
  type OpenApiInfo,
  type SchemaViolation,
} from "./openapi.js";
import {
  ContractConfigError,
  resolveContract,
  validateContract,
  type ContractRouteStats,
  type CoercedParameters,
  type ResolvedContract,
  type RouteParameter,
} from "./contract.js";
import {
  CircuitBreaker,
  DEFAULT_RESILIENCE,
  isIdempotentMethod,
  retryDelayMs,
  type CircuitSnapshot,
  type ResilienceConfig,
} from "./resilience.js";
import {
  DEFAULT_IDEMPOTENCY,
  IdempotencyStore,
  requestFingerprint,
  type IdempotencyConfig,
  type IdempotencyStats,
  type ResolvedIdempotency,
} from "./idempotency.js";
import {
  DEFAULT_TENANT_ID,
  QuotaConfigError,
  quotaHeaders,
  resolveTenants,
  TenantQuotaTracker,
  type TenantConfig,
  type TenantQuotaSnapshot,
  type TenantUsage,
} from "./quota.js";
import {
  JwtConfigError,
  JwtVerificationError,
  resolveJwtConfig,
  verifyJwt,
  type JwtConfig,
  type JwtIdentity,
  type ResolvedJwtConfig,
} from "./jwt.js";
import {
  authenticateClientCertificate,
  certificateExpiryHeaders,
  MtlsAuthError,
  MtlsConfigError,
  resolveMtlsConfig,
  type ClientCertificateMetadata,
  type MtlsConfig,
  type MtlsIdentity,
  type MtlsStats,
  type ResolvedMtlsConfig,
} from "./mtls.js";
import {
  IntrospectionConfigError,
  IntrospectionError,
  TokenIntrospector,
  type OAuthIdentity,
  type OAuthIntrospectionConfig,
  type OAuthIntrospectionStats,
} from "./introspection.js";
import {
  CorsConfigError,
  corsActualHeaders,
  judgeCorsPreflight,
  matchCorsOrigin,
  resolveCorsPolicy,
  type CorsConfig,
  type CorsRouteStats,
  type ResolvedCorsPolicy,
} from "./cors.js";
import {
  DeprecationConfigError,
  deprecationHeaders,
  resolveRouteVersion,
  routeVersionSnapshot,
  routeVersionState,
  type ResolvedRouteVersion,
  type RouteVersionConfig,
  type RouteVersionSnapshot,
} from "./deprecation.js";
import {
  CacheConfigError,
  ResponseCacheStore,
  cacheKeyFor,
  cacheSkipReason,
  ifNoneMatchMatches,
  resolveCachePolicy,
  strongEtag,
  type CacheConfig,
  type CacheRouteStats,
  type ResolvedCachePolicy,
} from "./cache.js";
import {
  formatTraceparent,
  resolveTraceContext,
  resolveTracingPolicy,
  TracingConfigError,
  type ResolvedTracingPolicy,
  type TraceContext,
  type TracingConfig,
  type TracingStats,
} from "./tracing.js";
import {
  CompressionConfigError,
  compressionSkipReason,
  emptyCompressionSkips,
  gzipResponse,
  negotiateEncoding,
  resolveCompressionPolicy,
  withAcceptEncodingVary,
  type CompressionConfig,
  type CompressionRouteStats,
  type CompressionSkipReason,
  type EncodingNegotiation,
  type ResolvedCompressionPolicy,
} from "./compression.js";
import {
  PoolConfigError,
  resolvePoolConfig,
  UpstreamPool,
  type PoolConfig,
  type PoolSnapshot,
} from "./pool.js";
import {
  IpAccessConfigError,
  judgeIpAccess,
  resolveIpAccessPolicy,
  type IpAccessConfig,
  type IpAccessRouteStats,
  type ResolvedIpAccessPolicy,
} from "./ip-access.js";
import {
  disabledFairQueueSnapshot,
  FairQueueConfigError,
  FairQueueScheduler,
  resolveFairQueueConfig,
  type FairQueueConfig,
  type FairQueueSnapshot,
} from "./fair-queue.js";
import {
  CanaryConfigError,
  CanarySplit,
  resolveCanaryConfig,
  type CanaryConfig,
  type CanarySnapshot,
  type CanaryVariant,
} from "./canary.js";
import {
  analyzeGraphQLQuery,
  GraphQLConfigError,
  resolveGraphQLConfig,
  type GraphQLQueryMetrics,
  type GraphQLRouteConfig,
  type GraphQLRouteStats,
  type ResolvedGraphQLConfig,
} from "./graphql.js";

export {
  cidrContains,
  IpAccessConfigError,
  judgeIpAccess,
  parseCidr,
  parseIpAddress,
  resolveIpAccessPolicy,
  MAX_IP_ACCESS_RANGES,
  type CidrRange,
  type ForwardedHandling,
  type IpAccessConfig,
  type IpAccessReason,
  type IpAccessRouteStats,
  type IpAccessVerdict,
  type ParsedIp,
  type ResolvedIpAccessPolicy,
} from "./ip-access.js";
export {
  CanaryConfigError,
  CanarySplit,
  cohortBucket,
  resolveCanaryConfig,
  variantForBucket,
  BUCKETS_PER_PERCENT,
  COHORT_BUCKETS,
  type CanaryConfig,
  type CanarySnapshot,
  type CanaryVariant,
  type ResolvedCanaryConfig,
  type VariantStats,
} from "./canary.js";
export {
  disabledFairQueueSnapshot,
  FairQueueConfigError,
  FairQueueScheduler,
  resolveFairQueueConfig,
  type FairQueueAdmission,
  type FairQueueConfig,
  type FairQueueSnapshot,
  type FairQueueTenantStats,
  type ResolvedFairQueueConfig,
} from "./fair-queue.js";
export {
  formatTraceparent,
  newSpanId,
  newTraceId,
  parseTraceparent,
  resolveTraceContext,
  resolveTracingPolicy,
  TracingConfigError,
  type ParsedTraceparent,
  type ResolvedTracingPolicy,
  type TraceContext,
  type TraceSource,
  type TracingConfig,
  type TracingStats,
} from "./tracing.js";
export {
  CompressionConfigError,
  compressionSkipReason,
  gzipResponse,
  isCompressibleContentType,
  negotiateEncoding,
  parseAcceptEncoding,
  resolveCompressionPolicy,
  weakenEtag,
  withAcceptEncodingVary,
  DEFAULT_COMPRESSIBLE_CONTENT_TYPES,
  type CompressionConfig,
  type CompressionRouteStats,
  type CompressionSkipReason,
  type EncodingNegotiation,
  type NegotiatedEncoding,
  type ResolvedCompressionPolicy,
} from "./compression.js";
export {
  PoolConfigError,
  resolvePoolConfig,
  UpstreamPool,
  type PoolConfig,
  type PoolMemberConfig,
  type PoolMemberSnapshot,
  type PoolMemberState,
  type PoolSnapshot,
  type PoolStrategy,
  type ResolvedPoolConfig,
  type ResolvedPoolMember,
} from "./pool.js";
export {
  CorsConfigError,
  corsActualHeaders,
  judgeCorsPreflight,
  matchCorsOrigin,
  resolveCorsPolicy,
  DEFAULT_CORS_ALLOWED_HEADERS,
  DEFAULT_CORS_EXPOSED_HEADERS,
  type CorsConfig,
  type CorsOriginPattern,
  type CorsPreflightVerdict,
  type CorsRouteStats,
  type ResolvedCorsPolicy,
} from "./cors.js";
export {
  CacheConfigError,
  ResponseCacheStore,
  cacheKeyFor,
  cacheSkipReason,
  ifNoneMatchMatches,
  resolveCachePolicy,
  strongEtag,
  type CacheConfig,
  type CacheRouteStats,
  type CacheSkipReason,
  type CachedResponse,
  type ResolvedCachePolicy,
} from "./cache.js";
export {
  DeprecationConfigError,
  deprecationHeaders,
  resolveRouteVersion,
  routeVersionSnapshot,
  routeVersionState,
  type ResolvedRouteVersion,
  type RouteVersionConfig,
  type RouteVersionSnapshot,
  type RouteVersionState,
} from "./deprecation.js";
export {
  assertValidJsonSchema,
  generateOpenApi,
  SchemaConfigError,
  validateAgainstSchema,
  type JsonSchema,
  type JsonSchemaType,
  type OpenApiDocument,
  type OpenApiInfo,
  type OpenApiRoute,
  type SchemaViolation,
} from "./openapi.js";

export {
  ContractConfigError,
  resolveContract,
  validateContract,
  type ContractRouteStats,
  type ContractViolation,
  type CoercedParameters,
  type ParameterLocation,
  type ResolvedContract,
  type ResolvedRouteParameter,
  type RouteParameter,
} from "./contract.js";
export {
  CircuitBreaker,
  DEFAULT_RESILIENCE,
  isIdempotentMethod,
  retryDelayMs,
  type CircuitSnapshot,
  type CircuitState,
  type ResilienceConfig,
} from "./resilience.js";

export {
  DEFAULT_IDEMPOTENCY,
  IdempotencyStore,
  requestFingerprint,
  type IdempotencyConfig,
  type IdempotencyLookup,
  type IdempotencyStats,
  type ResolvedIdempotency,
  type StoredIdempotentResponse,
} from "./idempotency.js";

export {
  DEFAULT_TENANT_ID,
  QuotaConfigError,
  quotaHeaders,
  resolveTenants,
  TenantQuotaTracker,
  type QuotaCheck,
  type QuotaOveragePolicy,
  type ResolvedTenant,
  type ResolvedTenantQuota,
  type TenantConfig,
  type TenantKeyUsage,
  type TenantQuotaConfig,
  type TenantQuotaSnapshot,
  type TenantUsage,
} from "./quota.js";

export {
  JwtConfigError,
  JwtVerificationError,
  resolveJwtConfig,
  verifyJwt,
  type JwtAlgorithm,
  type JwtConfig,
  type JwtErrorCode,
  type JwtIdentity,
  type Jwk,
  type JwksDocument,
  type ResolvedJwtConfig,
} from "./jwt.js";
export {
  IntrospectionConfigError,
  IntrospectionError,
  resolveIntrospectionConfig,
  TokenIntrospector,
  DEFAULT_INTROSPECTION_CACHE_TTL_MS,
  DEFAULT_INTROSPECTION_MAX_CACHE_ENTRIES,
  type IntrospectionErrorCode,
  type IntrospectFn,
  type OAuthIdentity,
  type OAuthIntrospectionConfig,
  type OAuthIntrospectionStats,
} from "./introspection.js";

export {
  authenticateClientCertificate,
  certificateExpiryHeaders,
  MtlsAuthError,
  MtlsConfigError,
  normalizeFingerprint256,
  resolveMtlsConfig,
  DEFAULT_CERT_EXPIRY_WARNING_MS,
  type ClientCertificateMetadata,
  type MtlsBinding,
  type MtlsConfig,
  type MtlsErrorCode,
  type MtlsIdentity,
  type MtlsStats,
  type ResolvedMtlsBinding,
  type ResolvedMtlsConfig,
} from "./mtls.js";
export {
  analyzeGraphQLQuery,
  GraphQLConfigError,
  resolveGraphQLConfig,
  type GraphQLQueryMetrics,
  type GraphQLRejectionCode,
  type GraphQLRouteConfig,
  type GraphQLRouteStats,
  type GraphQLVerdict,
  type ResolvedGraphQLConfig,
} from "./graphql.js";

/**
 * api-gateway-ts core.
 *
 * A route-table reverse-proxy core with five cross-cutting concerns, each
 * pinned by behavior tests:
 *
 * 1. API-key auth — keys are stored only as SHA-256 hashes, compared in
 *    constant time, and bound to the route prefixes they may call.
 *    Rotation mints a successor credential under the same principal
 *    (metering, buckets, bans, and quota attribution do not move) and
 *    keeps the predecessor valid for a bounded grace window; after it,
 *    the old key is `401 KEY_ROTATED_OUT`, and a revoked key is
 *    `401 KEY_REVOKED` — both named and counted, unlike an unknown key.
 * 2. Rate limiting — a token bucket per (key, route) pair with refill math
 *    driven by an injectable clock, so tests advance time instead of
 *    sleeping. Over-limit requests get 429 + `Retry-After`.
 * 3. Usage metering — per-key counters plus one JSONL log entry per gateway
 *    decision, queryable through the admin surface.
 * 4. Abuse detection — a burst-rate heuristic and an upstream-error-rate
 *    heuristic, either of which temporarily bans the key with a reason code.
 *    Bans expire on their own; attempts made while banned do not extend them.
 * 5. Upstream resilience (opt-in per route) — a circuit breaker that
 *    fast-fails while an upstream is failing, a per-attempt timeout whose
 *    AbortSignal reaches the upstream handler, and bounded retries with
 *    exponential backoff for idempotent methods only. Clock, sleep, and
 *    jitter randomness are all injectable, so the whole state machine is
 *    tested deterministically. See `resilience.ts`.
 * 6. Request contracts — a route may declare a `requestSchema` (a JSON
 *    Schema subset). Bodies are validated before forwarding and rejected
 *    with `422 SCHEMA_VIOLATION` naming the offending field paths; the
 *    same declaration is emitted into the generated OpenAPI 3.1 document
 *    (`GET /openapi.json`), so the published spec cannot drift from
 *    enforcement. See `openapi.ts`.
 * 7. Idempotency-Key dedupe (opt-in per route) — a retry carrying the
 *    same `Idempotency-Key` and the same request fingerprint replays
 *    the stored response instead of re-executing, so a client that
 *    timed out can safely retry a POST. Same key with a different
 *    fingerprint is `422 IDEMPOTENCY_KEY_REUSED`; a duplicate arriving
 *    mid-execution is `409 IDEMPOTENCY_IN_PROGRESS`. See
 *    `idempotency.ts`.
 * 8. Multi-tenant quotas — every key belongs to a tenant (keys without
 *    one land in the unlimited `default` tenant). A tenant may carry a
 *    per-window admitted-request quota: hard quotas reject over-quota
 *    requests with `429 QUOTA_EXCEEDED` before the token bucket, soft
 *    quotas admit and mark them `x-quota-exceeded: true`. Quota counts
 *    only requests admitted toward an upstream, so schema, breaker,
 *    and rate-limit rejections never consume it. See `quota.ts`.
 * 9. JWT bearer auth (opt-in per route) — routes may require an OAuth
 *    2.0 JWT (`auth: "jwt"`), accept either credential
 *    (`auth: "either"`), or keep the default API-key track. Tokens
 *    verify against injected JWKS/secrets (HS256 + RS256, `kid`
 *    selection, algorithm-confusion rejection, iss/aud/exp/nbf
 *    validation); a route's `requiredScopes` gates on the token's
 *    scope claim (`403 INSUFFICIENT_SCOPE`), and the token's tenant
 *    claim binds quota attribution. JWT callers meter, rate-limit,
 *    and ban under the principal id `jwt:<sub>`, alongside API keys.
 *    See `jwt.ts`.
 * 10. CORS policy (opt-in per route) — browser preflights are
 *    answered by the gateway before authentication (they carry no
 *    credentials), actual responses from allowed origins carry
 *    `Access-Control-Allow-Origin` + `Vary: Origin`, and unsafe
 *    combinations (credentials with a `*` origin) fail closed at
 *    construction. See `cors.ts`.
 * 11. Response cache (opt-in per route) — cacheable `GET` responses
 *    are stored under a per-route TTL with a strong `ETag`, served
 *    fresh without consuming quota, breaker, or bucket, and judged
 *    against `If-None-Match` for `304` answers. Private responses
 *    (Authorization/Cookie/Set-Cookie) are excluded unless the
 *    route explicitly opts in by name. See `cache.ts`.
 * 12. W3C trace-context propagation — inbound `traceparent` is
 *    validated and propagated with a fresh child span id for the
 *    upstream hop; absent or malformed headers start a new trace
 *    (malformed is counted, never rejected). The trace id lands on
 *    the usage log, gateway error bodies, and the response
 *    `traceparent` header. Propagation only: no span collection or
 *    export. See `tracing.ts`.
 * 13. Response compression (opt-in per route or gateway-wide) —
 *    `Accept-Encoding` is negotiated with q-values (gzip vs
 *    identity; neither acceptable is a `406` judged after auth and
 *    before the upstream), eligible bodies are gzipped with
 *    `Vary: Accept-Encoding`, a corrected `Content-Length`, and a
 *    weakened `ETag`, and named exclusions (no-transform,
 *    already-encoded, partial content, Set-Cookie, too small,
 *    non-allowlisted type) stay identity and are counted. The
 *    upstream is asked for identity, so cache/idempotency stores
 *    keep the identity body. See `compression.ts`.
 * 14. Upstream pool load balancing (opt-in per route) — a route may
 *    bind a pool of weighted upstream members instead of one
 *    handler, selected by smooth weighted round-robin or
 *    least-connections. Passive health ejects a member after
 *    consecutive attempt failures and returns it under slow start;
 *    retries move to a different member, the circuit breaker stays
 *    per route, and a fully ejected pool answers a named
 *    `503 UPSTREAM_POOL_EXHAUSTED`. See `pool.ts`.
 * 15. Canary traffic splitting (opt-in per route) — a route may
 *    declare a canary variant (single upstream or its own pool)
 *    receiving a deterministic principal cohort: assignment is a
 *    pure hash of (salt, route, principal), so the same caller
 *    always lands on the same variant and raising the percent is
 *    monotone. The percent ramps at runtime through the admin
 *    surface (fail-closed), metering counts requests/errors per
 *    variant, and a fully ejected canary pool answers a named
 *    `503 CANARY_POOL_EXHAUSTED` instead of silently falling back
 *    to stable unless the route explicitly opts into fallback.
 *    See `canary.ts`.
 * 16. CIDR access control (opt-in per route or gateway-wide) —
 *    IPv4/IPv6 allow/deny ranges judged before authentication
 *    (deny wins, route allow replaces gateway allow, denies
 *    accumulate, `{ enabled: false }` opts a route out).
 *    `X-Forwarded-For` is believed only from a declared trusted
 *    proxy peer, walked right to left past trusted hops; a
 *    spoofed header from an untrusted peer is ignored whole.
 *    Denials are a named `403 IP_NOT_ALLOWED`, metered
 *    unattributed. See `ip-access.ts`.
 * 17. mTLS client-certificate auth (opt-in per route) — routes may
 *    require a client certificate (`auth: "mtls"`); `"either"` also
 *    accepts one. The TLS terminator verifies the chain and supplies
 *    verified metadata on the request object (never a header); the
 *    gateway binds fingerprint/SAN to tenant + scopes and judges
 *    expiry, revocation snapshot, and issuer allowlist fail-closed
 *    with named `CERT_*` codes. Presenting a second credential kind
 *    alongside a certificate is `401 AUTH_METHOD_MIXED`. See
 *    `mtls.ts`.
 * 18. OAuth token introspection (opt-in per route) — routes may
 *    require an opaque bearer token (`auth: "oauth"`) validated
 *    against the issuer's RFC 7662 introspection endpoint through a
 *    caller-injected transport, so revocation is honored instead of
 *    riding to expiry. Positive answers cache under the token's hash
 *    for at most the configured TTL and never past the token's
 *    `exp`; negative answers are never cached and evict positives;
 *    an unreachable or malformed endpoint fails closed
 *    (`503 INTROSPECTION_UNAVAILABLE` / `INTROSPECTION_MALFORMED`).
 *    `"either"` routes accept introspected tokens alongside API keys
 *    and JWTs (JWT-shaped tokens go to the JWT track when it is
 *    configured, never falling back to introspection). Callers meter
 *    under `oauth:<sub>` (or `oauth:<client_id>`). See
 *    `introspection.ts`.
 *
 * The gateway is transport-agnostic: `handle()` takes a plain request object
 * and returns a plain response object. `server.ts` adapts it to `node:http`.
 */

export interface GatewayRequest {
  method: string;
  /** Path, optionally with a query string (the query is ignored for routing). */
  path: string;
  headers?: Record<string, string | string[] | undefined>;
  body?: string;
  /**
   * Transport peer address (the socket's remote address), supplied
   * by the adapter — the `node:http` adapter fills it in. Judged
   * against route/gateway `ipAccess` policies; on a policy route a
   * missing or unparseable peer fails closed. Never read from a
   * header: forwarded addresses are believed only through a
   * declared trusted proxy. See `ip-access.ts`.
   */
  clientIp?: string;
  /**
   * Verified client-certificate metadata from the TLS terminator
   * that completed the mTLS handshake, supplied by the transport
   * adapter. Judged on `auth: "mtls"` / `"either"` routes against
   * `GatewayOptions.mtls` bindings. Never read from a header: a
   * header-carried identity would be client-spoofable, so adapters
   * must strip any inbound certificate headers and fill this field
   * only from the handshake. See `mtls.ts`.
   */
  clientCertificate?: ClientCertificateMetadata;
}

export interface GatewayResponse {
  status: number;
  headers: Record<string, string>;
  /**
   * Response body. A string for identity responses; a `Buffer` of
   * wire bytes when the gateway compressed the response (check
   * `headers["content-encoding"]`). The `node:http` adapter sends
   * either as-is.
   */
  body: string | Buffer;
}

export interface UpstreamRequest {
  method: string;
  /** Full gateway path, query string stripped. */
  path: string;
  /** Path with the matched route prefix stripped ("/" when nothing remains). */
  upstreamPath: string;
  routePrefix: string;
  /**
   * Name of the upstream handler this attempt runs against: the
   * route's `upstream`, or the pool member selected for this
   * attempt on a pooled route.
   */
  upstreamName: string;
  headers: Record<string, string>;
  body: string;
  /**
   * Principal id: the API key's id, or `jwt:<sub>` for a JWT caller.
   * The same id keys metering, rate-limit buckets, and bans.
   */
  keyId: string;
  /**
   * Credential id that authenticated (API-key track only). Equals
   * `keyId` for an original key; after rotation the successor has
   * its own credential id under the same principal `keyId`.
   */
  credentialId?: string;
  /** Tenant the caller belongs to (`default` when unassigned). */
  tenantId: string;
  /** Which credential track authenticated the request. */
  authType: "api-key" | "jwt" | "mtls" | "oauth";
  /** Token subject; present for JWT- and OAuth-authenticated requests. */
  subject?: string;
  /** OAuth `client_id`; present only for introspection-authenticated requests that report one. */
  clientId?: string;
  /**
   * Granted scopes; present for JWT-, mTLS-, and OAuth-authenticated
   * requests (token scope / certificate binding scopes).
   */
  scopes?: string[];
  /**
   * Certificate identity summary; present only for
   * mTLS-authenticated requests.
   */
  certificate?: {
    subject: string;
    subjectAltNames: string[];
    fingerprint256: string;
    issuer: string;
    notAfter: number;
    matchedBy: "fingerprint" | "subject-alt-name";
  };
  /**
   * Per-attempt abort signal. The gateway aborts it when the route's
   * `timeoutMs` fires; cooperative handlers (e.g. `fetch` wrappers) should
   * forward it so a timed-out attempt stops consuming the upstream.
   */
  signal: AbortSignal;
  /** W3C trace id of this request; absent when tracing is disabled. */
  traceId?: string;
  /** This gateway hop's span id (the forwarded `traceparent` parent). */
  spanId?: string;
  /** Sampled flag propagated from the caller (or the gateway default). */
  traceSampled?: boolean;
  /**
   * Coerced contract parameters for routes declaring `parameters`:
   * query/header values already type-checked against the route
   * contract, defaults filled. Absent on routes without a contract.
   */
  parameters?: CoercedParameters;
  /**
   * Resolved client address on routes with an `ipAccess` policy:
   * the transport peer, or the first untrusted hop of
   * `X-Forwarded-For` when the peer is a declared trusted proxy.
   * Absent on routes without a policy.
   */
  clientIp?: string;
}

export interface UpstreamResponse {
  status: number;
  headers?: Record<string, string>;
  body?: string;
}

export type UpstreamHandler = (
  req: UpstreamRequest,
) => Promise<UpstreamResponse> | UpstreamResponse;

export interface RateLimitConfig {
  /** Bucket size: the maximum burst a key may spend at once on one route. */
  capacity: number;
  /** Tokens refilled per second. Fractional refill accrues continuously. */
  refillPerSecond: number;
}

/**
 * Which credential track a route accepts: `"api-key"` (default, the
 * `x-api-key` header), `"jwt"` (an OAuth 2.0 JWT bearer token), or
 * `"either"` (whichever verifies; when both are presented and valid,
 * the API key identity wins), or `"mtls"` (a client certificate
 * verified by the TLS terminator; on `"either"` routes a certificate
 * is also accepted). An invalid credential of another kind never
 * poisons a valid one — except beside a certificate: a certificate
 * plus a second valid credential kind is ambiguous identity and
 * fails closed as `401 AUTH_METHOD_MIXED`.
 */
export type RouteAuthMode = "api-key" | "jwt" | "mtls" | "oauth" | "either";

export interface RouteConfig {
  /** Path prefix this route owns, e.g. "/api". Longest matching prefix wins. */
  prefix: string;
  /** Name of an entry in `upstreams`. */
  upstream: string;
  /** Optional method allowlist (case-insensitive). Omit to allow all. */
  methods?: string[];
  /**
   * Credential track for this route (default `"api-key"`). `"jwt"`
   * requires `GatewayOptions.jwt`; `"oauth"` requires
   * `GatewayOptions.oauthIntrospection`; `"mtls"` requires
   * `GatewayOptions.mtls`. `"either"` accepts an API key plus
   * whichever bearer/certificate tracks are configured (at least
   * one of jwt / oauthIntrospection / mtls must be).
   */
  auth?: RouteAuthMode;
  /**
   * Scopes a JWT/OAuth token or certificate binding must carry (all
   * of them) to call this route; insufficient scope is
   * `403 INSUFFICIENT_SCOPE` naming the missing scopes. Only valid
   * with `auth: "jwt"`, `"mtls"`, `"oauth"`, or `"either"`; on an `"either"`
   * route, API-key callers are authorized by their route-prefix
   * permission instead and are not scope-gated.
   */
  requiredScopes?: string[];
  /** Optional per-route rate limit; falls back to the gateway default. */
  rateLimit?: RateLimitConfig;
  /**
   * Optional resilience policy (circuit breaker, timeout, retries).
   * Merged over the gateway-level `resilience` and the built-in defaults.
   * Resilience is active for a route only when this or the gateway-level
   * option is set; unconfigured routes keep single-attempt behavior.
   */
  resilience?: Partial<ResilienceConfig>;
  /**
   * Optional JSON request-body contract (the subset in `openapi.ts`).
   * Every request on this route is validated against it before
   * forwarding; violations get `422 SCHEMA_VIOLATION` with field paths
   * and the upstream is never called. The same schema is emitted as the
   * operation's `requestBody` in the generated OpenAPI document.
   * Configure it on body-carrying routes: an empty or non-JSON body
   * fails validation.
   */
  requestSchema?: JsonSchema;
  /**
   * Optional query/header parameter contract (see `contract.ts`).
   * Every request is coerced and validated against it after auth,
   * permission, and the version gate, before idempotency replay,
   * cache, quota, breaker, and bucket; violations get
   * `422 CONTRACT_VIOLATION` with per-parameter paths and the
   * upstream is never called. The same declaration is emitted as
   * the operation's `parameters` in the generated OpenAPI document,
   * and coerced values reach the handler as `req.parameters`.
   */
  parameters?: RouteParameter[];
  /**
   * Reject query parameters the route contract does not declare
   * (`unknownParameter` violations) instead of ignoring them.
   * Meaningful with or without `parameters`.
   */
  strictQueryParameters?: boolean;
  /**
   * Optional Idempotency-Key dedupe for this route (merged over the
   * gateway-level `idempotency`). Active when this or the gateway-level
   * option is set. Requests without an `Idempotency-Key` header are
   * never deduped. See `idempotency.ts` for the exact semantics.
   */
  idempotency?: IdempotencyConfig;
  /**
   * Optional API version lifecycle for this route: the version it
   * serves, when it became deprecated, when it is removed (sunset),
   * and the successor path callers should migrate to. Deprecated
   * routes proxy with RFC 9745/8594 `Deprecation`/`Sunset`/`Link`
   * headers and count calls per principal; at/after the sunset
   * instant requests are rejected `410 VERSION_SUNSET`. See
   * `deprecation.ts`.
   */
  version?: RouteVersionConfig;
  /**
   * Optional CORS policy for browser callers: origin allowlist
   * (exact, single-label subdomain wildcard, or `*`), preflight
   * method/header allowlists, credentials, and preflight cache
   * lifetime. Preflights are answered before authentication and
   * never reach the upstream; actual responses from allowed
   * origins carry the `Access-Control-*` headers. See `cors.ts`.
   */
  cors?: CorsConfig;
  /**
   * Optional response cache for this route: per-route TTL, bounded
   * LRU store, declared `Vary` partitioning, and the named
   * private-response override. Only `GET` responses are stored;
   * hits are served after auth/permission/version gates and consume
   * no quota, breaker probe, or rate-limit token. See `cache.ts`.
   */
  cache?: CacheConfig;
  /**
   * Optional response compression for this route, merged over the
   * gateway-level `compression`: `Accept-Encoding` q-value
   * negotiation (gzip vs identity, `406` when neither is
   * acceptable), a minimum body size, a zlib level, and a
   * compressible content-type allowlist. `compression:
   * { enabled: false }` opts the route out of a gateway-wide
   * default. See `compression.ts`.
   */
  compression?: CompressionConfig;
  /**
   * Optional upstream pool for this route: weighted members
   * selected by smooth weighted round-robin or least-connections,
   * with passive health ejection and slow-start recovery. When
   * set, the pool replaces the single `upstream` handler for
   * proxying (the named `upstream` must still exist and is the
   * route's identity in circuit/OpenAPI views); retries move to a
   * different member, and a fully ejected pool answers
   * `503 UPSTREAM_POOL_EXHAUSTED`. See `pool.ts`.
   */
  pool?: PoolConfig;
  /**
   * Optional canary variant for this route: a challenger upstream
   * (or pool) receiving a deterministic principal cohort at
   * `percent`, while the route's own `upstream`/`pool` serves the
   * stable remainder. Assignment hashes (salt, route, principal),
   * so it is stable per caller and monotone under ramp-up; the
   * percent is runtime-adjustable via `setCanaryPercent` /
   * `POST /admin/canary`. See `canary.ts`.
   */
  canary?: CanaryConfig;
  /**
   * Optional CIDR allow/deny network policy for this route, merged
   * over the gateway-wide `ipAccess`: a route `allow` replaces the
   * gateway `allow`, `deny` accumulates across both levels, and
   * `{ enabled: false }` opts the route out entirely. Judged
   * before authentication and CORS preflights; denials are
   * `403 IP_NOT_ALLOWED`. `X-Forwarded-For` counts only when the
   * transport peer matches `trustedProxies`. See `ip-access.ts`.
   */
  ipAccess?: IpAccessConfig;
  /**
   * Optional GraphQL query-cost guard for a single-endpoint route:
   * depth, complexity (per-field weights × ancestor list sizes,
   * aliases charged per occurrence), field/alias caps, and an
   * introspection policy, judged after auth and the request-schema
   * contract and before burst, quota, breaker, and bucket, so a
   * rejected query consumes none of them. The body is the usual
   * GraphQL JSON envelope (`{ query, variables?, operationName? }`,
   * or a batch array of envelopes); a `GET` may carry `?query=`.
   * Rejections are `400` with a named `QUERY_*` /
   * `INTROSPECTION_DISABLED` code and the score breakdown; admitted
   * queries carry `x-graphql-complexity` / `x-graphql-depth`
   * headers. See `graphql.ts`.
   */
  graphql?: GraphQLRouteConfig;
  /** OpenAPI operation summary. Defaults to a generated per-method line. */
  summary?: string;
  /** OpenAPI operation description. */
  description?: string;
  /** OpenAPI operation tags. */
  tags?: string[];
  /** Upstream responses to document in OpenAPI, status code -> description. */
  responses?: Record<string, string>;
}

export interface AbuseConfig {
  /** Sliding window both heuristics observe, in milliseconds. */
  windowMs: number;
  /**
   * Authorized attempts allowed per key inside the window. The next attempt
   * triggers a BURST ban and is itself rejected.
   */
  burstLimit: number;
  /** Upstream error ratio (0..1) at or above which a key is banned. */
  errorRateThreshold: number;
  /** Minimum proxied samples in the window before the error rate is judged. */
  errorMinSamples: number;
  /** How long a ban lasts, in milliseconds. Bans never extend. */
  banDurationMs: number;
}

export interface GatewayOptions {
  routes: RouteConfig[];
  upstreams: Record<string, UpstreamHandler>;
  /** Enables /admin/* when set. Compared hashed, in constant time. */
  adminKey?: string;
  /** Default bucket for routes without their own `rateLimit`. */
  rateLimit?: RateLimitConfig;
  abuse?: Partial<AbuseConfig>;
  /**
   * Default resilience policy for routes without their own `resilience`.
   * Setting it enables the circuit breaker / timeout / retry machinery on
   * every route; routes may override individual fields.
   */
  resilience?: Partial<ResilienceConfig>;
  /**
   * Default Idempotency-Key dedupe policy. Setting it enables dedupe
   * on every route; routes may override `ttlMs` / `maxEntries`. Each
   * enabled route gets its own bounded store.
   */
  idempotency?: IdempotencyConfig;
  /**
   * Tenant declarations for multi-tenant quotas. Keys bind to a tenant
   * via `tenantId` at creation; keys without one belong to the
   * `default` tenant, which is unlimited unless declared here with a
   * quota. See `quota.ts`.
   */
  tenants?: TenantConfig[];
  /**
   * JWT bearer verification for routes declaring `auth: "jwt"` or
   * `"either"`: HS256 secrets and/or an injected JWKS document, plus
   * issuer/audience allowlists and clock tolerance. Configuring it
   * without any JWT route (or declaring a JWT route without it) is a
   * construction error, so the auth track can never be silently off.
   * See `jwt.ts`.
   */
  jwt?: JwtConfig;
  /**
   * mTLS client-certificate auth for routes declaring
   * `auth: "mtls"` (and certificate callers on `"either"` routes):
   * fingerprint/SAN bindings to tenant + scopes, issuer allowlist,
   * and a revocation snapshot with freshness bound. Configuring it
   * with no route that can accept a certificate (or declaring an
   * `"mtls"` route without it) is a construction error. See
   * `mtls.ts`.
   */
  mtls?: MtlsConfig;
  /**
   * OAuth token introspection (RFC 7662) for routes declaring
   * `auth: "oauth"` (and opaque-token callers on `"either"` routes):
   * the caller-injected transport to the issuer's introspection
   * endpoint, positive-answer cache bounds, and issuer/audience
   * allowlists. Configuring it with no route that can accept an
   * opaque token (or declaring an `"oauth"` route without it) is a
   * construction error. See `introspection.ts`.
   */
  oauthIntrospection?: OAuthIntrospectionConfig;
  /**
   * OpenAPI document served at `GET /openapi.json`. Enabled by default;
   * the document is generated from the route table (including every
   * `requestSchema`) and needs no API key, so disable it where the
   * route table itself is sensitive. `title`/`version`/`description`
   * fill the document's `info` block.
   */
  openApi?: { enabled?: boolean } & Partial<OpenApiInfo>;
  /** Injectable clock (milliseconds). Defaults to Date.now. */
  now?: () => number;
  /**
   * Injectable delay used for retry backoff and timeout scheduling.
   * Defaults to a `setTimeout` promise. Tests substitute an instant,
   * recording sleep so timeouts and backoff are deterministic.
   */
  sleep?: (ms: number) => Promise<void>;
  /** Injectable randomness in [0, 1) for retry jitter. Defaults to Math.random. */
  random?: () => number;
  /**
   * Default response compression for routes without their own
   * `compression`. Setting it enables `Accept-Encoding`
   * negotiation on every route; routes may override individual
   * fields or opt out with `{ enabled: false }`. See
   * `compression.ts`.
   */
  compression?: CompressionConfig;
  /**
   * W3C trace-context propagation. On by default: a valid inbound
   * `traceparent` keeps its trace id across the gateway hop (child
   * span id minted here), absent/malformed headers start a fresh
   * trace, and the trace id is recorded on the usage log and gateway
   * error bodies. `tracing: { enabled: false }` restores the exact
   * pre-tracing behavior. See `tracing.ts`.
   */
  tracing?: TracingConfig;
  /**
   * Default CIDR allow/deny network policy for every route;
   * routes may replace `allow`, add `deny` ranges, or opt out
   * with `ipAccess: { enabled: false }`. Judged before
   * authentication. See `ip-access.ts`.
   */
  ipAccess?: IpAccessConfig;
  /**
   * Weighted fair queuing for tenant isolation: per-tenant queues
   * admitted by WFQ virtual finish tags under a global concurrency
   * cap and a per-tenant cap, so one tenant's burst cannot occupy
   * every upstream slot. Opt-in; unset means no queueing. Tenant
   * identity is the authenticated principal's tenant (the same key
   * quotas bill against). See `fair-queue.ts`.
   */
  fairQueue?: FairQueueConfig;
  /** Called with every usage-log entry (e.g. to append JSONL to a file). */
  onUsage?: (entry: UsageLogEntry) => void;
}

export type BanReason = "BURST" | "UPSTREAM_ERROR_RATE";

export interface Ban {
  keyId: string;
  reason: BanReason;
  bannedAt: number;
  expiresAt: number;
  detail: string;
}

export interface KeyUsage {
  /** Principal id: an API key id, or `jwt:<sub>` for a JWT caller. */
  keyId: string;
  label: string;
  tenantId: string;
  /** Which credential track this principal authenticates with. */
  authType: "api-key" | "jwt" | "mtls" | "oauth";
  /** Every request attributed to this key (auth passed), whatever the outcome. */
  totalRequests: number;
  /** Requests forwarded to an upstream (including upstream 5xx and throws). */
  proxied: number;
  rateLimited: number;
  forbidden: number;
  bannedRejections: number;
  /** Proxied requests whose upstream answered >= 500 or threw. */
  upstreamErrors: number;
  /** Requests fast-failed by an open circuit breaker (upstream untouched). */
  circuitOpenRejections: number;
  /** Extra upstream attempts performed by the retry policy. */
  upstreamRetries: number;
  /** Proxied requests whose final attempt timed out. */
  upstreamTimeouts: number;
  /** Requests rejected by a route `requestSchema` before forwarding. */
  schemaViolations: number;
  /** Requests rejected by a route parameter contract before forwarding. */
  contractViolations: number;
  /** Retries answered by replaying a stored idempotent response. */
  idempotentReplays: number;
  /** Same idempotency key reused with a different request fingerprint. */
  idempotencyConflicts: number;
  /** Requests rejected by the tenant's hard quota before the token bucket. */
  quotaRejections: number;
  /** Requests rejected by a route `requiredScopes` gate (JWT/mTLS callers). */
  scopeRejections: number;
  /** Authorized calls to routes in their deprecation window. */
  deprecatedCalls: number;
  /** Calls rejected `410 VERSION_SUNSET` after a route's removal. */
  sunsetRejections: number;
  /** GETs answered from a route's response cache (upstream untouched). */
  cacheHits: number;
  /** Cacheable GETs that missed and went to the upstream. */
  cacheMisses: number;
  /** Conditional requests answered `304` via If-None-Match. */
  cacheNotModified: number;
  /** Requests rejected because every pool member was ejected. */
  poolExhaustedRejections: number;
  /** Requests rejected `TENANT_QUEUE_FULL` by the fair queue. */
  queueFullRejections: number;
  /** Proxied requests served by a route's canary variant. */
  canaryRequests: number;
  /** Canary-assigned requests rerouted to stable under a fallback policy. */
  canaryFallbacks: number;
  /** Requests presenting this principal's revoked credential. */
  revokedKeyRejections: number;
  /** Requests presenting a credential past its rotation grace window. */
  rotatedOutKeyRejections: number;
}

/** Circuit-breaker state for one route, as exposed to operators. */
export interface RouteCircuitSnapshot extends CircuitSnapshot {
  route: string;
  upstream: string;
}

/** Pool health for one pooled route, as exposed to operators. */
export interface RoutePoolSnapshot extends PoolSnapshot {
  route: string;
  upstream: string;
}

/** Canary split state for one canary route, as exposed to operators. */
export interface RouteCanarySnapshot extends CanarySnapshot {
  route: string;
  /** Stable variant identity: the route's named upstream. */
  stableUpstream: string;
  /** Canary upstream name, or null when the canary variant is a pool. */
  canaryUpstream: string | null;
  /** Canary pool health; present only when the canary is a pool. */
  canaryPool?: PoolSnapshot;
}

export interface UsageLogEntry {
  ts: number;
  /** Principal id (API key id or `jwt:<sub>`); null when unattributed. */
  keyId: string | null;
  tenantId: string | null;
  /** Credential track that authenticated; null when unattributed. */
  authType: "api-key" | "jwt" | "mtls" | "oauth" | null;
  method: string;
  path: string;
  route: string | null;
  status: number;
  outcome: string;
  /** Serving canary variant; present only on canary-route decisions. */
  variant?: CanaryVariant;
  /** W3C trace id of the request; absent when tracing is disabled. */
  traceId?: string;
}

export interface CreatedKey {
  id: string;
  /**
   * Metering identity this credential authenticates as. A freshly
   * created key is its own principal; a rotation successor inherits
   * the predecessor's principal, so usage, rate-limit buckets, bans,
   * and tenant quota attribution survive the rotation unchanged.
   */
  principalId: string;
  tenantId: string;
  /** Plaintext key, returned exactly once. Only its hash is stored. */
  apiKey: string;
  label: string;
  allowedPrefixes: string[];
  createdAt: number;
}

/**
 * Lifecycle of one credential. `grace` is a rotated predecessor still
 * inside its dual-key window; at the exact `graceUntil` instant it
 * becomes `rotated-out`. `revoked` wins over both.
 */
export type KeyStatus = "active" | "grace" | "rotated-out" | "revoked";

export interface KeyInfo {
  id: string;
  principalId: string;
  label: string;
  tenantId: string;
  allowedPrefixes: string[];
  createdAt: number;
  revoked: boolean;
  status: KeyStatus;
  /** Last request this credential authenticated; null when never used. */
  lastUsedAt: number | null;
  /** Requests this credential authenticated (accepted as the caller). */
  useCount: number;
  /** Requests rejected because this credential was revoked/rotated out. */
  rejectionCount: number;
  /** When rotation minted its successor; null when never rotated. */
  rotatedAt: number | null;
  /** End of the dual-key grace window (exclusive); null when never rotated. */
  graceUntil: number | null;
  /** Successor credential id minted by rotation; null when never rotated. */
  replacedById: string | null;
  /** Predecessor credential id this key replaced; null for original keys. */
  replacesId: string | null;
  revokedAt: number | null;
}

export interface RotateKeyOptions {
  /**
   * Dual-key grace window for the predecessor, in milliseconds
   * (default 24h, max 30d, 0 ends the old key immediately). The old
   * key authenticates strictly before `now + graceMs` and is
   * `KEY_ROTATED_OUT` at or after that instant.
   */
  graceMs?: number;
  /** Caller-supplied successor secret; generated (`gwk_…`) when omitted. */
  apiKey?: string;
}

export interface RotatedKey extends CreatedKey {
  previousKeyId: string;
  rotatedAt: number;
  graceUntil: number;
}

export interface KeyHygieneEntry extends KeyInfo {
  /** Milliseconds since creation, at report time. */
  ageMs: number;
  /** Milliseconds since last use (or creation when never used). */
  idleMs: number;
  /**
   * Live (`active`/`grace`) and idle for at least the report's
   * `staleAfterMs` — a candidate for rotation or revocation.
   * Revoked and rotated-out credentials are never stale; they are
   * already dead.
   */
  stale: boolean;
}

export interface KeyHygieneReport {
  generatedAt: number;
  staleAfterMs: number;
  totals: {
    credentials: number;
    principals: number;
    active: number;
    grace: number;
    rotatedOut: number;
    revoked: number;
    stale: number;
    neverUsed: number;
  };
  keys: KeyHygieneEntry[];
}

/** Default dual-key grace window when rotating: 24 hours. */
export const DEFAULT_KEY_ROTATION_GRACE_MS = 24 * 60 * 60 * 1000;
/** Longest accepted grace window: 30 days. */
export const MAX_KEY_ROTATION_GRACE_MS = 30 * 24 * 60 * 60 * 1000;
/** Default idle threshold for the stale-key report: 90 days. */
export const DEFAULT_STALE_KEY_AFTER_MS = 90 * 24 * 60 * 60 * 1000;

export class GatewayConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GatewayConfigError";
  }
}

interface KeyRecord {
  id: string;
  principalId: string;
  label: string;
  tenantId: string;
  keyHashHex: string;
  allowedPrefixes: string[];
  createdAt: number;
  revoked: boolean;
  revokedAt: number | null;
  rotatedAt: number | null;
  graceUntil: number | null;
  replacedById: string | null;
  replacesId: string | null;
  lastUsedAt: number | null;
  useCount: number;
  rejectionCount: number;
}

/**
 * An authenticated caller, whichever track it came through. Metering,
 * rate-limit buckets, abuse windows, bans, idempotency scope, and
 * quota attribution all key on `id`, so both tracks share one
 * enforcement machinery.
 */
interface Principal {
  /** API key id, `jwt:<sub>`, `oauth:<sub>`, or the certificate binding's principal id. */
  id: string;
  tenantId: string;
  kind: "api-key" | "jwt" | "mtls" | "oauth";
  keyRecord?: KeyRecord;
  identity?: JwtIdentity;
  certIdentity?: MtlsIdentity;
  oauthIdentity?: OAuthIdentity;
}

interface Bucket {
  tokens: number;
  lastRefillAt: number;
}

interface AbuseState {
  attempts: number[];
  outcomes: { ts: number; error: boolean }[];
}

type AttemptOutcome =
  | { kind: "response"; response: UpstreamResponse }
  | { kind: "timeout" }
  | { kind: "error" };

const DEFAULT_RATE_LIMIT: RateLimitConfig = { capacity: 60, refillPerSecond: 10 };
const DEFAULT_ABUSE: AbuseConfig = {
  windowMs: 60_000,
  burstLimit: 120,
  errorRateThreshold: 0.5,
  errorMinSamples: 10,
  banDurationMs: 300_000,
};

function keyStatusOf(record: KeyRecord, nowMs: number): KeyStatus {
  if (record.revoked) return "revoked";
  if (record.graceUntil !== null) {
    return nowMs < record.graceUntil ? "grace" : "rotated-out";
  }
  return "active";
}

function keyInfoOf(record: KeyRecord, nowMs: number): KeyInfo {
  return {
    id: record.id,
    principalId: record.principalId,
    label: record.label,
    tenantId: record.tenantId,
    allowedPrefixes: [...record.allowedPrefixes],
    createdAt: record.createdAt,
    revoked: record.revoked,
    status: keyStatusOf(record, nowMs),
    lastUsedAt: record.lastUsedAt,
    useCount: record.useCount,
    rejectionCount: record.rejectionCount,
    rotatedAt: record.rotatedAt,
    graceUntil: record.graceUntil,
    replacedById: record.replacedById,
    replacesId: record.replacesId,
    revokedAt: record.revokedAt,
  };
}

function createdKeyOf(record: KeyRecord, apiKey: string): CreatedKey {
  return {
    id: record.id,
    principalId: record.principalId,
    tenantId: record.tenantId,
    apiKey,
    label: record.label,
    allowedPrefixes: [...record.allowedPrefixes],
    createdAt: record.createdAt,
  };
}

function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function hashEquals(storedHex: string, presented: string): boolean {
  const a = Buffer.from(storedHex, "hex");
  const b = Buffer.from(sha256Hex(presented), "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

function isPositiveFinite(n: unknown): n is number {
  return typeof n === "number" && Number.isFinite(n) && n > 0;
}

function validateRateLimit(cfg: RateLimitConfig, where: string): void {
  if (!isPositiveFinite(cfg.capacity)) {
    throw new GatewayConfigError(`${where}: capacity must be a positive finite number`);
  }
  if (!isPositiveFinite(cfg.refillPerSecond)) {
    throw new GatewayConfigError(
      `${where}: refillPerSecond must be a positive finite number`,
    );
  }
}

function resolveResilience(
  base: Partial<ResilienceConfig> | undefined,
  override: Partial<ResilienceConfig> | undefined,
  where: string,
): ResilienceConfig {
  const cfg: ResilienceConfig = { ...DEFAULT_RESILIENCE, ...(base ?? {}), ...(override ?? {}) };
  if (
    typeof cfg.failureRateThreshold !== "number" ||
    !(cfg.failureRateThreshold > 0 && cfg.failureRateThreshold <= 1)
  ) {
    throw new GatewayConfigError(`${where}: failureRateThreshold must be in (0, 1]`);
  }
  if (!Number.isInteger(cfg.minSamples) || cfg.minSamples < 1) {
    throw new GatewayConfigError(`${where}: minSamples must be an integer >= 1`);
  }
  if (!isPositiveFinite(cfg.windowMs)) {
    throw new GatewayConfigError(`${where}: windowMs must be a positive finite number`);
  }
  if (!isPositiveFinite(cfg.cooldownMs)) {
    throw new GatewayConfigError(`${where}: cooldownMs must be a positive finite number`);
  }
  if (cfg.timeoutMs !== undefined && !isPositiveFinite(cfg.timeoutMs)) {
    throw new GatewayConfigError(`${where}: timeoutMs must be a positive finite number`);
  }
  if (!Number.isInteger(cfg.maxRetries) || cfg.maxRetries < 0) {
    throw new GatewayConfigError(`${where}: maxRetries must be an integer >= 0`);
  }
  if (
    typeof cfg.retryBaseDelayMs !== "number" ||
    !Number.isFinite(cfg.retryBaseDelayMs) ||
    cfg.retryBaseDelayMs < 0
  ) {
    throw new GatewayConfigError(`${where}: retryBaseDelayMs must be a finite number >= 0`);
  }
  if (
    typeof cfg.retryMaxDelayMs !== "number" ||
    !Number.isFinite(cfg.retryMaxDelayMs) ||
    cfg.retryMaxDelayMs < cfg.retryBaseDelayMs
  ) {
    throw new GatewayConfigError(
      `${where}: retryMaxDelayMs must be a finite number >= retryBaseDelayMs`,
    );
  }
  return cfg;
}

function resolveIdempotency(
  base: IdempotencyConfig | undefined,
  override: IdempotencyConfig | undefined,
  where: string,
): ResolvedIdempotency {
  const cfg: ResolvedIdempotency = { ...DEFAULT_IDEMPOTENCY, ...(base ?? {}), ...(override ?? {}) };
  if (!isPositiveFinite(cfg.ttlMs)) {
    throw new GatewayConfigError(`${where}: ttlMs must be a positive finite number`);
  }
  if (!Number.isInteger(cfg.maxEntries) || cfg.maxEntries < 1) {
    throw new GatewayConfigError(`${where}: maxEntries must be an integer >= 1`);
  }
  return cfg;
}

function validateAllowedPrefixes(prefixes: unknown): string[] {
  if (!Array.isArray(prefixes) || prefixes.length === 0) {
    throw new GatewayConfigError("allowedPrefixes must be a non-empty array");
  }
  for (const p of prefixes) {
    if (typeof p !== "string" || (p !== "*" && !p.startsWith("/"))) {
      throw new GatewayConfigError(
        `allowedPrefixes entries must be "*" or start with "/": ${String(p)}`,
      );
    }
  }
  return [...prefixes];
}

/** Per-request encoding negotiation, judged once in `handle()`. */
interface EncodingDecision {
  routePrefix: string;
  policy: ResolvedCompressionPolicy;
  negotiation: EncodingNegotiation;
  /** Set when the 406 gate already counted this request. */
  notAcceptableCounted: boolean;
}

export class ApiGateway {
  private readonly routes: RouteConfig[];
  private readonly upstreams: Record<string, UpstreamHandler>;
  private readonly adminKeyHashHex: string | undefined;
  private readonly defaultRateLimit: RateLimitConfig;
  private readonly abuse: AbuseConfig;
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly random: () => number;
  private readonly onUsage: ((entry: UsageLogEntry) => void) | undefined;
  private readonly openApiEnabled: boolean;
  private readonly openApiInfo: OpenApiInfo;
  /** Resolved resilience policy per route prefix; absent = resilience off. */
  private readonly resilienceByRoute = new Map<string, ResilienceConfig>();
  private readonly breakers = new Map<string, CircuitBreaker>();
  /** Resolved idempotency policy per route prefix; absent = dedupe off. */
  private readonly idempotencyByRoute = new Map<string, ResolvedIdempotency>();
  /** One dedupe store per enabled route, so each route's bound is exact. */
  private readonly idempotencyStores = new Map<string, IdempotencyStore>();
  private readonly quotas: TenantQuotaTracker;
  /** Weighted fair-queuing scheduler; absent = no tenant queueing. */
  private readonly fairQueue: FairQueueScheduler | undefined;
  /** Resolved version lifecycle per route prefix; absent = current. */
  private readonly versionByRoute = new Map<string, ResolvedRouteVersion>();
  /** Resolved CORS policy per route prefix; absent = no CORS surface. */
  private readonly corsByRoute = new Map<string, ResolvedCorsPolicy>();
  private readonly corsCounters = new Map<
    string,
    { preflights: number; preflightRejections: number; originAllowed: number; originRejected: number }
  >();
  /** Resolved cache policy per route prefix; absent = caching off. */
  private readonly cacheByRoute = new Map<string, ResolvedCachePolicy>();
  private readonly cacheStores = new Map<string, ResponseCacheStore>();
  private readonly cacheCounters = new Map<
    string,
    {
      hits: number;
      misses: number;
      notModified: number;
      stores: number;
      privateSkips: number;
      noStoreSkips: number;
      varySkips: number;
    }
  >();
  /** Resolved compression policy per route prefix; absent = off. */
  private readonly compressionByRoute = new Map<string, ResolvedCompressionPolicy>();
  private readonly compressionCounters = new Map<
    string,
    {
      compressed: number;
      identity: number;
      notAcceptable: number;
      bytesIn: number;
      bytesOut: number;
      skips: Record<CompressionSkipReason, number>;
    }
  >();
  /** Live upstream pool per route prefix; absent = single upstream. */
  private readonly poolsByRoute = new Map<string, UpstreamPool>();
  /** Resolved parameter contract per route prefix; absent = no contract. */
  private readonly contractByRoute = new Map<string, ResolvedContract>();
  private readonly contractCounters = new Map<
    string,
    { checked: number; accepted: number; rejected: number; violations: number }
  >();
  /** Resolved CIDR policy per route prefix; absent = no network gate. */
  private readonly ipAccessByRoute = new Map<string, ResolvedIpAccessPolicy>();
  private readonly ipAccessCounters = new Map<
    string,
    {
      checked: number;
      allowed: number;
      denied: number;
      deniedByDenylist: number;
      deniedNotInAllowlist: number;
      deniedUnjudgeable: number;
      forwardedResolved: number;
      forwardedIgnored: number;
    }
  >();
  /** Resolved GraphQL guard per route prefix; absent = guard off. */
  private readonly graphqlByRoute = new Map<string, ResolvedGraphQLConfig>();
  private readonly graphqlCounters = new Map<
    string,
    {
      checked: number;
      admitted: number;
      rejected: number;
      rejectionsByCode: Record<string, number>;
      admittedComplexity: number;
      maxAdmittedComplexity: number;
    }
  >();
  /** Live canary split per route prefix; absent = no canary variant. */
  private readonly canaryByRoute = new Map<string, CanarySplit>();
  /** Canary-variant pool per route prefix, when the canary is a pool. */
  private readonly canaryPoolsByRoute = new Map<string, UpstreamPool>();
  private readonly tracing: ResolvedTracingPolicy;
  private readonly tracingCounters = {
    propagated: 0,
    generated: 0,
    invalidDowngraded: 0,
  };
  /** Per-request trace context, carried across the decision chain. */
  private readonly traceStore = new AsyncLocalStorage<TraceContext>();
  /** Resolved JWT verifier config; absent when no route accepts JWTs. */
  private readonly jwt: ResolvedJwtConfig | undefined;
  /** Resolved mTLS config; absent when no route accepts certificates. */
  private readonly mtls: ResolvedMtlsConfig | undefined;
  private readonly mtlsCounters = {
    authenticated: 0,
    rejections: {} as Record<string, number>,
    expiryWarnings: 0,
    mixedMethodRejections: 0,
  };
  /**
   * Per-request certificate expiry-warning headers, set when a
   * certificate authenticates inside its warning window and merged
   * onto the finished response in `handle()` (after cache and
   * idempotency stores settle, like the traceparent echo).
   */
  /** Token introspector; absent when no route accepts opaque tokens. */
  private readonly oauth: TokenIntrospector | undefined;
  private readonly certWarningStore = new AsyncLocalStorage<{
    headers: Record<string, string>;
  }>();

  private readonly keys = new Map<string, KeyRecord>();
  private readonly buckets = new Map<string, Bucket>();
  private readonly bans = new Map<string, Ban>();
  private readonly abuseStates = new Map<string, AbuseState>();
  private readonly usage = new Map<string, KeyUsage>();
  private readonly log: UsageLogEntry[] = [];

  constructor(options: GatewayOptions) {
    try {
      this.quotas = new TenantQuotaTracker(resolveTenants(options.tenants));
    } catch (err) {
      if (err instanceof QuotaConfigError) throw new GatewayConfigError(err.message);
      throw err;
    }
    if (options.fairQueue !== undefined) {
      try {
        this.fairQueue = new FairQueueScheduler(
          resolveFairQueueConfig(options.fairQueue),
        );
      } catch (err) {
        if (err instanceof FairQueueConfigError) {
          throw new GatewayConfigError(err.message);
        }
        throw err;
      }
    }
    if (!Array.isArray(options.routes) || options.routes.length === 0) {
      throw new GatewayConfigError("routes must be a non-empty array");
    }
    if (options.ipAccess !== undefined) {
      try {
        resolveIpAccessPolicy(options.ipAccess, undefined, "ipAccess");
      } catch (err) {
        if (err instanceof IpAccessConfigError) {
          throw new GatewayConfigError(err.message);
        }
        throw err;
      }
    }
    if (options.compression !== undefined) {
      try {
        resolveCompressionPolicy(options.compression, undefined, "compression");
      } catch (err) {
        if (err instanceof CompressionConfigError) {
          throw new GatewayConfigError(err.message);
        }
        throw err;
      }
    }
    const seenPrefixes = new Set<string>();
    let jwtRouteCount = 0;
    let mtlsRouteCount = 0;
    let oauthRouteCount = 0;
    let eitherRouteCount = 0;
    for (const route of options.routes) {
      if (typeof route.prefix !== "string" || !route.prefix.startsWith("/")) {
        throw new GatewayConfigError(
          `route prefix must start with "/": ${String(route.prefix)}`,
        );
      }
      if (route.prefix.length > 1 && route.prefix.endsWith("/")) {
        throw new GatewayConfigError(
          `route prefix must not end with "/": ${route.prefix}`,
        );
      }
      if (seenPrefixes.has(route.prefix)) {
        throw new GatewayConfigError(`duplicate route prefix: ${route.prefix}`);
      }
      seenPrefixes.add(route.prefix);
      if (typeof options.upstreams[route.upstream] !== "function") {
        throw new GatewayConfigError(
          `route ${route.prefix} references unknown upstream: ${route.upstream}`,
        );
      }
      if (route.rateLimit !== undefined) {
        validateRateLimit(route.rateLimit, `route ${route.prefix} rateLimit`);
      }
      if (
        route.auth !== undefined &&
        route.auth !== "api-key" &&
        route.auth !== "jwt" &&
        route.auth !== "mtls" &&
        route.auth !== "oauth" &&
        route.auth !== "either"
      ) {
        throw new GatewayConfigError(
          `route ${route.prefix} auth must be "api-key", "jwt", "mtls", "oauth", or "either": ${String(route.auth)}`,
        );
      }
      if (route.auth === "jwt") jwtRouteCount += 1;
      if (route.auth === "mtls") mtlsRouteCount += 1;
      if (route.auth === "oauth") oauthRouteCount += 1;
      if (route.auth === "either") eitherRouteCount += 1;
      if (route.requiredScopes !== undefined) {
        if (
          !Array.isArray(route.requiredScopes) ||
          route.requiredScopes.length === 0 ||
          route.requiredScopes.some((s) => typeof s !== "string" || s.length === 0)
        ) {
          throw new GatewayConfigError(
            `route ${route.prefix} requiredScopes must be a non-empty array of non-empty strings`,
          );
        }
        if ((route.auth ?? "api-key") === "api-key") {
          throw new GatewayConfigError(
            `route ${route.prefix} requiredScopes needs auth "jwt", "mtls", "oauth", or "either" (API-key callers are authorized by route permission, not scopes)`,
          );
        }
      }
      if (route.requestSchema !== undefined) {
        try {
          assertValidJsonSchema(route.requestSchema, `route ${route.prefix} requestSchema`);
        } catch (err) {
          if (err instanceof SchemaConfigError) throw new GatewayConfigError(err.message);
          throw err;
        }
      }
      if (route.parameters !== undefined || route.strictQueryParameters !== undefined) {
        try {
          const contract = resolveContract(
            route.parameters,
            route.strictQueryParameters,
            `route ${route.prefix}`,
          );
          if (contract !== undefined) {
            this.contractByRoute.set(route.prefix, contract);
            this.contractCounters.set(route.prefix, {
              checked: 0,
              accepted: 0,
              rejected: 0,
              violations: 0,
            });
          }
        } catch (err) {
          if (err instanceof ContractConfigError) {
            throw new GatewayConfigError(err.message);
          }
          throw err;
        }
      }
      if (route.graphql !== undefined) {
        try {
          this.graphqlByRoute.set(route.prefix, resolveGraphQLConfig(route.graphql));
          this.graphqlCounters.set(route.prefix, {
            checked: 0,
            admitted: 0,
            rejected: 0,
            rejectionsByCode: {},
            admittedComplexity: 0,
            maxAdmittedComplexity: 0,
          });
        } catch (err) {
          if (err instanceof GraphQLConfigError) {
            throw new GatewayConfigError(err.message);
          }
          throw err;
        }
      }
      if (route.responses !== undefined) {
        for (const [status, description] of Object.entries(route.responses)) {
          if (!/^[1-5]\d\d$/.test(status) || typeof description !== "string") {
            throw new GatewayConfigError(
              `route ${route.prefix} responses: "${status}" must map an HTTP status code to a description string`,
            );
          }
        }
      }
      if (route.resilience !== undefined || options.resilience !== undefined) {
        const cfg = resolveResilience(
          options.resilience,
          route.resilience,
          `route ${route.prefix} resilience`,
        );
        this.resilienceByRoute.set(route.prefix, cfg);
        this.breakers.set(route.prefix, new CircuitBreaker(cfg));
      }
      if (route.version !== undefined) {
        try {
          this.versionByRoute.set(
            route.prefix,
            resolveRouteVersion(route.version, `route ${route.prefix} version`),
          );
        } catch (err) {
          if (err instanceof DeprecationConfigError) {
            throw new GatewayConfigError(err.message);
          }
          throw err;
        }
      }
      if (route.cors !== undefined) {
        try {
          this.corsByRoute.set(
            route.prefix,
            resolveCorsPolicy(route.cors, `route ${route.prefix} cors`, route.methods),
          );
        } catch (err) {
          if (err instanceof CorsConfigError) throw new GatewayConfigError(err.message);
          throw err;
        }
        this.corsCounters.set(route.prefix, {
          preflights: 0,
          preflightRejections: 0,
          originAllowed: 0,
          originRejected: 0,
        });
      }
      if (route.cache !== undefined) {
        try {
          const policy = resolveCachePolicy(route.cache, `route ${route.prefix} cache`);
          this.cacheByRoute.set(route.prefix, policy);
          this.cacheStores.set(route.prefix, new ResponseCacheStore(policy));
        } catch (err) {
          if (err instanceof CacheConfigError) throw new GatewayConfigError(err.message);
          throw err;
        }
        this.cacheCounters.set(route.prefix, {
          hits: 0,
          misses: 0,
          notModified: 0,
          stores: 0,
          privateSkips: 0,
          noStoreSkips: 0,
          varySkips: 0,
        });
      }
      if (route.compression !== undefined || options.compression !== undefined) {
        try {
          const policy = resolveCompressionPolicy(
            options.compression,
            route.compression,
            `route ${route.prefix} compression`,
          );
          if (policy !== undefined) {
            this.compressionByRoute.set(route.prefix, policy);
            this.compressionCounters.set(route.prefix, {
              compressed: 0,
              identity: 0,
              notAcceptable: 0,
              bytesIn: 0,
              bytesOut: 0,
              skips: emptyCompressionSkips(),
            });
          }
        } catch (err) {
          if (err instanceof CompressionConfigError) {
            throw new GatewayConfigError(err.message);
          }
          throw err;
        }
      }
      if (route.idempotency !== undefined || options.idempotency !== undefined) {
        const resolved = resolveIdempotency(
          options.idempotency,
          route.idempotency,
          `route ${route.prefix} idempotency`,
        );
        this.idempotencyByRoute.set(route.prefix, resolved);
        this.idempotencyStores.set(route.prefix, new IdempotencyStore(resolved));
      }
      if (route.pool !== undefined) {
        try {
          const resolved = resolvePoolConfig(route.pool, `route ${route.prefix}`);
          for (const member of resolved.members) {
            if (typeof options.upstreams[member.upstream] !== "function") {
              throw new GatewayConfigError(
                `route ${route.prefix} pool references unknown upstream: ${member.upstream}`,
              );
            }
          }
          this.poolsByRoute.set(route.prefix, new UpstreamPool(resolved));
        } catch (err) {
          if (err instanceof PoolConfigError) {
            throw new GatewayConfigError(err.message);
          }
          throw err;
        }
      }
      if (route.canary !== undefined) {
        try {
          const resolved = resolveCanaryConfig(
            route.canary,
            `route ${route.prefix}`,
            route.prefix,
          );
          if (resolved.upstream !== null) {
            if (typeof options.upstreams[resolved.upstream] !== "function") {
              throw new GatewayConfigError(
                `route ${route.prefix} canary references unknown upstream: ${resolved.upstream}`,
              );
            }
            if (resolved.upstream === route.upstream && route.pool === undefined) {
              throw new GatewayConfigError(
                `route ${route.prefix} canary upstream "${resolved.upstream}" is the stable upstream; the split would be meaningless`,
              );
            }
          }
          if (resolved.pool !== null) {
            const pool = resolvePoolConfig(
              resolved.pool,
              `route ${route.prefix} canary`,
            );
            for (const member of pool.members) {
              if (typeof options.upstreams[member.upstream] !== "function") {
                throw new GatewayConfigError(
                  `route ${route.prefix} canary pool references unknown upstream: ${member.upstream}`,
                );
              }
            }
            this.canaryPoolsByRoute.set(route.prefix, new UpstreamPool(pool));
          }
          this.canaryByRoute.set(route.prefix, new CanarySplit(resolved));
        } catch (err) {
          if (err instanceof CanaryConfigError || err instanceof PoolConfigError) {
            throw new GatewayConfigError(err.message);
          }
          throw err;
        }
      }
      if (route.ipAccess !== undefined || options.ipAccess !== undefined) {
        try {
          const policy = resolveIpAccessPolicy(
            options.ipAccess,
            route.ipAccess,
            `route ${route.prefix} ipAccess`,
          );
          if (policy !== undefined) {
            this.ipAccessByRoute.set(route.prefix, policy);
            this.ipAccessCounters.set(route.prefix, {
              checked: 0,
              allowed: 0,
              denied: 0,
              deniedByDenylist: 0,
              deniedNotInAllowlist: 0,
              deniedUnjudgeable: 0,
              forwardedResolved: 0,
              forwardedIgnored: 0,
            });
          }
        } catch (err) {
          if (err instanceof IpAccessConfigError) {
            throw new GatewayConfigError(err.message);
          }
          throw err;
        }
      }
    }
    // JWT track wiring fails closed both ways: a JWT route without a
    // verifier could never authenticate anyone, and a verifier with no
    // JWT route is dead config the operator probably believes is on.
    if (jwtRouteCount > 0 && options.jwt === undefined) {
      throw new GatewayConfigError(
        'routes declare auth "jwt" but GatewayOptions.jwt is not configured',
      );
    }
    if (
      eitherRouteCount > 0 &&
      options.jwt === undefined &&
      options.oauthIntrospection === undefined &&
      options.mtls === undefined
    ) {
      throw new GatewayConfigError(
        'routes declare auth "either" but no bearer/certificate track is configured (set jwt, oauthIntrospection, and/or mtls)',
      );
    }
    if (options.jwt !== undefined && jwtRouteCount === 0 && eitherRouteCount === 0) {
      throw new GatewayConfigError(
        'GatewayOptions.jwt is configured but no route declares auth "jwt" or "either"',
      );
    }
    if (options.jwt !== undefined) {
      try {
        this.jwt = resolveJwtConfig(options.jwt);
      } catch (err) {
        if (err instanceof JwtConfigError) throw new GatewayConfigError(err.message);
        throw err;
      }
    }
    // Same fail-closed wiring for the certificate track: an "mtls"
    // route without bindings could never authenticate anyone, and
    // bindings no route can accept are dead config.
    if (mtlsRouteCount > 0 && options.mtls === undefined) {
      throw new GatewayConfigError(
        'routes declare auth "mtls" but GatewayOptions.mtls is not configured',
      );
    }
    if (
      options.mtls !== undefined &&
      mtlsRouteCount === 0 &&
      eitherRouteCount === 0
    ) {
      throw new GatewayConfigError(
        'GatewayOptions.mtls is configured but no route declares auth "mtls" or "either"',
      );
    }
    if (options.mtls !== undefined) {
      try {
        this.mtls = resolveMtlsConfig(options.mtls);
      } catch (err) {
        if (err instanceof MtlsConfigError) throw new GatewayConfigError(err.message);
        throw err;
      }
      for (const binding of this.mtls.bindings) {
        if (!this.quotas.has(binding.tenantId)) {
          throw new GatewayConfigError(
            `mtls binding ${binding.principalId} references unknown tenant id: ${binding.tenantId}`,
          );
        }
      }
    }
    // Same fail-closed wiring for the introspection track.
    if (oauthRouteCount > 0 && options.oauthIntrospection === undefined) {
      throw new GatewayConfigError(
        'routes declare auth "oauth" but GatewayOptions.oauthIntrospection is not configured',
      );
    }
    if (
      options.oauthIntrospection !== undefined &&
      oauthRouteCount === 0 &&
      eitherRouteCount === 0
    ) {
      throw new GatewayConfigError(
        'GatewayOptions.oauthIntrospection is configured but no route declares auth "oauth" or "either"',
      );
    }
    if (options.oauthIntrospection !== undefined) {
      try {
        this.oauth = new TokenIntrospector(options.oauthIntrospection);
      } catch (err) {
        if (err instanceof IntrospectionConfigError) {
          throw new GatewayConfigError(err.message);
        }
        throw err;
      }
    }
    // Deep-clone route declarations so later caller-side mutation of a
    // schema (or methods/tags/responses) cannot change enforcement or
    // the generated spec behind the gateway's back.
    this.routes = options.routes.map((route) => ({
      ...route,
      ...(route.methods !== undefined ? { methods: [...route.methods] } : {}),
      ...(route.requiredScopes !== undefined
        ? { requiredScopes: [...route.requiredScopes] }
        : {}),
      ...(route.rateLimit !== undefined ? { rateLimit: { ...route.rateLimit } } : {}),
      ...(route.resilience !== undefined ? { resilience: { ...route.resilience } } : {}),
      ...(route.idempotency !== undefined ? { idempotency: { ...route.idempotency } } : {}),
      ...(route.version !== undefined ? { version: { ...route.version } } : {}),
      ...(route.cors !== undefined
        ? {
            cors: {
              ...route.cors,
              allowedOrigins: [...route.cors.allowedOrigins],
              ...(route.cors.allowedMethods !== undefined
                ? { allowedMethods: [...route.cors.allowedMethods] }
                : {}),
              ...(route.cors.allowedHeaders !== undefined
                ? { allowedHeaders: [...route.cors.allowedHeaders] }
                : {}),
              ...(route.cors.exposedHeaders !== undefined
                ? { exposedHeaders: [...route.cors.exposedHeaders] }
                : {}),
            },
          }
        : {}),
      ...(route.cache !== undefined
        ? {
            cache: {
              ...route.cache,
              ...(route.cache.varyHeaders !== undefined
                ? { varyHeaders: [...route.cache.varyHeaders] }
                : {}),
              ...(route.cache.cacheableStatuses !== undefined
                ? { cacheableStatuses: [...route.cache.cacheableStatuses] }
                : {}),
            },
          }
        : {}),
      ...(route.compression !== undefined
        ? {
            compression: {
              ...route.compression,
              ...(route.compression.contentTypes !== undefined
                ? { contentTypes: [...route.compression.contentTypes] }
                : {}),
            },
          }
        : {}),
      ...(route.pool !== undefined
        ? {
            pool: {
              ...route.pool,
              members: route.pool.members.map((m) => ({ ...m })),
            },
          }
        : {}),
      ...(route.canary !== undefined
        ? {
            canary: {
              ...route.canary,
              ...(route.canary.pool !== undefined
                ? {
                    pool: {
                      ...route.canary.pool,
                      members: route.canary.pool.members.map((m) => ({ ...m })),
                    },
                  }
                : {}),
            },
          }
        : {}),
      ...(route.ipAccess !== undefined
        ? {
            ipAccess: {
              ...route.ipAccess,
              ...(route.ipAccess.allow !== undefined
                ? { allow: [...route.ipAccess.allow] }
                : {}),
              ...(route.ipAccess.deny !== undefined
                ? { deny: [...route.ipAccess.deny] }
                : {}),
              ...(route.ipAccess.trustedProxies !== undefined
                ? { trustedProxies: [...route.ipAccess.trustedProxies] }
                : {}),
            },
          }
        : {}),
      ...(route.requestSchema !== undefined
        ? { requestSchema: structuredClone(route.requestSchema) }
        : {}),
      ...(route.parameters !== undefined
        ? { parameters: structuredClone(route.parameters) }
        : {}),
      ...(route.tags !== undefined ? { tags: [...route.tags] } : {}),
      ...(route.responses !== undefined ? { responses: { ...route.responses } } : {}),
    }));
    this.upstreams = { ...options.upstreams };

    this.openApiEnabled = options.openApi?.enabled ?? true;
    this.openApiInfo = {
      title: options.openApi?.title ?? "API Gateway",
      version: options.openApi?.version ?? "1.0.0",
      ...(options.openApi?.description !== undefined
        ? { description: options.openApi.description }
        : {}),
    };
    if (this.openApiInfo.title.length === 0 || this.openApiInfo.version.length === 0) {
      throw new GatewayConfigError("openApi title and version must be non-empty strings");
    }

    if (options.adminKey !== undefined) {
      if (typeof options.adminKey !== "string" || options.adminKey.length === 0) {
        throw new GatewayConfigError("adminKey must be a non-empty string when set");
      }
      this.adminKeyHashHex = sha256Hex(options.adminKey);
    }

    this.defaultRateLimit = options.rateLimit ?? DEFAULT_RATE_LIMIT;
    validateRateLimit(this.defaultRateLimit, "rateLimit");

    this.abuse = { ...DEFAULT_ABUSE, ...(options.abuse ?? {}) };
    if (!isPositiveFinite(this.abuse.windowMs)) {
      throw new GatewayConfigError("abuse.windowMs must be a positive finite number");
    }
    if (!Number.isInteger(this.abuse.burstLimit) || this.abuse.burstLimit < 1) {
      throw new GatewayConfigError("abuse.burstLimit must be an integer >= 1");
    }
    if (
      typeof this.abuse.errorRateThreshold !== "number" ||
      !(this.abuse.errorRateThreshold > 0 && this.abuse.errorRateThreshold <= 1)
    ) {
      throw new GatewayConfigError("abuse.errorRateThreshold must be in (0, 1]");
    }
    if (!Number.isInteger(this.abuse.errorMinSamples) || this.abuse.errorMinSamples < 1) {
      throw new GatewayConfigError("abuse.errorMinSamples must be an integer >= 1");
    }
    if (!isPositiveFinite(this.abuse.banDurationMs)) {
      throw new GatewayConfigError("abuse.banDurationMs must be a positive finite number");
    }

    try {
      this.tracing = resolveTracingPolicy(options.tracing);
    } catch (err) {
      if (err instanceof TracingConfigError) throw new GatewayConfigError(err.message);
      throw err;
    }

    this.now = options.now ?? Date.now;
    this.sleep =
      options.sleep ??
      ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
    this.random = options.random ?? Math.random;
    this.onUsage = options.onUsage;
  }

  // ---------------------------------------------------------------- keys

  /** Register a caller-supplied API key. Only its SHA-256 hash is stored. */
  addKey(input: {
    apiKey: string;
    allowedPrefixes: string[];
    label?: string;
    id?: string;
    /** Tenant this key bills against. Defaults to the `default` tenant. */
    tenantId?: string;
  }): CreatedKey {
    const record = this.insertKey(input);
    this.usage.set(record.principalId, {
      keyId: record.principalId,
      label: record.label,
      tenantId: record.tenantId,
      authType: "api-key",
      totalRequests: 0,
      proxied: 0,
      rateLimited: 0,
      forbidden: 0,
      bannedRejections: 0,
      upstreamErrors: 0,
      circuitOpenRejections: 0,
      upstreamRetries: 0,
      upstreamTimeouts: 0,
      schemaViolations: 0,
      contractViolations: 0,
      idempotentReplays: 0,
      idempotencyConflicts: 0,
      quotaRejections: 0,
      scopeRejections: 0,
      deprecatedCalls: 0,
      sunsetRejections: 0,
      cacheHits: 0,
      cacheMisses: 0,
      cacheNotModified: 0,
      poolExhaustedRejections: 0,
      queueFullRejections: 0,
      canaryRequests: 0,
      canaryFallbacks: 0,
      revokedKeyRejections: 0,
      rotatedOutKeyRejections: 0,
    });
    return createdKeyOf(record, input.apiKey);
  }

  /**
   * Register one credential. Without `principalId` the credential is
   * its own principal (a fresh key); rotation passes the
   * predecessor's principal so enforcement state carries over.
   */
  private insertKey(input: {
    apiKey: string;
    allowedPrefixes: string[];
    label?: string;
    id?: string;
    tenantId?: string;
    principalId?: string;
    replacesId?: string;
  }): KeyRecord {
    if (typeof input.apiKey !== "string" || input.apiKey.length < 8) {
      throw new GatewayConfigError("apiKey must be a string of at least 8 characters");
    }
    const allowedPrefixes = validateAllowedPrefixes(input.allowedPrefixes);
    const tenantId = input.tenantId ?? DEFAULT_TENANT_ID;
    if (typeof tenantId !== "string" || !this.quotas.has(tenantId)) {
      throw new GatewayConfigError(`unknown tenant id: ${String(input.tenantId)}`);
    }
    const keyHashHex = sha256Hex(input.apiKey);
    for (const existing of this.keys.values()) {
      if (existing.keyHashHex === keyHashHex) {
        throw new GatewayConfigError("api key already registered");
      }
    }
    let id = input.id;
    if (id !== undefined) {
      if (typeof id !== "string" || id.length === 0) {
        throw new GatewayConfigError("id must be a non-empty string when set");
      }
      if (this.keys.has(id)) {
        throw new GatewayConfigError(`key id already exists: ${id}`);
      }
    } else {
      do {
        id = `key_${randomBytes(6).toString("hex")}`;
      } while (this.keys.has(id));
    }
    const record: KeyRecord = {
      id,
      principalId: input.principalId ?? id,
      label: input.label ?? "",
      tenantId,
      keyHashHex,
      allowedPrefixes,
      createdAt: this.now(),
      revoked: false,
      revokedAt: null,
      rotatedAt: null,
      graceUntil: null,
      replacedById: null,
      replacesId: input.replacesId ?? null,
      lastUsedAt: null,
      useCount: 0,
      rejectionCount: 0,
    };
    this.keys.set(id, record);
    return record;
  }

  /** Generate a fresh API key (`gwk_…`) and register it. */
  createKey(input: {
    allowedPrefixes: string[];
    label?: string;
    tenantId?: string;
  }): CreatedKey {
    const apiKey = `gwk_${randomBytes(24).toString("base64url")}`;
    const created = this.addKey({
      apiKey,
      allowedPrefixes: input.allowedPrefixes,
      ...(input.label !== undefined ? { label: input.label } : {}),
      ...(input.tenantId !== undefined ? { tenantId: input.tenantId } : {}),
    });
    return created;
  }

  /**
   * Rotate a credential: mint a successor under the same principal
   * (same tenant, label, and route permissions; metering, buckets,
   * bans, and quota attribution unchanged) and keep the predecessor
   * valid for the grace window, so clients can swap secrets without
   * downtime. At or after `graceUntil` the predecessor is rejected
   * `401 KEY_ROTATED_OUT`. Rotating a revoked or already-rotated
   * credential fails closed — rotate the current successor instead.
   * Returns undefined when the id is unknown.
   */
  rotateKey(id: string, options: RotateKeyOptions = {}): RotatedKey | undefined {
    const previous = this.keys.get(id);
    if (previous === undefined) return undefined;
    const graceMs = options.graceMs ?? DEFAULT_KEY_ROTATION_GRACE_MS;
    if (
      typeof graceMs !== "number" ||
      !Number.isFinite(graceMs) ||
      graceMs < 0 ||
      graceMs > MAX_KEY_ROTATION_GRACE_MS
    ) {
      throw new GatewayConfigError(
        `graceMs must be a finite number in [0, ${MAX_KEY_ROTATION_GRACE_MS}]`,
      );
    }
    if (previous.revoked) {
      throw new GatewayConfigError(`key ${id} is revoked and cannot be rotated`);
    }
    if (previous.replacedById !== null) {
      throw new GatewayConfigError(
        `key ${id} was already rotated to ${previous.replacedById}; rotate the successor`,
      );
    }
    const apiKey = options.apiKey ?? `gwk_${randomBytes(24).toString("base64url")}`;
    // Insert first: a rejected successor secret must leave the
    // predecessor untouched (no half-rotated state).
    const successor = this.insertKey({
      apiKey,
      allowedPrefixes: [...previous.allowedPrefixes],
      label: previous.label,
      tenantId: previous.tenantId,
      principalId: previous.principalId,
      replacesId: previous.id,
    });
    const rotatedAt = this.now();
    previous.rotatedAt = rotatedAt;
    previous.graceUntil = rotatedAt + graceMs;
    previous.replacedById = successor.id;
    return {
      ...createdKeyOf(successor, apiKey),
      previousKeyId: previous.id,
      rotatedAt,
      graceUntil: previous.graceUntil,
    };
  }

  /**
   * Revoke a credential, effective on the next request. Returns
   * false when the id is unknown; revoking twice keeps the first
   * `revokedAt`. Other credentials of the same principal (a rotation
   * successor, say) are unaffected — revoke each leaked secret.
   */
  revokeKey(id: string): boolean {
    const record = this.keys.get(id);
    if (record === undefined) return false;
    if (!record.revoked) {
      record.revoked = true;
      record.revokedAt = this.now();
    }
    return true;
  }

  /** Key metadata. Never includes plaintext keys or hashes. */
  listKeys(): KeyInfo[] {
    const nowMs = this.now();
    return [...this.keys.values()].map((k) => keyInfoOf(k, nowMs));
  }

  /**
   * Key-hygiene snapshot for operators: every credential's status,
   * last use, and idle time, with live-but-idle credentials flagged
   * stale at `staleAfterMs` (default 90 days; idle exactly at the
   * threshold counts as stale). Never includes plaintext or hashes.
   */
  keyHygiene(options: { staleAfterMs?: number } = {}): KeyHygieneReport {
    const staleAfterMs = options.staleAfterMs ?? DEFAULT_STALE_KEY_AFTER_MS;
    if (!isPositiveFinite(staleAfterMs)) {
      throw new GatewayConfigError("staleAfterMs must be a positive finite number");
    }
    const nowMs = this.now();
    const keys: KeyHygieneEntry[] = [...this.keys.values()].map((k) => {
      const info = keyInfoOf(k, nowMs);
      const idleMs = Math.max(0, nowMs - (k.lastUsedAt ?? k.createdAt));
      return {
        ...info,
        ageMs: Math.max(0, nowMs - k.createdAt),
        idleMs,
        stale:
          (info.status === "active" || info.status === "grace") && idleMs >= staleAfterMs,
      };
    });
    const count = (status: KeyStatus): number =>
      keys.filter((k) => k.status === status).length;
    return {
      generatedAt: nowMs,
      staleAfterMs,
      totals: {
        credentials: keys.length,
        principals: new Set(keys.map((k) => k.principalId)).size,
        active: count("active"),
        grace: count("grace"),
        rotatedOut: count("rotated-out"),
        revoked: count("revoked"),
        stale: keys.filter((k) => k.stale).length,
        neverUsed: keys.filter((k) => k.lastUsedAt === null).length,
      },
      keys,
    };
  }

  // ------------------------------------------------------------- metering

  /**
   * Counters for a principal id, or for any credential id belonging
   * to that principal (a rotation successor resolves to the shared
   * counters its predecessor accumulated).
   */
  usageFor(keyId: string): KeyUsage | undefined {
    const direct = this.usage.get(keyId);
    if (direct !== undefined) return { ...direct };
    const credential = this.keys.get(keyId);
    if (credential === undefined) return undefined;
    const u = this.usage.get(credential.principalId);
    return u === undefined ? undefined : { ...u };
  }

  allUsage(): KeyUsage[] {
    return [...this.usage.values()].map((u) => ({ ...u }));
  }

  usageLog(): UsageLogEntry[] {
    return this.log.map((e) => ({ ...e }));
  }

  /** The usage log as JSON Lines: one JSON object per gateway decision. */
  usageLogJsonl(): string {
    return this.log.map((e) => JSON.stringify(e)).join("\n");
  }

  // ----------------------------------------------------------------- bans

  /** Active bans only; expired bans are pruned (auto-unban). */
  listBans(): Ban[] {
    const out: Ban[] = [];
    for (const keyId of [...this.bans.keys()]) {
      const ban = this.activeBan(keyId);
      if (ban !== undefined) out.push({ ...ban });
    }
    return out;
  }

  /** Lift a ban early. Returns false when the key has no active ban. */
  unban(keyId: string): boolean {
    if (this.activeBan(keyId) === undefined) return false;
    this.bans.delete(keyId);
    this.abuseStates.delete(keyId);
    return true;
  }

  // -------------------------------------------------------------- circuits

  /** Breaker state for every resilience-enabled route, in route order. */
  circuitStates(): RouteCircuitSnapshot[] {
    const nowMs = this.now();
    const out: RouteCircuitSnapshot[] = [];
    for (const route of this.routes) {
      const breaker = this.breakers.get(route.prefix);
      if (breaker === undefined) continue;
      out.push({ route: route.prefix, upstream: route.upstream, ...breaker.snapshot(nowMs) });
    }
    return out;
  }

  /**
   * Force one route's breaker closed with a clean window.
   * Returns false when the route has no breaker.
   */
  resetCircuit(routePrefix: string): boolean {
    const breaker = this.breakers.get(routePrefix);
    if (breaker === undefined) return false;
    breaker.reset();
    return true;
  }

  // ----------------------------------------------------------------- pools

  /** Pool health for every pooled route, in route order. */
  poolStates(): RoutePoolSnapshot[] {
    const nowMs = this.now();
    const out: RoutePoolSnapshot[] = [];
    for (const route of this.routes) {
      const pool = this.poolsByRoute.get(route.prefix);
      if (pool === undefined) continue;
      out.push({ route: route.prefix, upstream: route.upstream, ...pool.snapshot(nowMs) });
    }
    return out;
  }

  /**
   * Force one route's pool members healthy with clean counters.
   * Returns false when the route has no pool.
   */
  resetPool(routePrefix: string): boolean {
    const pool = this.poolsByRoute.get(routePrefix);
    if (pool === undefined) return false;
    pool.reset();
    return true;
  }

  // ---------------------------------------------------------------- canary

  /** Canary split state for every canary route, in route order. */
  canaryStates(): RouteCanarySnapshot[] {
    const nowMs = this.now();
    const out: RouteCanarySnapshot[] = [];
    for (const route of this.routes) {
      const canary = this.canaryByRoute.get(route.prefix);
      if (canary === undefined) continue;
      const canaryPool = this.canaryPoolsByRoute.get(route.prefix);
      out.push({
        route: route.prefix,
        stableUpstream: route.upstream,
        canaryUpstream: canary.canaryUpstream,
        ...canary.snapshot(),
        ...(canaryPool === undefined
          ? {}
          : { canaryPool: canaryPool.snapshot(nowMs) }),
      });
    }
    return out;
  }

  /**
   * Move one route's canary ramp at runtime. Returns the previous
   * percent, or undefined when the route has no canary. Fail-closed:
   * an out-of-range or non-finite percent throws `GatewayConfigError`
   * and the running percent is untouched. Raising the percent only
   * ever adds principals to the canary cohort (monotone); lowering
   * it removes the highest-bucket principals first.
   */
  setCanaryPercent(routePrefix: string, percent: number): number | undefined {
    const canary = this.canaryByRoute.get(routePrefix);
    if (canary === undefined) return undefined;
    try {
      return canary.setPercent(percent);
    } catch (err) {
      if (err instanceof CanaryConfigError) {
        throw new GatewayConfigError(err.message);
      }
      throw err;
    }
  }

  /**
   * Zero one route's canary metering counters (the running percent
   * is kept). Returns false when the route has no canary.
   */
  resetCanary(routePrefix: string): boolean {
    const canary = this.canaryByRoute.get(routePrefix);
    if (canary === undefined) return false;
    canary.reset();
    return true;
  }

  // ----------------------------------------------------------- idempotency

  /** Dedupe-store counters aggregated across idempotency-enabled routes. */
  idempotencyStats(): IdempotencyStats {
    const total: IdempotencyStats = {
      entries: 0,
      inFlight: 0,
      stored: 0,
      replays: 0,
      conflicts: 0,
      inProgressRejections: 0,
      expirations: 0,
      evictions: 0,
    };
    for (const store of this.idempotencyStores.values()) {
      const s = store.stats(this.now());
      total.entries += s.entries;
      total.inFlight += s.inFlight;
      total.stored += s.stored;
      total.replays += s.replays;
      total.conflicts += s.conflicts;
      total.inProgressRejections += s.inProgressRejections;
      total.expirations += s.expirations;
      total.evictions += s.evictions;
    }
    return total;
  }

  // ---------------------------------------------------------------- quotas

  /**
   * Quota snapshot for one tenant (current window), or `undefined`
   * when the tenant id is unknown.
   */
  tenantQuota(tenantId: string): TenantQuotaSnapshot | undefined {
    if (!this.quotas.has(tenantId)) return undefined;
    return this.quotas.snapshot(tenantId, this.now());
  }

  /**
   * Per-tenant usage view: quota snapshot plus per-key admitted counts
   * for the current window, including keys with zero usage. Ordered by
   * tenant declaration (`default` last when it was auto-created).
   */
  tenantUsage(): TenantUsage[] {
    return this.quotas.tenantIds().map((tenantId) => this.tenantUsageFor(tenantId)!);
  }

  /** One tenant's usage view, or `undefined` for an unknown tenant id. */
  tenantUsageFor(tenantId: string): TenantUsage | undefined {
    if (!this.quotas.has(tenantId)) return undefined;
    const usage = this.quotas.usage(tenantId, this.now());
    const usedByKey = new Map(usage.keys.map((k) => [k.keyId, k.used]));
    // One row per principal: rotation successors share their
    // predecessor's quota attribution, so listing both credentials
    // would double-count the same admitted requests.
    const principalIds = [
      ...new Set(
        [...this.keys.values()]
          .filter((k) => k.tenantId === tenantId)
          .map((k) => k.principalId),
      ),
    ];
    const keys = principalIds.map((keyId) => ({
      keyId,
      used: usedByKey.get(keyId) ?? 0,
    }));
    // JWT principals (`jwt:<sub>`) admit against the tenant too; they
    // have no key record, so append any tracker ids not already listed.
    const listed = new Set(keys.map((k) => k.keyId));
    for (const entry of usage.keys) {
      if (!listed.has(entry.keyId)) keys.push(entry);
    }
    return { ...usage, keys };
  }

  // -------------------------------------------------------------- openapi

  /**
   * The OpenAPI 3.1 document generated from this gateway's route table.
   * The `requestBody` schema of each operation is the route's
   * `requestSchema` verbatim — the same declaration `handle()` enforces
   * before forwarding. Also served at `GET /openapi.json` unless
   * disabled via `openApi: { enabled: false }`.
   */
  /**
   * Lifecycle state of every route that declares a `version`, judged
   * against the gateway clock now: which versions are deprecated,
   * which have sunset, and where callers should migrate. Routes
   * without a declaration are current by definition and omitted.
   */
  versionStates(): RouteVersionSnapshot[] {
    const nowMs = this.now();
    const out: RouteVersionSnapshot[] = [];
    for (const route of this.routes) {
      const resolved = this.versionByRoute.get(route.prefix);
      if (resolved !== undefined) {
        out.push(routeVersionSnapshot(route.prefix, resolved, nowMs));
      }
    }
    return out;
  }

  /**
   * CORS counters per route that declares a policy: preflights
   * answered and rejected, and actual requests by origin verdict.
   * Preflights are unauthenticated by design, so they meter here
   * rather than against a principal.
   */
  corsStats(): CorsRouteStats[] {
    const out: CorsRouteStats[] = [];
    for (const route of this.routes) {
      const policy = this.corsByRoute.get(route.prefix);
      const counters = this.corsCounters.get(route.prefix);
      if (policy === undefined || counters === undefined) continue;
      out.push({
        route: route.prefix,
        allowedOrigins: [...policy.allowedOrigins],
        allowCredentials: policy.allowCredentials,
        ...counters,
      });
    }
    return out;
  }

  /**
   * Cache counters per route that declares a policy: hits, misses,
   * 304 answers, stores, and the named skip reasons that kept
   * private / no-store / undeclared-Vary responses out.
   */
  cacheStats(): CacheRouteStats[] {
    const nowMs = this.now();
    const out: CacheRouteStats[] = [];
    for (const route of this.routes) {
      const policy = this.cacheByRoute.get(route.prefix);
      const store = this.cacheStores.get(route.prefix);
      const counters = this.cacheCounters.get(route.prefix);
      if (policy === undefined || store === undefined || counters === undefined) continue;
      const storeStats = store.stats(nowMs);
      out.push({
        route: route.prefix,
        ttlMs: policy.ttlMs,
        maxEntries: policy.maxEntries,
        varyHeaders: [...policy.varyHeaders],
        cachePrivateResponses: policy.cachePrivateResponses,
        entries: storeStats.entries,
        ...counters,
        expirations: storeStats.expirations,
        evictions: storeStats.evictions,
      });
    }
    return out;
  }

  /**
   * Compression counters per route with an active policy: gzipped
   * vs identity answers, 406 rejections, byte totals for the
   * compressed set, and the named skip reasons. Every judged
   * response lands in exactly one bucket.
   */
  compressionStats(): CompressionRouteStats[] {
    const out: CompressionRouteStats[] = [];
    for (const route of this.routes) {
      const policy = this.compressionByRoute.get(route.prefix);
      const counters = this.compressionCounters.get(route.prefix);
      if (policy === undefined || counters === undefined) continue;
      out.push({
        route: route.prefix,
        minBytes: policy.minBytes,
        level: policy.level,
        contentTypes: [...policy.contentTypes],
        compressSetCookieResponses: policy.compressSetCookieResponses,
        compressed: counters.compressed,
        identity: counters.identity,
        notAcceptable: counters.notAcceptable,
        bytesIn: counters.bytesIn,
        bytesOut: counters.bytesOut,
        skips: { ...counters.skips },
      });
    }
    return out;
  }

  /**
   * GraphQL guard counters per route that declares one: queries
   * checked, admitted, rejected by named code, and admitted
   * complexity totals. Shape summaries only — variable values are
   * never recorded.
   */
  graphqlStats(): GraphQLRouteStats[] {
    const out: GraphQLRouteStats[] = [];
    for (const route of this.routes) {
      const counters = this.graphqlCounters.get(route.prefix);
      if (counters === undefined) continue;
      out.push({
        prefix: route.prefix,
        ...counters,
        rejectionsByCode: { ...counters.rejectionsByCode },
      });
    }
    return out;
  }

  /**
   * Parameter-contract counters per route that declares one:
   * requests checked, accepted, rejected, and individual violations.
   */
  contractStats(): ContractRouteStats[] {
    const out: ContractRouteStats[] = [];
    for (const route of this.routes) {
      const contract = this.contractByRoute.get(route.prefix);
      const counters = this.contractCounters.get(route.prefix);
      if (contract === undefined || counters === undefined) continue;
      out.push({
        route: route.prefix,
        parameters: contract.parameters.map((parameter) => ({
          name: parameter.name,
          in: parameter.in,
          required: parameter.required,
        })),
        strictQueryParameters: contract.strictQueryParameters,
        ...counters,
      });
    }
    return out;
  }

  /**
   * CIDR policy counters per route with an active policy: checked,
   * allowed, denied by named reason bucket, and forwarded-header
   * handling. Denials are judged before authentication, so they
   * meter here rather than against a principal.
   */
  ipAccessStats(): IpAccessRouteStats[] {
    const out: IpAccessRouteStats[] = [];
    for (const route of this.routes) {
      const policy = this.ipAccessByRoute.get(route.prefix);
      const counters = this.ipAccessCounters.get(route.prefix);
      if (policy === undefined || counters === undefined) continue;
      out.push({
        route: route.prefix,
        allow: policy.allow.map((range) => range.text),
        deny: policy.deny.map((range) => range.text),
        trustedProxies: policy.trustedProxies.map((range) => range.text),
        ...counters,
      });
    }
    return out;
  }

  /**
   * Fair-queue state: caps, in-flight/queued totals, and per-tenant
   * wait/throughput statistics with starvation flags. When no fair
   * queue is configured, `enabled` is false and the rest is empty.
   */
  fairQueueStats(): FairQueueSnapshot {
    return this.fairQueue === undefined
      ? disabledFairQueueSnapshot()
      : this.fairQueue.snapshot(this.now());
  }

  openApiDocument(): OpenApiDocument {
    // generateOpenApi keys 503/504 off the route's resilience presence;
    // hand it the resolved policy so gateway-level resilience (which
    // enables breakers on every route) is reflected too.
    const routes = this.routes.map((route) => {
      const resilience = this.resilienceByRoute.get(route.prefix);
      const idempotency = this.idempotencyByRoute.get(route.prefix);
      const ipAccess = this.ipAccessByRoute.get(route.prefix);
      const { ipAccess: _declared, ...rest } = route;
      return {
        ...rest,
        ...(resilience === undefined ? {} : { resilience }),
        ...(idempotency === undefined ? {} : { idempotency }),
        // Presence only: the spec documents that a network policy
        // gates the route (403 IP_NOT_ALLOWED), never the ranges.
        ...(ipAccess !== undefined &&
        (ipAccess.allow.length > 0 || ipAccess.deny.length > 0)
          ? { ipAccess: true as const }
          : {}),
        // Presence only, same rule: an "either" route accepts
        // certificates only when bindings are configured.
        ...(this.mtls !== undefined && route.auth === "either"
          ? { mtls: true as const }
          : {}),
        // Which bearer tracks an "either" route actually accepts, so
        // the spec never advertises a JWT track that is not wired.
        ...(route.auth === "either"
          ? {
              bearerTracks: [
                ...(this.jwt !== undefined ? ["jwt" as const] : []),
                ...(this.oauth !== undefined ? ["oauth" as const] : []),
              ],
            }
          : {}),
      };
    });
    return generateOpenApi(routes, this.openApiInfo);
  }

  private activeBan(keyId: string): Ban | undefined {
    const ban = this.bans.get(keyId);
    if (ban === undefined) return undefined;
    if (this.now() < ban.expiresAt) return ban;
    // Expired: auto-unban with a clean abuse slate so stale window events
    // cannot immediately re-ban the key.
    this.bans.delete(keyId);
    this.abuseStates.delete(keyId);
    return undefined;
  }

  private createBan(keyId: string, reason: BanReason, detail: string): Ban {
    const bannedAt = this.now();
    const ban: Ban = {
      keyId,
      reason,
      bannedAt,
      expiresAt: bannedAt + this.abuse.banDurationMs,
      detail,
    };
    this.bans.set(keyId, ban);
    return ban;
  }

  // --------------------------------------------------------------- handle

  /**
   * Entry point. CORS wraps the decision chain: a preflight on a
   * CORS route is judged and answered here (before authentication,
   * quota, and rate limiting — browsers send preflights without
   * credentials and they must consume nothing), and an actual
   * response on a CORS route gets its `Access-Control-*` headers
   * injected whatever the chain decided, so browser code can read
   * gateway error bodies too. Admin and OpenAPI traffic is never
   * CORS-decorated.
   */
  async handle(req: GatewayRequest): Promise<GatewayResponse> {
    // Encoding negotiation is judged once, here, but only enforced
    // inside the chain (the 406 gate sits after auth/permission/
    // version, so an unauthenticated caller learns nothing about
    // the route table) and only applied to the finished response
    // below, after CORS and tracing decoration — so cache and
    // idempotency stores always keep the identity body.
    const decision = this.encodingDecision(req);
    // Certificate expiry-warning headers are decided inside the
    // chain (only when a certificate actually authenticates) and
    // merged here, after the stores settle, like the traceparent.
    const certWarning: { headers: Record<string, string> } = { headers: {} };
    const runInner = () =>
      this.certWarningStore.run(certWarning, () =>
        this.handleInner(req, decision),
      );
    const withCertWarning = (response: GatewayResponse): GatewayResponse =>
      Object.keys(certWarning.headers).length === 0
        ? response
        : {
            ...response,
            headers: { ...response.headers, ...certWarning.headers },
          };
    if (!this.tracing.enabled) {
      return this.applyCompression(
        req,
        withCertWarning(await runInner()),
        decision,
      );
    }
    const headers = normalizeHeaders(req.headers);
    const ctx = resolveTraceContext(headers["traceparent"], this.tracing);
    if (ctx.source === "propagated") this.tracingCounters.propagated += 1;
    else if (ctx.source === "generated") this.tracingCounters.generated += 1;
    else this.tracingCounters.invalidDowngraded += 1;
    const response = withCertWarning(
      await this.traceStore.run(ctx, runInner),
    );
    // Echo the gateway hop's context so the caller can correlate its
    // logs with the gateway's and the upstream's. This runs after the
    // cache/idempotency stores settled, so a stored response never
    // carries a previous request's traceparent.
    const decorated: GatewayResponse = {
      ...response,
      headers: { ...response.headers, traceparent: formatTraceparent(ctx) },
    };
    if (this.tracing.includeTraceIdInErrors && decorated.status >= 400) {
      try {
        const parsed = JSON.parse(decorated.body as string) as {
          error?: Record<string, unknown>;
        };
        if (parsed.error !== undefined && typeof parsed.error === "object") {
          parsed.error["traceId"] = ctx.traceId;
          decorated.body = JSON.stringify(parsed);
          if (decorated.headers["content-length"] !== undefined) {
            decorated.headers["content-length"] = String(
              Buffer.byteLength(decorated.body as string),
            );
          }
        }
      } catch {
        // Non-JSON error body (upstream's own): leave it untouched.
      }
    }
    return this.applyCompression(req, decorated, decision);
  }

  /** Negotiate `Accept-Encoding` for the matched route, if it compresses. */
  private encodingDecision(req: GatewayRequest): EncodingDecision | undefined {
    const rawPath = typeof req.path === "string" && req.path.length > 0 ? req.path : "/";
    const path = rawPath.split("?")[0] ?? "/";
    if (path === "/admin" || path.startsWith("/admin/") || path === "/openapi.json") {
      return undefined;
    }
    const route = this.matchRoute(path);
    if (route === undefined) return undefined;
    const policy = this.compressionByRoute.get(route.prefix);
    if (policy === undefined) return undefined;
    const headers = normalizeHeaders(req.headers);
    return {
      routePrefix: route.prefix,
      policy,
      negotiation: negotiateEncoding(headers["accept-encoding"]),
      notAcceptableCounted: false,
    };
  }

  /**
   * Final response transform for compression routes. Counts every
   * judged response in exactly one bucket (compressed / identity /
   * not-acceptable / named skip) and merges `Vary: Accept-Encoding`
   * into identity and skipped answers too, so shared caches
   * partition by coding. CORS preflights never reach here as
   * judged responses: they return inside `handleInner`, but this
   * wrapper would still see them — they are detected and passed
   * through uncounted.
   */
  private async applyCompression(
    req: GatewayRequest,
    response: GatewayResponse,
    decision: EncodingDecision | undefined,
  ): Promise<GatewayResponse> {
    if (decision === undefined) return response;
    const method = (req.method ?? "").toUpperCase();
    const headers = normalizeHeaders(req.headers);
    if (
      method === "OPTIONS" &&
      headers["origin"] !== undefined &&
      headers["access-control-request-method"] !== undefined &&
      this.corsByRoute.has(decision.routePrefix)
    ) {
      return response;
    }
    const counters = this.compressionCounters.get(decision.routePrefix)!;
    const { negotiation } = decision;
    if (negotiation.encoding === "identity") {
      counters.identity += 1;
      return { ...response, headers: withAcceptEncodingVary(response.headers) };
    }
    if (negotiation.encoding === "not-acceptable") {
      // The 406 gate inside the chain counts and answers requests
      // that reach it. Responses decided before that gate (auth,
      // ban, method, sunset) are gateway errors the client still
      // needs to read, so they go out identity and count as such.
      if (decision.notAcceptableCounted) return response;
      counters.identity += 1;
      return { ...response, headers: withAcceptEncodingVary(response.headers) };
    }
    // Negotiation chose gzip. Internal bodies are always strings
    // here (only this transform produces a Buffer).
    const body = response.body as string;
    const skip = compressionSkipReason(
      decision.policy,
      method,
      response.status,
      response.headers,
      Buffer.byteLength(body),
      negotiation.identityQ === 0,
    );
    if (skip !== undefined) {
      if (
        negotiation.identityQ === 0 &&
        skip !== "no-body-status" &&
        skip !== "head" &&
        skip !== "already-encoded"
      ) {
        // Identity was refused and a hard exclusion blocks gzip:
        // answer 406 rather than a representation the client
        // refused. (The upstream already ran; the pre-execution
        // 406 gate covers the neither-acceptable case, this covers
        // representations that turn out untransformable.)
        counters.notAcceptable += 1;
        return errorResponse(
          406,
          "ENCODING_NOT_ACCEPTABLE",
          "response cannot be sent in an acceptable content coding (gateway offers gzip or identity)",
          { vary: "Accept-Encoding", "x-gateway-route": decision.routePrefix },
        );
      }
      counters.skips[skip] += 1;
      return { ...response, headers: withAcceptEncodingVary(response.headers) };
    }
    const gzipped = await gzipResponse(decision.policy, response.headers, body);
    counters.compressed += 1;
    counters.bytesIn += Buffer.byteLength(body);
    counters.bytesOut += gzipped.body.length;
    return { status: response.status, headers: gzipped.headers, body: gzipped.body };
  }

  /** mTLS certificate-track counters for operators. */
  mtlsStats(): MtlsStats {
    return {
      enabled: this.mtls !== undefined,
      bindings: this.mtls?.bindings.length ?? 0,
      revokedFingerprints: this.mtls?.revokedFingerprints.size ?? 0,
      revocationSnapshotAgeMs:
        this.mtls?.revocationSnapshotAt === undefined
          ? null
          : Math.max(0, this.now() - this.mtls.revocationSnapshotAt),
      authenticated: this.mtlsCounters.authenticated,
      rejections: { ...this.mtlsCounters.rejections },
      expiryWarnings: this.mtlsCounters.expiryWarnings,
      mixedMethodRejections: this.mtlsCounters.mixedMethodRejections,
    };
  }

  /** OAuth introspection counters for operators. */
  oauthIntrospectionStats(): OAuthIntrospectionStats {
    if (this.oauth === undefined) {
      return {
        enabled: false,
        authenticated: 0,
        introspections: 0,
        cacheHits: 0,
        cacheMisses: 0,
        coalesced: 0,
        cacheSize: 0,
        cacheEvictions: 0,
        rejections: {},
      };
    }
    return this.oauth.stats();
  }

  /**
   * Drop a token's cached introspection answer (revocation webhook
   * hook): the next request carrying it re-introspects immediately
   * instead of riding the cache bound. Returns true when a cached
   * entry was present.
   */
  invalidateOAuthToken(token: string): boolean {
    return this.oauth?.invalidate(token) ?? false;
  }

  /** Trace-context counters for operators. */
  tracingStats(): TracingStats {
    return { enabled: this.tracing.enabled, ...this.tracingCounters };
  }

  private async handleInner(
    req: GatewayRequest,
    decision: EncodingDecision | undefined,
  ): Promise<GatewayResponse> {
    const method = (req.method ?? "").toUpperCase();
    const rawPath = typeof req.path === "string" && req.path.length > 0 ? req.path : "/";
    const path = rawPath.split("?")[0] ?? "/";
    const headers = normalizeHeaders(req.headers);
    const isAdminOrSpec =
      path === "/admin" || path.startsWith("/admin/") || path === "/openapi.json";
    const route = isAdminOrSpec ? undefined : this.matchRoute(path);
    // Network gate first, before CORS preflights and authentication:
    // a caller outside the route's CIDR policy gets a named 403 and
    // learns nothing about origins, credentials, or scopes. The
    // denial meters unattributed even when a key was presented.
    let clientIp: string | undefined;
    if (route !== undefined) {
      const ipPolicy = this.ipAccessByRoute.get(route.prefix);
      if (ipPolicy !== undefined) {
        const counters = this.ipAccessCounters.get(route.prefix)!;
        const verdict = judgeIpAccess(
          ipPolicy,
          req.clientIp,
          headers["x-forwarded-for"],
        );
        counters.checked += 1;
        if (verdict.forwarded === "resolved") counters.forwardedResolved += 1;
        else if (verdict.forwarded === "ignored-untrusted") {
          counters.forwardedIgnored += 1;
        }
        if (!verdict.allowed) {
          counters.denied += 1;
          if (verdict.reason === "denylist") counters.deniedByDenylist += 1;
          else if (verdict.reason === "not-in-allowlist") {
            counters.deniedNotInAllowlist += 1;
          } else counters.deniedUnjudgeable += 1;
          this.record(null, method, path, route.prefix, 403, "ip_not_allowed");
          return {
            status: 403,
            headers: {
              "content-type": "application/json",
              "x-gateway-route": route.prefix,
            },
            body: JSON.stringify({
              error: {
                code: "IP_NOT_ALLOWED",
                message: "client address is not permitted on this route",
                reason: verdict.reason,
              },
            }),
          };
        }
        counters.allowed += 1;
        clientIp = verdict.clientIp;
      }
    }
    const policy = route === undefined ? undefined : this.corsByRoute.get(route.prefix);
    if (route !== undefined && policy !== undefined) {
      const counters = this.corsCounters.get(route.prefix)!;
      const origin = headers["origin"];
      const requestMethod = headers["access-control-request-method"];
      if (method === "OPTIONS" && origin !== undefined && requestMethod !== undefined) {
        const verdict = judgeCorsPreflight(
          policy,
          origin,
          requestMethod,
          headers["access-control-request-headers"],
        );
        if (verdict.ok) {
          counters.preflights += 1;
          this.record(null, method, path, route.prefix, 204, "cors_preflight");
          return { status: 204, headers: { ...verdict.headers, "content-length": "0" }, body: "" };
        }
        counters.preflightRejections += 1;
        this.record(null, method, path, route.prefix, 403, "cors_preflight_rejected");
        return errorResponse(403, verdict.code, verdict.message, {
          vary: "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
          "x-gateway-route": route.prefix,
        });
      }
      const response = await this.handleRequest(req, decision, clientIp);
      if (origin !== undefined) {
        if (matchCorsOrigin(policy, origin) !== undefined) counters.originAllowed += 1;
        else counters.originRejected += 1;
      }
      // The gateway policy owns the CORS surface: strip any
      // upstream-supplied Access-Control-* headers, merge Vary,
      // then apply the policy's verdict for this origin.
      const merged: Record<string, string> = {};
      const varyTokens: string[] = [];
      for (const [name, value] of Object.entries(response.headers)) {
        const lower = name.toLowerCase();
        if (lower.startsWith("access-control-")) continue;
        if (lower === "vary") {
          for (const token of value.split(",")) {
            const trimmed = token.trim();
            if (trimmed.length > 0 && !varyTokens.some((t) => t.toLowerCase() === trimmed.toLowerCase())) {
              varyTokens.push(trimmed);
            }
          }
          continue;
        }
        merged[name] = value;
      }
      if (!varyTokens.some((t) => t.toLowerCase() === "origin")) varyTokens.push("Origin");
      const { vary: _policyVary, ...corsHeaders } = corsActualHeaders(policy, origin);
      return {
        ...response,
        headers: { ...merged, ...corsHeaders, vary: varyTokens.join(", ") },
      };
    }
    return this.handleRequest(req, decision, clientIp);
  }

  private async handleRequest(
    req: GatewayRequest,
    decision: EncodingDecision | undefined,
    clientIp: string | undefined,
  ): Promise<GatewayResponse> {
    const method = (req.method ?? "").toUpperCase();
    const rawPath = typeof req.path === "string" && req.path.length > 0 ? req.path : "/";
    const path = rawPath.split("?")[0] ?? "/";
    const headers = normalizeHeaders(req.headers);
    const body = req.body ?? "";

    if (path === "/admin" || path.startsWith("/admin/")) {
      return this.handleAdmin(method, path, headers, body, rawPath.split("?")[1] ?? "");
    }

    // The generated OpenAPI document is public documentation surface:
    // no API key, no metering attribution, one usage-log entry.
    if (this.openApiEnabled && method === "GET" && path === "/openapi.json") {
      this.record(null, method, path, null, 200, "openapi");
      return jsonResponse(200, this.openApiDocument());
    }

    // 1. Route match + credential authentication. The auth mode is
    //    per-route, so routing decides which credential a request must
    //    present — but rejection precedence still protects the route
    //    table: without a valid credential an unknown path is 401,
    //    never 404. Both presented credentials are authenticated
    //    independently; an invalid credential of the other kind never
    //    poisons a valid one (a garbage Bearer header on an API-key
    //    route is ignored, and vice versa). A missing or unknown key
    //    is a plain 401 UNAUTHORIZED; a recognized but dead credential
    //    is named (KEY_REVOKED / KEY_ROTATED_OUT) and counted, so a
    //    client still holding a rotated-out secret learns to swap it
    //    instead of debugging a generic auth failure. Only a caller
    //    already holding the exact secret learns this — there is no
    //    enumeration oracle for keys the caller does not possess.
    const route = this.matchRoute(path);
    const presentedKey = headers["x-api-key"];
    const keyAuth =
      presentedKey === undefined ? {} : this.authenticate(presentedKey);
    const keyRecord = keyAuth.record;
    const deadKey = keyAuth.dead;
    const bearer = parseBearerToken(headers["authorization"]);
    // Bearer-track dispatch is pinned: an "oauth" route always
    // introspects; a JWT-shaped token (three segments) on a route
    // that accepts JWTs goes to local verification only and never
    // falls back to introspection when it fails (a revoked or
    // expired JWT must not sneak in through the other track); any
    // other bearer token on an "oauth"/"either" route (or an
    // unmatched path, mirroring the JWT track) is introspected.
    // Opaque tokens are never sent to the endpoint from routes that
    // do not accept them.
    const routeAuth = route?.auth ?? "api-key";
    const jwtShaped = bearer !== undefined && bearer.split(".").length === 3;
    const useJwtTrack =
      bearer !== undefined &&
      this.jwt !== undefined &&
      routeAuth !== "oauth" &&
      (route === undefined ||
        routeAuth !== "either" ||
        jwtShaped ||
        this.oauth === undefined);
    const useOauthTrack =
      bearer !== undefined &&
      bearer.length > 0 &&
      this.oauth !== undefined &&
      (routeAuth === "oauth" ||
        ((route === undefined || routeAuth === "either") &&
          !(jwtShaped && this.jwt !== undefined)));
    let identity: JwtIdentity | undefined;
    let jwtFailure: { code: string; message: string } | undefined;
    if (useJwtTrack) {
      try {
        identity = verifyJwt(bearer, this.jwt, this.now());
      } catch (err) {
        if (err instanceof JwtVerificationError) {
          jwtFailure = { code: err.code, message: err.message };
        } else {
          throw err;
        }
      }
      if (
        identity !== undefined &&
        (identity.subject === undefined || identity.subject.length === 0)
      ) {
        // A subject-less token has no stable principal to meter,
        // rate-limit, or ban; the gateway requires `sub`.
        jwtFailure = {
          code: "JWT_MISSING_SUBJECT",
          message: 'token carries no "sub" claim',
        };
        identity = undefined;
      }
    }
    const keyPrincipal: Principal | undefined =
      keyRecord === undefined
        ? undefined
        : {
            id: keyRecord.principalId,
            tenantId: keyRecord.tenantId,
            kind: "api-key",
            keyRecord,
          };
    const jwtPrincipal: Principal | undefined =
      identity === undefined
        ? undefined
        : {
            id: `jwt:${identity.subject}`,
            tenantId: identity.tenantId ?? DEFAULT_TENANT_ID,
            kind: "jwt",
            identity,
          };
    let oauthIdentity: OAuthIdentity | undefined;
    let oauthFailure: IntrospectionError | undefined;
    if (useOauthTrack) {
      try {
        oauthIdentity = await this.oauth!.authenticate(bearer!, this.now());
      } catch (err) {
        if (err instanceof IntrospectionError) {
          oauthFailure = err;
        } else {
          throw err;
        }
      }
    }
    const oauthPrincipal: Principal | undefined =
      oauthIdentity === undefined
        ? undefined
        : {
            id: `oauth:${oauthIdentity.subject}`,
            tenantId: oauthIdentity.tenantId ?? DEFAULT_TENANT_ID,
            kind: "oauth",
            oauthIdentity,
          };
    // Certificate track: judged independently like the others. The
    // metadata comes from the transport adapter (terminator-verified),
    // never from a header. A failure is only *reported* on routes
    // that accept certificates; elsewhere it is ignored whole, so a
    // partner cert riding along on an API-key route changes nothing.
    let certIdentity: MtlsIdentity | undefined;
    let certFailure: MtlsAuthError | undefined;
    if (req.clientCertificate !== undefined && this.mtls !== undefined) {
      try {
        certIdentity = authenticateClientCertificate(
          req.clientCertificate,
          this.mtls,
          this.now(),
        );
      } catch (err) {
        if (err instanceof MtlsAuthError) {
          certFailure = err;
        } else {
          throw err;
        }
      }
    }
    const certPrincipal: Principal | undefined =
      certIdentity === undefined
        ? undefined
        : {
            id: certIdentity.principalId,
            tenantId: certIdentity.tenantId,
            kind: "mtls",
            certIdentity,
          };

    if (route === undefined) {
      const principal =
        keyPrincipal ?? jwtPrincipal ?? oauthPrincipal ?? certPrincipal;
      if (principal === undefined) {
        if (deadKey !== undefined) {
          return this.rejectDeadKey(deadKey, method, path, null);
        }
        if (certFailure !== undefined) {
          return this.rejectCertificate(certFailure, method, path, null);
        }
        if (oauthFailure !== undefined) {
          this.record(null, method, path, null, oauthFailure.httpStatus, "oauth_rejected");
          return oauthErrorResponse(oauthFailure);
        }
        if (jwtFailure !== undefined) {
          this.record(null, method, path, null, 401, "jwt_rejected");
          return jwtErrorResponse(jwtFailure);
        }
        this.record(null, method, path, null, 401, "unauthorized");
        return errorResponse(401, "UNAUTHORIZED", "missing or invalid credentials");
      }
      this.touchUsage(principal).totalRequests += 1;
      if (principal.keyRecord !== undefined) this.markKeyUse(principal.keyRecord);
      this.record(principal, method, path, null, 404, "no_route");
      return errorResponse(404, "NO_ROUTE", `no route matches ${path}`);
    }

    // 2. Auth-mode gate. On "either" routes the API-key identity wins
    //    when both credentials verify, so dual-credential clients keep
    //    their existing metering. A presented-but-invalid bearer token
    //    is reported by its named JWT code (RFC 6750 invalid_token);
    //    a valid credential of the wrong kind is attributed in the
    //    log so operators can see the client used the wrong track.
    const authMode = route.auth ?? "api-key";
    // A verified certificate beside a second valid credential kind is
    // ambiguous identity (which principal meters, bans, bills?) and
    // fails closed on routes that accept certificates. Invalid
    // credentials of the other kind never poison, as before.
    if (
      (authMode === "mtls" || authMode === "either") &&
      certPrincipal !== undefined &&
      (keyPrincipal !== undefined ||
        jwtPrincipal !== undefined ||
        oauthPrincipal !== undefined)
    ) {
      this.mtlsCounters.mixedMethodRejections += 1;
      this.touchUsage(certPrincipal).totalRequests += 1;
      this.record(certPrincipal, method, path, route.prefix, 401, "auth_method_mixed");
      return errorResponse(
        401,
        "AUTH_METHOD_MIXED",
        "present exactly one credential kind: a client certificate must not be combined with an API key or bearer credential",
        { "x-gateway-route": route.prefix },
      );
    }
    const principal =
      authMode === "api-key"
        ? keyPrincipal
        : authMode === "jwt"
          ? jwtPrincipal
          : authMode === "mtls"
            ? certPrincipal
            : authMode === "oauth"
              ? oauthPrincipal
              : (keyPrincipal ?? jwtPrincipal ?? oauthPrincipal ?? certPrincipal);
    if (principal === undefined) {
      if (
        (authMode === "api-key" || authMode === "either") &&
        deadKey !== undefined
      ) {
        return this.rejectDeadKey(deadKey, method, path, route.prefix);
      }
      if (
        (authMode === "mtls" || authMode === "either") &&
        certFailure !== undefined
      ) {
        return this.rejectCertificate(certFailure, method, path, route.prefix);
      }
      if (
        (authMode === "oauth" || authMode === "either") &&
        oauthFailure !== undefined
      ) {
        this.record(
          null,
          method,
          path,
          route.prefix,
          oauthFailure.httpStatus,
          "oauth_rejected",
        );
        return oauthErrorResponse(oauthFailure);
      }
      if (
        (authMode === "jwt" || authMode === "either") &&
        bearer !== undefined &&
        jwtFailure !== undefined
      ) {
        this.record(null, method, path, route.prefix, 401, "jwt_rejected");
        return jwtErrorResponse(jwtFailure);
      }
      const wrongKind =
        authMode === "jwt"
          ? (keyPrincipal ?? oauthPrincipal ?? certPrincipal)
          : authMode === "api-key"
            ? (jwtPrincipal ?? oauthPrincipal ?? certPrincipal)
            : authMode === "mtls"
              ? (keyPrincipal ?? jwtPrincipal ?? oauthPrincipal)
              : authMode === "oauth"
                ? (keyPrincipal ?? jwtPrincipal ?? certPrincipal)
                : undefined;
      if (wrongKind !== undefined) {
        this.touchUsage(wrongKind).totalRequests += 1;
        this.record(wrongKind, method, path, route.prefix, 401, "unauthorized");
      } else {
        this.record(null, method, path, route.prefix, 401, "unauthorized");
      }
      if (authMode === "mtls") {
        return errorResponse(
          401,
          "CERT_MISSING",
          "this route requires a client certificate (mTLS)",
          { "x-gateway-route": route.prefix },
        );
      }
      if (authMode === "jwt") {
        return errorResponse(
          401,
          "JWT_MISSING_TOKEN",
          "this route requires a JWT bearer token",
          { "www-authenticate": 'Bearer realm="api-gateway"' },
        );
      }
      if (authMode === "oauth") {
        return errorResponse(
          401,
          "OAUTH_MISSING_TOKEN",
          "this route requires an OAuth bearer token",
          { "www-authenticate": 'Bearer realm="api-gateway"' },
        );
      }
      return errorResponse(
        401,
        "UNAUTHORIZED",
        authMode === "api-key"
          ? "missing or invalid API key"
          : "missing or invalid credentials",
      );
    }
    const usage = this.touchUsage(principal);
    usage.totalRequests += 1;
    if (principal.keyRecord !== undefined) this.markKeyUse(principal.keyRecord);
    if (principal.certIdentity !== undefined) {
      this.mtlsCounters.authenticated += 1;
      if (principal.certIdentity.expiringSoon) {
        this.mtlsCounters.expiryWarnings += 1;
        const holder = this.certWarningStore.getStore();
        if (holder !== undefined) {
          holder.headers = certificateExpiryHeaders(principal.certIdentity);
        }
      }
    }
    // Downstream enforcement keys on the principal id/tenant for both
    // tracks; `key` is that principal.
    const key = principal;

    // 3. Identity binding: a JWT tenant claim must name a declared
    //    tenant (an unknown tenant never silently bills `default`;
    //    certificate binding tenants are checked at construction),
    //    and token/binding scopes must cover requiredScopes.
    if (
      principal.kind === "jwt" ||
      principal.kind === "mtls" ||
      principal.kind === "oauth"
    ) {
      if (
        (principal.kind === "jwt" || principal.kind === "oauth") &&
        !this.quotas.has(principal.tenantId)
      ) {
        usage.forbidden += 1;
        this.record(
          principal,
          method,
          path,
          route.prefix,
          403,
          principal.kind === "jwt" ? "jwt_unknown_tenant" : "oauth_unknown_tenant",
        );
        return errorResponse(
          403,
          principal.kind === "jwt" ? "JWT_UNKNOWN_TENANT" : "OAUTH_UNKNOWN_TENANT",
          `token tenant "${principal.tenantId}" is not a declared tenant`,
          { "x-gateway-route": route.prefix },
        );
      }
      if (route.requiredScopes !== undefined) {
        const granted = new Set(
          principal.identity?.scopes ??
            principal.oauthIdentity?.scopes ??
            principal.certIdentity!.scopes,
        );
        const missing = route.requiredScopes.filter((s) => !granted.has(s));
        if (missing.length > 0) {
          usage.scopeRejections += 1;
          this.record(principal, method, path, route.prefix, 403, "insufficient_scope");
          return {
            status: 403,
            headers: {
              "content-type": "application/json",
              // RFC 6750 challenge only where a bearer credential
              // was presented; certificate callers get the named
              // body without a challenge they cannot answer.
              ...(principal.kind === "jwt" || principal.kind === "oauth"
                ? {
                    "www-authenticate": `Bearer realm="api-gateway", error="insufficient_scope", scope="${route.requiredScopes.join(" ")}"`,
                  }
                : {}),
              "x-gateway-route": route.prefix,
            },
            body: JSON.stringify({
              error: {
                code: "INSUFFICIENT_SCOPE",
                message: `${principal.kind === "mtls" ? "certificate binding" : "token"} is missing required scope(s): ${missing.join(", ")}`,
                requiredScopes: [...route.requiredScopes],
                missingScopes: missing,
              },
            }),
          };
        }
      }
    }

    // 4. Ban check (principal-wide, before method/permission).
    const ban = this.activeBan(key.id);
    if (ban !== undefined) {
      usage.bannedRejections += 1;
      this.record(key, method, path, route.prefix, 403, "banned");
      return bannedResponse(ban, this.now());
    }

    // 5. Method allowlist, then per-key route permission (API-key
    //    track; JWT callers are authorized by the scope gate above).
    if (
      route.methods !== undefined &&
      !route.methods.some((m) => m.toUpperCase() === method)
    ) {
      this.record(key, method, path, route.prefix, 405, "method_not_allowed");
      return errorResponse(
        405,
        "METHOD_NOT_ALLOWED",
        `${method} is not allowed on ${route.prefix}`,
        { allow: route.methods.map((m) => m.toUpperCase()).join(", ") },
      );
    }
    if (
      principal.keyRecord !== undefined &&
      !principal.keyRecord.allowedPrefixes.includes("*") &&
      !principal.keyRecord.allowedPrefixes.includes(route.prefix)
    ) {
      usage.forbidden += 1;
      this.record(key, method, path, route.prefix, 403, "forbidden");
      return errorResponse(
        403,
        "FORBIDDEN_ROUTE",
        `key ${key.id} is not permitted to call ${route.prefix}`,
      );
    }

    // 5b. Version lifecycle gate. Judged after authentication and
    //    route permission (an unauthenticated caller learns nothing
    //    about the route table's versions) and before idempotency
    //    replay, schema, quota, breaker, and bucket: a sunset version
    //    is gone, so even a stored idempotent response is not
    //    replayed and the rejection consumes nothing. A deprecated
    //    version still proxies; its lifecycle headers ride every
    //    response from here on and the call counts against the
    //    principal, whatever the downstream outcome.
    const routeVersion = this.versionByRoute.get(route.prefix);
    let versionHeaders: Record<string, string> = {};
    if (routeVersion !== undefined) {
      const state = routeVersionState(routeVersion, this.now());
      if (state === "sunset") {
        usage.sunsetRejections += 1;
        this.record(key, method, path, route.prefix, 410, "version_sunset");
        return {
          status: 410,
          headers: {
            "content-type": "application/json",
            ...deprecationHeaders(routeVersion),
            "x-gateway-route": route.prefix,
          },
          body: JSON.stringify({
            error: {
              code: "VERSION_SUNSET",
              message:
                `API version ${routeVersion.version} on ${route.prefix} was removed` +
                (routeVersion.successor !== undefined
                  ? `; migrate to ${routeVersion.successor}`
                  : ""),
              version: routeVersion.version,
              ...(routeVersion.sunsetAtMs !== undefined
                ? { sunsetAt: new Date(routeVersion.sunsetAtMs).toISOString() }
                : {}),
              ...(routeVersion.successor !== undefined
                ? { successor: routeVersion.successor }
                : {}),
            },
          }),
        };
      }
      if (state === "deprecated") {
        usage.deprecatedCalls += 1;
        versionHeaders = deprecationHeaders(routeVersion);
      }
    }

    // 5c. Encoding negotiation gate. When the client accepts
    //    neither gzip nor identity, the answer is 406 — judged
    //    after authentication, permission, ban, method, and version
    //    (route-table facts stay behind auth) and before
    //    idempotency replay, cache, schema, quota, breaker, bucket,
    //    and the upstream, so a refused representation executes
    //    nothing and consumes nothing.
    if (decision !== undefined && decision.negotiation.encoding === "not-acceptable") {
      decision.notAcceptableCounted = true;
      this.compressionCounters.get(route.prefix)!.notAcceptable += 1;
      this.record(key, method, path, route.prefix, 406, "encoding_not_acceptable");
      return errorResponse(
        406,
        "ENCODING_NOT_ACCEPTABLE",
        "no acceptable content coding: gateway offers gzip or identity",
        { ...versionHeaders, vary: "Accept-Encoding", "x-gateway-route": route.prefix },
      );
    }

    // 5d. Canary cohort assignment. Decided once, right after the
    //     principal is known and before idempotency/cache, so both
    //     stores partition by variant: a stored canary answer is
    //     never replayed to a stable principal (or vice versa) even
    //     after a ramp move. Pure hashing — no state is consulted.
    const canary = this.canaryByRoute.get(route.prefix);
    const assignedVariant: CanaryVariant =
      canary === undefined ? "stable" : canary.decide(route.prefix, key.id);
    const variantPartition = canary === undefined ? "" : `${assignedVariant}\n`;

    // 5e. Parameter contract. Judged after authentication,
    //     permission, ban, method, version, and encoding gates
    //     (route-table facts stay behind auth) and before
    //     idempotency replay and the response cache, so a request
    //     outside the published contract is never answered from a
    //     store and consumes no quota, probe, or token. Coerced
    //     values ride to the upstream handler as `req.parameters`.
    const contract = this.contractByRoute.get(route.prefix);
    let coercedParameters: CoercedParameters | undefined;
    if (contract !== undefined) {
      const counters = this.contractCounters.get(route.prefix)!;
      counters.checked += 1;
      const verdict = validateContract(
        contract,
        rawPath.split("?").slice(1).join("?"),
        headers,
      );
      if (verdict.violations.length > 0) {
        counters.rejected += 1;
        counters.violations += verdict.violations.length;
        usage.contractViolations += 1;
        this.record(key, method, path, route.prefix, 422, "contract_violation");
        return {
          status: 422,
          headers: {
            "content-type": "application/json",
            ...versionHeaders,
            "x-gateway-route": route.prefix,
          },
          body: JSON.stringify({
            error: {
              code: "CONTRACT_VIOLATION",
              message: "request parameters failed contract validation",
              violations: verdict.violations,
            },
          }),
        };
      }
      counters.accepted += 1;
      coercedParameters = verdict.values;
    }

    // 6. Idempotency-Key dedupe (routes that opt in). Resolved before
    //    the schema contract, burst heuristic, breaker, and bucket: a
    //    replay is answered from the store without consuming any of
    //    them, and a fingerprint conflict is reported as a key-reuse
    //    error even if the new body would also fail the schema. A
    //    first attempt claims the key in-flight; every later exit
    //    path either completes the claim (upstream answered < 500)
    //    or releases it, so a rejected/failed attempt never poisons
    //    the key for a legitimate retry.
    let idemClaim: { scopeKey: string; fingerprint: string; ttlMs: number } | undefined;
    const idemStore = this.idempotencyStores.get(route.prefix);
    const releaseIdem = (): void => {
      if (idemClaim !== undefined && idemStore !== undefined) {
        idemStore.release(idemClaim.scopeKey, idemClaim.fingerprint);
      }
    };
    const idemPolicy = this.idempotencyByRoute.get(route.prefix);
    const presentedIdemKey = headers["idempotency-key"];
    if (idemPolicy !== undefined && idemStore !== undefined && presentedIdemKey !== undefined) {
      if (presentedIdemKey.length === 0 || presentedIdemKey.length > 255) {
        this.record(key, method, path, route.prefix, 400, "idempotency_invalid_key");
        return errorResponse(
          400,
          "INVALID_IDEMPOTENCY_KEY",
          "Idempotency-Key must be 1-255 characters",
          { ...versionHeaders, "x-gateway-route": route.prefix },
        );
      }
      const fingerprint = requestFingerprint(method, path, body);
      const scopeKey = `${key.id}\n${route.prefix}\n${variantPartition}${presentedIdemKey}`;
      const lookup = idemStore.begin(
        scopeKey,
        fingerprint,
        this.now(),
        idemPolicy.ttlMs,
      );
      if (lookup.kind === "replay") {
        if (usage !== undefined) usage.idempotentReplays += 1;
        this.record(key, method, path, route.prefix, lookup.response.status, "idempotent_replay");
        return {
          status: lookup.response.status,
          headers: {
            ...lookup.response.headers,
            ...versionHeaders,
            ...(canary === undefined ? {} : { "x-variant": assignedVariant }),
            "idempotent-replay": "true",
            "x-gateway-route": route.prefix,
          },
          body: lookup.response.body,
        };
      }
      if (lookup.kind === "conflict") {
        if (usage !== undefined) usage.idempotencyConflicts += 1;
        this.record(key, method, path, route.prefix, 422, "idempotency_conflict");
        return errorResponse(
          422,
          "IDEMPOTENCY_KEY_REUSED",
          "Idempotency-Key was already used with a different request",
          { ...versionHeaders, "x-gateway-route": route.prefix },
        );
      }
      if (lookup.kind === "in-progress") {
        this.record(key, method, path, route.prefix, 409, "idempotency_in_progress");
        return errorResponse(
          409,
          "IDEMPOTENCY_IN_PROGRESS",
          "a request with this Idempotency-Key is still executing; retry shortly",
          { ...versionHeaders, "retry-after": "1", "x-gateway-route": route.prefix },
        );
      }
      idemClaim = { scopeKey, fingerprint, ttlMs: idemPolicy.ttlMs };
    }

    // 6b. Response cache (routes that opt in, GET only). Judged after
    //    authentication, permission, ban, version, and idempotency —
    //    a cached body is never served to a caller who could not have
    //    fetched it live, and a sunset version replays nothing — and
    //    before schema, burst, quota, breaker, and bucket, so a hit
    //    consumes none of them. A miss is counted here; the store
    //    decision happens on the upstream answer below.
    const cachePolicy = this.cacheByRoute.get(route.prefix);
    const cacheStore = this.cacheStores.get(route.prefix);
    const cacheCounters = this.cacheCounters.get(route.prefix);
    const cacheable = cachePolicy !== undefined && method === "GET";
    let cacheKey: string | undefined;
    if (cacheable && cacheStore !== undefined && cacheCounters !== undefined) {
      cacheKey = variantPartition + cacheKeyFor(cachePolicy, method, rawPath, headers);
      const hit = cacheStore.get(cacheKey, this.now());
      if (hit !== undefined) {
        cacheCounters.hits += 1;
        usage.cacheHits += 1;
        const ageSeconds = Math.max(0, Math.floor((this.now() - hit.storedAtMs) / 1000));
        const hitHeaders: Record<string, string> = {
          ...hit.headers,
          ...versionHeaders,
          etag: hit.etag,
          ...(canary === undefined ? {} : { "x-variant": assignedVariant }),
          "x-cache": "HIT",
          age: String(ageSeconds),
          "x-gateway-route": route.prefix,
        };
        if (hitHeaders["cache-control"] === undefined) {
          hitHeaders["cache-control"] =
            `public, max-age=${Math.floor(cachePolicy.ttlMs / 1000)}`;
        }
        if (cachePolicy.varyHeaders.length > 0 && hitHeaders["vary"] === undefined) {
          hitHeaders["vary"] = cachePolicy.varyHeaders.join(", ");
        }
        if (ifNoneMatchMatches(headers["if-none-match"], hit.etag)) {
          cacheCounters.notModified += 1;
          usage.cacheNotModified += 1;
          this.record(key, method, path, route.prefix, 304, "cache_not_modified");
          return { status: 304, headers: hitHeaders, body: "" };
        }
        this.record(key, method, path, route.prefix, hit.status, "cache_hit");
        return { status: hit.status, headers: hitHeaders, body: hit.body };
      }
      cacheCounters.misses += 1;
      usage.cacheMisses += 1;
    }

    // 7. Request-schema contract. Validated before the burst heuristic,
    //    breaker, and token bucket so a malformed body never consumes a
    //    token, a half-open probe slot, or an upstream call.
    if (route.requestSchema !== undefined) {
      const violations = validateRequestBody(body, route.requestSchema);
      if (violations.length > 0) {
        releaseIdem();
        if (usage !== undefined) usage.schemaViolations += 1;
        this.record(key, method, path, route.prefix, 422, "schema_violation");
        return {
          status: 422,
          headers: {
            "content-type": "application/json",
            ...versionHeaders,
            "x-gateway-route": route.prefix,
          },
          body: JSON.stringify({
            error: {
              code: "SCHEMA_VIOLATION",
              message: "request body failed schema validation",
              violations,
            },
          }),
        };
      }
    }

    // 7b. GraphQL query-cost guard (routes that opt in). Judged after
    //     auth, permission, version, contract, and schema — route
    //     facts stay behind auth — and before burst, quota, breaker,
    //     and bucket, so a rejected query consumes none of them and
    //     never reaches the upstream. An admitted query's complexity
    //     may fold into the tenant quota (quotaUnits, charged at the
    //     usual commit point below); the rate-limit bucket still
    //     charges one token per HTTP request, batch included.
    let graphqlQuotaUnits = 1;
    let graphqlHeaders: Record<string, string> = {};
    const graphqlPolicy = this.graphqlByRoute.get(route.prefix);
    if (graphqlPolicy !== undefined) {
      const counters = this.graphqlCounters.get(route.prefix)!;
      counters.checked += 1;
      const envelopes: { query: unknown; variables: unknown; operationName: unknown }[] =
        [];
      let envelopeError: string | undefined;
      if (method === "GET") {
        const params = new URLSearchParams(rawPath.split("?").slice(1).join("?"));
        let variables: unknown;
        const rawVariables = params.get("variables");
        if (rawVariables !== null) {
          try {
            variables = JSON.parse(rawVariables);
          } catch {
            envelopeError = "variables query parameter is not valid JSON";
          }
        }
        envelopes.push({
          query: params.get("query") ?? undefined,
          variables,
          operationName: params.get("operationName") ?? undefined,
        });
      } else {
        let parsed: unknown;
        try {
          parsed = JSON.parse(body);
        } catch {
          envelopeError = "request body is not valid JSON";
        }
        if (envelopeError === undefined) {
          const items = Array.isArray(parsed) ? parsed : [parsed];
          if (items.length === 0) envelopeError = "batch must not be empty";
          for (const item of items) {
            if (typeof item !== "object" || item === null || Array.isArray(item)) {
              envelopeError = "each GraphQL envelope must be an object";
              break;
            }
            const record = item as Record<string, unknown>;
            envelopes.push({
              query: record["query"],
              variables: record["variables"],
              operationName: record["operationName"],
            });
          }
        }
      }
      let rejection:
        | { code: string; message: string; metrics: GraphQLQueryMetrics | undefined }
        | undefined =
        envelopeError === undefined
          ? undefined
          : { code: "QUERY_MALFORMED", message: envelopeError, metrics: undefined };
      let totalComplexity = 0;
      let maxDepthSeen = 0;
      let totalQuotaUnits = 0;
      if (rejection === undefined) {
        for (const envelope of envelopes) {
          const verdict = analyzeGraphQLQuery(
            envelope.query,
            envelope.variables,
            envelope.operationName,
            graphqlPolicy,
          );
          if (!verdict.allowed) {
            rejection = {
              code: verdict.code,
              message: verdict.message,
              metrics: verdict.metrics,
            };
            break;
          }
          totalComplexity += verdict.metrics.complexity;
          maxDepthSeen = Math.max(maxDepthSeen, verdict.metrics.depth);
          totalQuotaUnits += verdict.quotaUnits;
        }
      }
      if (rejection !== undefined) {
        releaseIdem();
        counters.rejected += 1;
        counters.rejectionsByCode[rejection.code] =
          (counters.rejectionsByCode[rejection.code] ?? 0) + 1;
        this.record(key, method, path, route.prefix, 400, "graphql_rejected");
        return {
          status: 400,
          headers: {
            "content-type": "application/json",
            ...versionHeaders,
            "x-gateway-route": route.prefix,
          },
          body: JSON.stringify({
            error: {
              code: rejection.code,
              message: rejection.message,
              ...(rejection.metrics === undefined
                ? {}
                : {
                    complexity: rejection.metrics.complexity,
                    depth: rejection.metrics.depth,
                    fieldCount: rejection.metrics.fieldCount,
                    aliasCount: rejection.metrics.aliasCount,
                    limits: {
                      maxDepth: graphqlPolicy.maxDepth,
                      maxComplexity: graphqlPolicy.maxComplexity,
                    },
                  }),
            },
          }),
        };
      }
      counters.admitted += 1;
      counters.admittedComplexity += totalComplexity;
      counters.maxAdmittedComplexity = Math.max(
        counters.maxAdmittedComplexity,
        totalComplexity,
      );
      graphqlQuotaUnits = Math.max(1, totalQuotaUnits);
      graphqlHeaders = {
        "x-graphql-complexity": String(totalComplexity),
        "x-graphql-depth": String(maxDepthSeen),
      };
    }

    // 8. Burst heuristic: count this authorized attempt, then judge.
    const state = this.abuseState(key.id);
    this.pruneAbuse(state);
    state.attempts.push(this.now());
    if (state.attempts.length > this.abuse.burstLimit) {
      releaseIdem();
      const created = this.createBan(
        key.id,
        "BURST",
        `${state.attempts.length} authorized attempts within ${this.abuse.windowMs}ms (limit ${this.abuse.burstLimit})`,
      );
      if (usage !== undefined) usage.bannedRejections += 1;
      this.record(key, method, path, route.prefix, 403, "banned");
      return bannedResponse(created, this.now(), versionHeaders);
    }

    // 9. Tenant quota. Checked before the breaker and the token bucket
    //    so an over-quota tenant is rejected with its own named error
    //    (429 QUOTA_EXCEEDED, distinct from RATE_LIMITED) without
    //    spending a probe slot or a bucket token. The request is only
    //    counted against the quota once it is admitted past the bucket
    //    (step 11), so breaker/rate-limit rejections never consume it.
    let quotaCheck = this.quotas.check(key.tenantId, this.now(), graphqlQuotaUnits);
    const quotaRejection = (): GatewayResponse => {
      releaseIdem();
      if (usage !== undefined) usage.quotaRejections += 1;
      const snap = quotaCheck.snapshot;
      const retryAfterSeconds = Math.max(
        1,
        Math.ceil(((snap.resetAt ?? this.now()) - this.now()) / 1000),
      );
      this.record(key, method, path, route.prefix, 429, "quota_exceeded");
      return {
        status: 429,
        headers: {
          "content-type": "application/json",
          ...versionHeaders,
          ...quotaHeaders(snap),
          "retry-after": String(retryAfterSeconds),
          "x-gateway-route": route.prefix,
        },
        body: JSON.stringify({
          error: {
            code: "QUOTA_EXCEEDED",
            message: `tenant ${key.tenantId} quota exceeded (${snap.used}/${snap.limit} in the current window)`,
          },
          quota: {
            tenantId: snap.tenantId,
            limit: snap.limit,
            used: snap.used,
            remaining: snap.remaining,
            resetAt: snap.resetAt,
          },
        }),
      };
    };
    if (!quotaCheck.allowed) return quotaRejection();

    // 9b. Weighted fair queuing (opt-in). The tenant queues only
    //     after the quota check above has passed, so an over-quota
    //     tenant never occupies queue space; a full tenant queue is
    //     shed by name before any token, probe, or quota count is
    //     spent. Admission is by WFQ finish tag under the global and
    //     per-tenant concurrency caps; the slot is held through the
    //     proxy attempt and released on every exit below. Cache hits
    //     and idempotent replays returned earlier never queue (they
    //     need no upstream slot), and upstream/pool member selection
    //     still happens after dequeue, in step 12. Because waiting
    //     separates the quota check from the commit, quota is
    //     re-checked on dequeue so concurrent queued requests cannot
    //     jointly slip past a hard limit.
    let releaseFairSlot = (): void => {};
    let queueWaitedMs: number | undefined;
    if (this.fairQueue !== undefined) {
      const admission = await this.fairQueue.acquire(key.tenantId, this.now);
      if (!admission.admitted) {
        releaseIdem();
        if (usage !== undefined) usage.queueFullRejections += 1;
        this.record(key, method, path, route.prefix, 429, "tenant_queue_full");
        return {
          status: 429,
          headers: {
            "content-type": "application/json",
            ...versionHeaders,
            ...quotaHeaders(quotaCheck.snapshot),
            "retry-after": "1",
            "x-gateway-route": route.prefix,
          },
          body: JSON.stringify({
            error: {
              code: "TENANT_QUEUE_FULL",
              message: `tenant ${key.tenantId} queue is full (${admission.queued}/${admission.queueLimit} waiting)`,
            },
            queue: {
              tenantId: key.tenantId,
              queued: admission.queued,
              queueLimit: admission.queueLimit,
            },
          }),
        };
      }
      releaseFairSlot = admission.release;
      queueWaitedMs = admission.waitedMs;
      quotaCheck = this.quotas.check(key.tenantId, this.now(), graphqlQuotaUnits);
      if (!quotaCheck.allowed) {
        releaseFairSlot();
        return quotaRejection();
      }
    }

    // 10. Circuit breaker (resilience-enabled routes only). Checked before
    //    the token bucket so fast-fails never consume a client's tokens.
    const resilience = this.resilienceByRoute.get(route.prefix);
    const breaker = this.breakers.get(route.prefix);
    let probe = false;
    if (breaker !== undefined) {
      const acquired = breaker.tryAcquire(this.now());
      if (!acquired.allowed) {
        releaseFairSlot();
        releaseIdem();
        if (usage !== undefined) usage.circuitOpenRejections += 1;
        const snap = breaker.snapshot(this.now());
        const retryAfterSeconds = Math.max(1, Math.ceil(snap.cooldownRemainingMs / 1000));
        this.record(key, method, path, route.prefix, 503, "circuit_open");
        return errorResponse(
          503,
          "CIRCUIT_OPEN",
          `circuit breaker is open for ${route.prefix}; upstream temporarily unavailable`,
          {
            "retry-after": String(retryAfterSeconds),
            "x-circuit-state": snap.state,
            ...versionHeaders,
            ...quotaHeaders(quotaCheck.snapshot),
            "x-gateway-route": route.prefix,
          },
        );
      }
      probe = acquired.probe;
    }

    // 10b. Upstream pool exhaustion, judged for the serving
    //     variant's pool. After the breaker (an open breaker keeps
    //     its own named 503) and before the token bucket, so a
    //     fully ejected pool fast-fails without consuming a bucket
    //     token or quota. Cache hits and idempotent replays above
    //     are still served: they never needed a member. A member
    //     ejecting between this check and selection (concurrent
    //     failures) lands on the same named 503 at proxy time.
    //     Canary composition: a fully ejected canary pool answers
    //     `503 CANARY_POOL_EXHAUSTED` — assigned canary traffic is
    //     never silently served by stable — unless the route
    //     declared `fallbackToStable`, in which case the request
    //     reroutes here (counted, marked on the response) and the
    //     stable side is then judged on its own exhaustion.
    let servingVariant: CanaryVariant = assignedVariant;
    let fellBackToStable = false;
    const stablePool = this.poolsByRoute.get(route.prefix);
    let pool =
      servingVariant === "canary"
        ? this.canaryPoolsByRoute.get(route.prefix)
        : stablePool;
    if (
      servingVariant === "canary" &&
      canary !== undefined &&
      canary.fallbackToStable &&
      pool !== undefined &&
      pool.snapshot(this.now()).eligibleMembers === 0
    ) {
      servingVariant = "stable";
      fellBackToStable = true;
      pool = stablePool;
      canary.recordFallback();
      if (usage !== undefined) usage.canaryFallbacks += 1;
    }
    const poolExhaustedResponse = (
      baseHeaders: Record<string, string>,
    ): GatewayResponse => {
      const snap = pool!.snapshot(this.now());
      const soonestMs = Math.min(
        ...snap.members.map((m) => m.ejectionRemainingMs),
      );
      const canaryExhausted = servingVariant === "canary";
      return errorResponse(
        503,
        canaryExhausted ? "CANARY_POOL_EXHAUSTED" : "UPSTREAM_POOL_EXHAUSTED",
        canaryExhausted
          ? `every canary pool member for ${route.prefix} is ejected; canary variant temporarily unavailable`
          : `every upstream pool member for ${route.prefix} is ejected; upstream temporarily unavailable`,
        {
          ...baseHeaders,
          "retry-after": String(Math.max(1, Math.ceil(soonestMs / 1000))),
          "x-pool-state": "exhausted",
          ...(canary === undefined ? {} : { "x-variant": servingVariant }),
          "x-gateway-route": route.prefix,
        },
      );
    };
    const recordPoolExhausted = (): void => {
      if (usage !== undefined) usage.poolExhaustedRejections += 1;
      if (servingVariant === "canary") canary?.recordExhaustedRejection();
      this.record(
        key,
        method,
        path,
        route.prefix,
        503,
        servingVariant === "canary"
          ? "canary_pool_exhausted"
          : "upstream_pool_exhausted",
        canary === undefined ? undefined : servingVariant,
      );
    };
    if (pool !== undefined && pool.snapshot(this.now()).eligibleMembers === 0) {
      releaseFairSlot();
      releaseIdem();
      if (probe) breaker?.releaseProbe();
      recordPoolExhausted();
      return poolExhaustedResponse({
        ...versionHeaders,
        ...quotaHeaders(quotaCheck.snapshot),
      });
    }

    // 11. Token bucket per (key, route).
    const limit = route.rateLimit ?? this.defaultRateLimit;
    const bucket = this.consumeToken(key.id, route.prefix, limit);
    const rateHeaders: Record<string, string> = {
      ...versionHeaders,
      ...graphqlHeaders,
      "x-ratelimit-limit": String(limit.capacity),
      "x-ratelimit-remaining": String(Math.floor(Math.max(0, bucket.tokens))),
      ...quotaHeaders(quotaCheck.snapshot),
      ...(queueWaitedMs === undefined
        ? {}
        : {
            "x-queue-wait-ms": String(queueWaitedMs),
            "x-queue-tenant": key.tenantId,
          }),
      "x-gateway-route": route.prefix,
    };
    if (!bucket.allowed) {
      releaseFairSlot();
      releaseIdem();
      if (probe) breaker?.releaseProbe();
      if (usage !== undefined) usage.rateLimited += 1;
      this.record(key, method, path, route.prefix, 429, "rate_limited");
      return errorResponse(429, "RATE_LIMITED", "rate limit exceeded", {
        ...rateHeaders,
        "retry-after": String(bucket.retryAfterSeconds),
      });
    }

    // Admitted: count the request against the tenant quota now (before
    // any await, so concurrent calls cannot both slip past a hard
    // limit) and refresh the quota headers to post-admission values.
    Object.assign(
      rateHeaders,
      quotaHeaders(
        this.quotas.commit(key.tenantId, key.id, this.now(), graphqlQuotaUnits),
      ),
    );

    // 12. Proxy to the upstream, applying the timeout/retry policy. The
    //    breaker and the abuse heuristics judge the final outcome only;
    //    individual retry attempts do not multiply their samples. Pool
    //    health is the exception: it judges every attempt, because a
    //    member that just failed must accrue toward ejection even when
    //    a retry on another member saves the request. Retries exclude
    //    members already tried by this request; when no untried
    //    eligible member remains, the last outcome stands.
    const upstreamPath =
      route.prefix === "/" ? path : path.slice(route.prefix.length) || "/";
    const maxRetries = resilience?.maxRetries ?? 0;
    const mayRetry = resilience !== undefined && isIdempotentMethod(method);
    const variantUpstream =
      servingVariant === "canary" && canary?.canaryUpstream != null
        ? canary.canaryUpstream
        : route.upstream;
    const triedMembers = new Set<string>();
    let lastMember: string | undefined;
    let attempts = 0;
    let outcome: AttemptOutcome = { kind: "error" };
    for (;;) {
      const memberName =
        pool === undefined ? variantUpstream : pool.select(this.now(), triedMembers);
      if (memberName === undefined) {
        if (attempts === 0) {
          // Last member ejected between the step-10b check and
          // selection. Same named 503; token and quota were
          // already committed at admission.
          releaseFairSlot();
          releaseIdem();
          if (probe) breaker?.releaseProbe();
          recordPoolExhausted();
          return poolExhaustedResponse(rateHeaders);
        }
        break;
      }
      if (attempts > 0 && usage !== undefined) usage.upstreamRetries += 1;
      attempts += 1;
      triedMembers.add(memberName);
      lastMember = memberName;
      const upstream = this.upstreams[memberName]!;
      const traceCtx = this.traceStore.getStore();
      outcome = await this.runAttempt(upstream, resilience, {
        method,
        path,
        upstreamPath,
        routePrefix: route.prefix,
        upstreamName: memberName,
        // Forward a child context: same trace id, this hop's span id
        // as the upstream's parent. `tracestate` rides along untouched
        // in the copied headers.
        headers: {
          ...headers,
          // The gateway owns compression on this route: ask the
          // upstream for identity so it never double-compresses
          // (and the stores keep the identity body).
          ...(this.compressionByRoute.has(route.prefix)
            ? { "accept-encoding": "identity" }
            : {}),
          ...(traceCtx === undefined
            ? {}
            : { traceparent: formatTraceparent(traceCtx) }),
        },
        ...(traceCtx !== undefined
          ? {
              traceId: traceCtx.traceId,
              spanId: traceCtx.spanId,
              traceSampled: traceCtx.sampled,
            }
          : {}),
        body,
        ...(coercedParameters !== undefined
          ? { parameters: coercedParameters }
          : {}),
        ...(clientIp !== undefined ? { clientIp } : {}),
        keyId: key.id,
        ...(key.keyRecord !== undefined ? { credentialId: key.keyRecord.id } : {}),
        tenantId: key.tenantId,
        authType: key.kind,
        ...(key.identity?.subject !== undefined
          ? { subject: key.identity.subject, scopes: [...key.identity.scopes] }
          : {}),
        ...(key.oauthIdentity !== undefined
          ? {
              subject: key.oauthIdentity.subject,
              scopes: [...key.oauthIdentity.scopes],
              ...(key.oauthIdentity.clientId !== undefined
                ? { clientId: key.oauthIdentity.clientId }
                : {}),
            }
          : {}),
        ...(key.certIdentity !== undefined
          ? {
              scopes: [...key.certIdentity.scopes],
              certificate: {
                subject: key.certIdentity.subject,
                subjectAltNames: [...key.certIdentity.subjectAltNames],
                fingerprint256: key.certIdentity.fingerprint256,
                issuer: key.certIdentity.issuer,
                notAfter: key.certIdentity.notAfter,
                matchedBy: key.certIdentity.matchedBy,
              },
            }
          : {}),
      });
      const failed = outcome.kind !== "response" || outcome.response.status >= 500;
      pool?.recordOutcome(memberName, !failed, this.now());
      if (!failed || !mayRetry || attempts > maxRetries) break;
      if (
        pool !== undefined &&
        !pool
          .snapshot(this.now())
          .members.some((m) => m.state !== "ejected" && !triedMembers.has(m.upstream))
      ) {
        break;
      }
      await this.sleep(retryDelayMs(resilience, attempts - 1, this.random));
    }
    const poolHeaders: Record<string, string> =
      pool === undefined || lastMember === undefined
        ? {}
        : { "x-upstream-member": lastMember };
    const variantHeaders: Record<string, string> =
      canary === undefined
        ? {}
        : {
            "x-variant": servingVariant,
            ...(fellBackToStable ? { "x-canary-fallback": "true" } : {}),
          };
    // Per-variant metering judges the final outcome once, like the
    // breaker: retries against pool members do not multiply samples.
    if (canary !== undefined) {
      canary.recordOutcome(
        servingVariant,
        outcome.kind !== "response" || outcome.response.status >= 500,
      );
      if (usage !== undefined && servingVariant === "canary") {
        usage.canaryRequests += 1;
      }
    }

    // Computed after the outcome is recorded, so the header reflects the
    // state this very response may have just changed (e.g. tripped open).
    const circuitHeadersNow = (): Record<string, string> =>
      breaker === undefined
        ? {}
        : {
            "x-circuit-state": breaker.snapshot(this.now()).state,
            "x-gateway-attempts": String(attempts),
          };

    if (outcome.kind === "timeout") {
      releaseIdem();
      if (usage !== undefined) {
        usage.proxied += 1;
        usage.upstreamErrors += 1;
        usage.upstreamTimeouts += 1;
      }
      breaker?.recordOutcome(this.now(), true, probe);
      this.recordOutcome(key.id, true);
      this.record(
        key, method, path, route.prefix, 504, "upstream_timeout",
        canary === undefined ? undefined : servingVariant,
      );
      releaseFairSlot();
      return errorResponse(504, "UPSTREAM_TIMEOUT", "upstream request timed out", {
        ...rateHeaders,
        ...circuitHeadersNow(),
        ...poolHeaders,
        ...variantHeaders,
      });
    }
    if (outcome.kind === "error") {
      releaseIdem();
      if (usage !== undefined) {
        usage.proxied += 1;
        usage.upstreamErrors += 1;
      }
      breaker?.recordOutcome(this.now(), true, probe);
      this.recordOutcome(key.id, true);
      this.record(
        key, method, path, route.prefix, 502, "upstream_error",
        canary === undefined ? undefined : servingVariant,
      );
      releaseFairSlot();
      return errorResponse(502, "UPSTREAM_ERROR", "upstream request failed", {
        ...rateHeaders,
        ...circuitHeadersNow(),
        ...poolHeaders,
        ...variantHeaders,
      });
    }

    const upstreamResponse = outcome.response;
    const status = upstreamResponse.status;
    const isError = status >= 500;
    if (usage !== undefined) {
      usage.proxied += 1;
      if (isError) usage.upstreamErrors += 1;
    }
    breaker?.recordOutcome(this.now(), isError, probe);
    this.recordOutcome(key.id, isError);
    this.record(
      key, method, path, route.prefix, status, "proxied",
      canary === undefined ? undefined : servingVariant,
    );
    // Idempotency settlement: an upstream answer below 500 is the
    // operation's result and is stored for replay; a 5xx is a failed
    // attempt, so the key is released and a retry may re-execute.
    let idemHeaders: Record<string, string> = {};
    if (idemClaim !== undefined && idemStore !== undefined) {
      if (isError) {
        releaseIdem();
      } else {
        idemStore.complete(
          idemClaim.scopeKey,
          idemClaim.fingerprint,
          {
            status,
            headers: { ...(upstreamResponse.headers ?? {}) },
            body: upstreamResponse.body ?? "",
          },
          this.now(),
          idemClaim.ttlMs,
        );
        idemHeaders = { "idempotent-replay": "false" };
      }
    }
    // Response-cache settlement: a cacheable GET answer gets a strong
    // ETag (the upstream's own validator wins when present) and is
    // stored unless a named skip reason keeps it out — private
    // responses by default, upstream no-store/private/no-cache and
    // undeclared Vary always. If-None-Match is judged against the
    // fresh validator too, so a revalidating client whose copy is
    // still current gets 304 even on a cache miss.
    const responseBody = upstreamResponse.body ?? "";
    let cacheHeaders: Record<string, string> = {};
    if (
      cacheable &&
      cachePolicy !== undefined &&
      cacheStore !== undefined &&
      cacheCounters !== undefined &&
      cacheKey !== undefined &&
      cachePolicy.cacheableStatuses.includes(status)
    ) {
      const upstreamHeaders = upstreamResponse.headers ?? {};
      const etag =
        Object.entries(upstreamHeaders).find(
          ([name]) => name.toLowerCase() === "etag",
        )?.[1] ?? strongEtag(responseBody);
      const skip = cacheSkipReason(cachePolicy, headers, upstreamHeaders);
      if (skip === undefined) {
        cacheStore.set(
          cacheKey,
          {
            status,
            headers: { ...upstreamHeaders },
            body: responseBody,
            etag,
            storedAtMs: this.now(),
            expiresAtMs: this.now() + cachePolicy.ttlMs,
          },
          this.now(),
        );
        cacheCounters.stores += 1;
        cacheHeaders = { etag, "x-cache": "MISS" };
      } else {
        if (skip === "private") cacheCounters.privateSkips += 1;
        else if (skip === "no-store") cacheCounters.noStoreSkips += 1;
        else cacheCounters.varySkips += 1;
        cacheHeaders = { etag, "x-cache": "BYPASS" };
      }
      const hasCacheControl = Object.keys(upstreamHeaders).some(
        (name) => name.toLowerCase() === "cache-control",
      );
      if (!hasCacheControl) {
        cacheHeaders["cache-control"] =
          `public, max-age=${Math.floor(cachePolicy.ttlMs / 1000)}`;
      }
      if (
        cachePolicy.varyHeaders.length > 0 &&
        !Object.keys(upstreamHeaders).some((name) => name.toLowerCase() === "vary")
      ) {
        cacheHeaders["vary"] = cachePolicy.varyHeaders.join(", ");
      }
      if (ifNoneMatchMatches(headers["if-none-match"], etag)) {
        cacheCounters.notModified += 1;
        usage.cacheNotModified += 1;
        releaseFairSlot();
        return {
          status: 304,
          headers: {
            ...upstreamHeaders,
            ...rateHeaders,
            ...circuitHeadersNow(),
            ...idemHeaders,
            ...cacheHeaders,
            ...poolHeaders,
            ...variantHeaders,
          },
          body: "",
        };
      }
    }
    releaseFairSlot();
    return {
      status,
      headers: {
        ...(upstreamResponse.headers ?? {}),
        ...rateHeaders,
        ...circuitHeadersNow(),
        ...idemHeaders,
        ...cacheHeaders,
        ...poolHeaders,
        ...variantHeaders,
      },
      body: responseBody,
    };
  }

  /**
   * One upstream attempt. With a `timeoutMs` policy the attempt races the
   * injectable sleep; on timeout the attempt's AbortSignal fires so a
   * cooperative handler stops work, and a late upstream settlement is
   * ignored (its rejection is swallowed to avoid unhandled rejections).
   */
  private async runAttempt(
    upstream: UpstreamHandler,
    resilience: ResilienceConfig | undefined,
    req: Omit<UpstreamRequest, "signal">,
  ): Promise<AttemptOutcome> {
    const controller = new AbortController();
    let upstreamSettled = false;
    const settled: Promise<AttemptOutcome> = (async (): Promise<AttemptOutcome> => {
      try {
        return { kind: "response", response: await upstream({ ...req, signal: controller.signal }) };
      } catch {
        return { kind: "error" };
      } finally {
        upstreamSettled = true;
      }
    })();
    if (resilience?.timeoutMs === undefined) return settled;
    const timedOut: Promise<AttemptOutcome> = this.sleep(resilience.timeoutMs).then(() => {
      // The timer may fire after the upstream already won the race; only
      // abort a still-pending attempt.
      if (!upstreamSettled) controller.abort();
      return { kind: "timeout" };
    });
    const winner = await Promise.race([settled, timedOut]);
    if (winner.kind === "timeout") void settled.catch(() => undefined);
    return winner;
  }

  // -------------------------------------------------------------- internals

  /**
   * Resolve a presented secret to its credential. A recognized but
   * dead credential (revoked, or rotated out past its grace window)
   * comes back as `dead` so the caller can answer a named, counted
   * rejection; an unrecognized secret is simply absent.
   */
  private authenticate(presented: string): {
    record?: KeyRecord;
    dead?: { record: KeyRecord; code: "KEY_REVOKED" | "KEY_ROTATED_OUT" };
  } {
    let matched: KeyRecord | undefined;
    for (const record of this.keys.values()) {
      if (hashEquals(record.keyHashHex, presented)) matched = record;
    }
    if (matched === undefined) return {};
    const status = keyStatusOf(matched, this.now());
    if (status === "revoked") return { dead: { record: matched, code: "KEY_REVOKED" } };
    if (status === "rotated-out") {
      return { dead: { record: matched, code: "KEY_ROTATED_OUT" } };
    }
    return { record: matched };
  }

  private markKeyUse(record: KeyRecord): void {
    record.lastUsedAt = this.now();
    record.useCount += 1;
  }

  /** Named, counted 401 for a recognized dead credential. */
  private rejectDeadKey(
    dead: { record: KeyRecord; code: "KEY_REVOKED" | "KEY_ROTATED_OUT" },
    method: string,
    path: string,
    route: string | null,
  ): GatewayResponse {
    const { record, code } = dead;
    record.rejectionCount += 1;
    const principal: Principal = {
      id: record.principalId,
      tenantId: record.tenantId,
      kind: "api-key",
      keyRecord: record,
    };
    const usage = this.touchUsage(principal);
    usage.totalRequests += 1;
    if (code === "KEY_REVOKED") usage.revokedKeyRejections += 1;
    else usage.rotatedOutKeyRejections += 1;
    this.record(
      principal,
      method,
      path,
      route,
      401,
      code === "KEY_REVOKED" ? "key_revoked" : "key_rotated_out",
    );
    return errorResponse(
      401,
      code,
      code === "KEY_REVOKED"
        ? "this API key has been revoked"
        : "this API key was rotated out; use its successor",
    );
  }

  private matchRoute(path: string): RouteConfig | undefined {
    let best: RouteConfig | undefined;
    for (const route of this.routes) {
      const matches =
        route.prefix === "/"
          ? path.startsWith("/")
          : path === route.prefix || path.startsWith(`${route.prefix}/`);
      if (matches && (best === undefined || route.prefix.length > best.prefix.length)) {
        best = route;
      }
    }
    return best;
  }

  private consumeToken(
    keyId: string,
    routePrefix: string,
    limit: RateLimitConfig,
  ): { allowed: boolean; tokens: number; retryAfterSeconds: number } {
    const bucketKey = `${keyId}\n${routePrefix}`;
    const nowMs = this.now();
    let bucket = this.buckets.get(bucketKey);
    if (bucket === undefined) {
      bucket = { tokens: limit.capacity, lastRefillAt: nowMs };
      this.buckets.set(bucketKey, bucket);
    }
    const elapsedSeconds = Math.max(0, (nowMs - bucket.lastRefillAt) / 1000);
    bucket.tokens = Math.min(
      limit.capacity,
      bucket.tokens + elapsedSeconds * limit.refillPerSecond,
    );
    bucket.lastRefillAt = nowMs;
    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      return { allowed: true, tokens: bucket.tokens, retryAfterSeconds: 0 };
    }
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((1 - bucket.tokens) / limit.refillPerSecond),
    );
    return { allowed: false, tokens: bucket.tokens, retryAfterSeconds };
  }

  private abuseState(keyId: string): AbuseState {
    let state = this.abuseStates.get(keyId);
    if (state === undefined) {
      state = { attempts: [], outcomes: [] };
      this.abuseStates.set(keyId, state);
    }
    return state;
  }

  private pruneAbuse(state: AbuseState): void {
    const cutoff = this.now() - this.abuse.windowMs;
    state.attempts = state.attempts.filter((ts) => ts > cutoff);
    state.outcomes = state.outcomes.filter((o) => o.ts > cutoff);
  }

  private recordOutcome(keyId: string, error: boolean): void {
    const state = this.abuseState(keyId);
    this.pruneAbuse(state);
    state.outcomes.push({ ts: this.now(), error });
    if (state.outcomes.length < this.abuse.errorMinSamples) return;
    const errors = state.outcomes.filter((o) => o.error).length;
    const rate = errors / state.outcomes.length;
    if (rate >= this.abuse.errorRateThreshold) {
      this.createBan(
        keyId,
        "UPSTREAM_ERROR_RATE",
        `${errors}/${state.outcomes.length} upstream errors within ${this.abuse.windowMs}ms (threshold ${this.abuse.errorRateThreshold})`,
      );
    }
  }

  /**
   * Metering counters for a principal, created on first sight. API
   * keys get theirs at creation; JWT principals (`jwt:<sub>`) appear
   * when their first token verifies.
   */
  private touchUsage(principal: Principal): KeyUsage {
    let usage = this.usage.get(principal.id);
    if (usage === undefined) {
      usage = {
        keyId: principal.id,
        label:
          principal.identity?.subject ??
          principal.oauthIdentity?.subject ??
          principal.certIdentity?.label ??
          principal.keyRecord?.label ??
          "",
        tenantId: principal.tenantId,
        authType: principal.kind,
        totalRequests: 0,
        proxied: 0,
        rateLimited: 0,
        forbidden: 0,
        bannedRejections: 0,
        upstreamErrors: 0,
        circuitOpenRejections: 0,
        upstreamRetries: 0,
        upstreamTimeouts: 0,
        schemaViolations: 0,
        contractViolations: 0,
        idempotentReplays: 0,
        idempotencyConflicts: 0,
        quotaRejections: 0,
        scopeRejections: 0,
        deprecatedCalls: 0,
        sunsetRejections: 0,
        cacheHits: 0,
        cacheMisses: 0,
        cacheNotModified: 0,
        poolExhaustedRejections: 0,
        queueFullRejections: 0,
        canaryRequests: 0,
        canaryFallbacks: 0,
        revokedKeyRejections: 0,
        rotatedOutKeyRejections: 0,
      };
      this.usage.set(principal.id, usage);
    }
    // A JWT subject's tenant claim can change between tokens; the
    // counter set reflects the latest binding (log entries carry the
    // per-request tenant).
    usage.tenantId = principal.tenantId;
    return usage;
  }

  private rejectCertificate(
    failure: MtlsAuthError,
    method: string,
    path: string,
    routePrefix: string | null,
  ): GatewayResponse {
    this.mtlsCounters.rejections[failure.code] =
      (this.mtlsCounters.rejections[failure.code] ?? 0) + 1;
    this.record(null, method, path, routePrefix, failure.httpStatus, "mtls_rejected");
    return errorResponse(
      failure.httpStatus,
      failure.code,
      failure.message,
      routePrefix === null ? {} : { "x-gateway-route": routePrefix },
    );
  }

  private record(
    principal: Principal | null,
    method: string,
    path: string,
    route: string | null,
    status: number,
    outcome: string,
    variant?: CanaryVariant,
  ): void {
    const entry: UsageLogEntry = {
      ts: this.now(),
      keyId: principal?.id ?? null,
      tenantId: principal?.tenantId ?? null,
      authType: principal?.kind ?? null,
      method,
      path,
      route,
      status,
      outcome,
      ...(variant !== undefined ? { variant } : {}),
      ...(this.traceStore.getStore() !== undefined
        ? { traceId: this.traceStore.getStore()!.traceId }
        : {}),
    };
    this.log.push(entry);
    this.onUsage?.(entry);
  }

  // ---------------------------------------------------------------- admin

  private handleAdmin(
    method: string,
    path: string,
    headers: Record<string, string>,
    body: string,
    query: string,
  ): GatewayResponse {
    if (this.adminKeyHashHex === undefined) {
      return errorResponse(404, "ADMIN_DISABLED", "admin endpoints are not enabled");
    }
    const presented = headers["x-admin-key"];
    if (presented === undefined || !hashEquals(this.adminKeyHashHex, presented)) {
      return errorResponse(401, "UNAUTHORIZED", "missing or invalid admin key");
    }

    const segments = path.split("/").filter((s) => s.length > 0);
    // segments[0] === "admin"
    if (segments.length === 2 && segments[1] === "keys") {
      if (method === "POST") return this.adminCreateKey(body);
      if (method === "GET") return jsonResponse(200, { keys: this.listKeys() });
    }
    if (segments.length === 3 && segments[1] === "keys" && method === "DELETE") {
      const id = segments[2]!;
      if (!this.revokeKey(id)) {
        return errorResponse(404, "NOT_FOUND", `unknown key id: ${id}`);
      }
      return jsonResponse(200, { id, revoked: true });
    }
    if (
      segments.length === 3 &&
      segments[1] === "keys" &&
      segments[2] === "hygiene" &&
      method === "GET"
    ) {
      const raw = new URLSearchParams(query).get("staleAfterMs");
      try {
        return jsonResponse(
          200,
          this.keyHygiene(raw === null ? {} : { staleAfterMs: Number(raw) }),
        );
      } catch (err) {
        if (err instanceof GatewayConfigError) {
          return errorResponse(400, "VALIDATION", err.message);
        }
        throw err;
      }
    }
    if (
      segments.length === 4 &&
      segments[1] === "keys" &&
      segments[3] === "rotate" &&
      method === "POST"
    ) {
      return this.adminRotateKey(segments[2]!, body);
    }
    if (segments.length === 2 && segments[1] === "usage" && method === "GET") {
      return jsonResponse(200, { keys: this.allUsage() });
    }
    if (segments.length === 3 && segments[1] === "usage" && method === "GET") {
      const usage = this.usageFor(segments[2]!);
      if (usage === undefined) {
        return errorResponse(404, "NOT_FOUND", `unknown key id: ${segments[2]}`);
      }
      return jsonResponse(200, usage);
    }
    if (segments.length === 2 && segments[1] === "tenants" && method === "GET") {
      return jsonResponse(200, { tenants: this.tenantUsage() });
    }
    if (segments.length === 3 && segments[1] === "tenants" && method === "GET") {
      const tenant = this.tenantUsageFor(segments[2]!);
      if (tenant === undefined) {
        return errorResponse(404, "NOT_FOUND", `unknown tenant id: ${segments[2]}`);
      }
      return jsonResponse(200, tenant);
    }
    if (segments.length === 2 && segments[1] === "circuits" && method === "GET") {
      return jsonResponse(200, { circuits: this.circuitStates() });
    }
    if (segments.length === 2 && segments[1] === "pools" && method === "GET") {
      return jsonResponse(200, { pools: this.poolStates() });
    }
    if (segments.length === 2 && segments[1] === "canary" && method === "GET") {
      return jsonResponse(200, { canary: this.canaryStates() });
    }
    if (segments.length === 2 && segments[1] === "canary" && method === "POST") {
      return this.adminSetCanaryPercent(body);
    }
    if (segments.length === 2 && segments[1] === "idempotency" && method === "GET") {
      return jsonResponse(200, { idempotency: this.idempotencyStats() });
    }
    if (segments.length === 2 && segments[1] === "cache" && method === "GET") {
      return jsonResponse(200, { cache: this.cacheStats() });
    }
    if (segments.length === 2 && segments[1] === "compression" && method === "GET") {
      return jsonResponse(200, { compression: this.compressionStats() });
    }
    if (segments.length === 2 && segments[1] === "tracing" && method === "GET") {
      return jsonResponse(200, { tracing: this.tracingStats() });
    }
    if (segments.length === 2 && segments[1] === "mtls" && method === "GET") {
      return jsonResponse(200, { mtls: this.mtlsStats() });
    }
    if (
      segments.length === 2 &&
      segments[1] === "oauth-introspection" &&
      method === "GET"
    ) {
      return jsonResponse(200, {
        oauthIntrospection: this.oauthIntrospectionStats(),
      });
    }
    if (segments.length === 2 && segments[1] === "cors" && method === "GET") {
      return jsonResponse(200, { cors: this.corsStats() });
    }
    if (segments.length === 2 && segments[1] === "ip-access" && method === "GET") {
      return jsonResponse(200, { ipAccess: this.ipAccessStats() });
    }
    if (segments.length === 2 && segments[1] === "fair-queue" && method === "GET") {
      return jsonResponse(200, { fairQueue: this.fairQueueStats() });
    }
    if (segments.length === 2 && segments[1] === "graphql" && method === "GET") {
      return jsonResponse(200, { graphql: this.graphqlStats() });
    }
    if (segments.length === 2 && segments[1] === "contracts" && method === "GET") {
      return jsonResponse(200, { contracts: this.contractStats() });
    }
    if (segments.length === 2 && segments[1] === "versions" && method === "GET") {
      return jsonResponse(200, { versions: this.versionStates() });
    }
    if (segments.length === 2 && segments[1] === "bans" && method === "GET") {
      return jsonResponse(200, { bans: this.listBans() });
    }
    if (segments.length === 3 && segments[1] === "bans" && method === "DELETE") {
      const id = segments[2]!;
      if (!this.unban(id)) {
        return errorResponse(404, "NOT_FOUND", `no active ban for key id: ${id}`);
      }
      return jsonResponse(200, { keyId: id, unbanned: true });
    }
    return errorResponse(404, "NOT_FOUND", `no admin endpoint matches ${method} ${path}`);
  }

  private adminSetCanaryPercent(body: string): GatewayResponse {
    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      return errorResponse(400, "INVALID_JSON", "request body is not valid JSON");
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return errorResponse(400, "VALIDATION", "request body must be a JSON object");
    }
    const obj = parsed as Record<string, unknown>;
    for (const field of Object.keys(obj)) {
      if (field !== "route" && field !== "percent") {
        return errorResponse(400, "VALIDATION", `unknown field: ${field}`);
      }
    }
    if (typeof obj["route"] !== "string" || obj["route"].length === 0) {
      return errorResponse(400, "VALIDATION", "route must be a non-empty string");
    }
    if (typeof obj["percent"] !== "number") {
      return errorResponse(400, "VALIDATION", "percent must be a number");
    }
    try {
      const previousPercent = this.setCanaryPercent(obj["route"], obj["percent"]);
      if (previousPercent === undefined) {
        return errorResponse(
          404,
          "NOT_FOUND",
          `no canary declared for route: ${obj["route"]}`,
        );
      }
      return jsonResponse(200, {
        route: obj["route"],
        percent: obj["percent"],
        previousPercent,
      });
    } catch (err) {
      if (err instanceof GatewayConfigError) {
        return errorResponse(400, "VALIDATION", err.message);
      }
      throw err;
    }
  }

  private adminRotateKey(id: string, body: string): GatewayResponse {
    let options: RotateKeyOptions = {};
    if (body.trim().length > 0) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(body);
      } catch {
        return errorResponse(400, "INVALID_JSON", "request body is not valid JSON");
      }
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        return errorResponse(400, "VALIDATION", "request body must be a JSON object");
      }
      const obj = parsed as Record<string, unknown>;
      for (const field of Object.keys(obj)) {
        if (field !== "graceMs" && field !== "apiKey") {
          return errorResponse(400, "VALIDATION", `unknown field: ${field}`);
        }
      }
      if (obj["graceMs"] !== undefined) {
        if (typeof obj["graceMs"] !== "number") {
          return errorResponse(400, "VALIDATION", "graceMs must be a number when set");
        }
        options = { ...options, graceMs: obj["graceMs"] };
      }
      if (obj["apiKey"] !== undefined) {
        if (typeof obj["apiKey"] !== "string") {
          return errorResponse(400, "VALIDATION", "apiKey must be a string when set");
        }
        options = { ...options, apiKey: obj["apiKey"] };
      }
    }
    try {
      const rotated = this.rotateKey(id, options);
      if (rotated === undefined) {
        return errorResponse(404, "NOT_FOUND", `unknown key id: ${id}`);
      }
      return jsonResponse(201, rotated);
    } catch (err) {
      if (err instanceof GatewayConfigError) {
        const conflict = err.message.includes("already") || err.message.includes("revoked");
        return errorResponse(conflict ? 409 : 400, conflict ? "KEY_EXISTS" : "VALIDATION", err.message);
      }
      throw err;
    }
  }

  private adminCreateKey(body: string): GatewayResponse {
    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      return errorResponse(400, "INVALID_JSON", "request body is not valid JSON");
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return errorResponse(400, "VALIDATION", "request body must be a JSON object");
    }
    const obj = parsed as Record<string, unknown>;
    try {
      const allowedPrefixes = validateAllowedPrefixes(obj["allowedPrefixes"]);
      const label =
        obj["label"] === undefined
          ? undefined
          : typeof obj["label"] === "string"
            ? obj["label"]
            : (() => {
                throw new GatewayConfigError("label must be a string when set");
              })();
      const tenantId =
        obj["tenantId"] === undefined
          ? undefined
          : typeof obj["tenantId"] === "string"
            ? obj["tenantId"]
            : (() => {
                throw new GatewayConfigError("tenantId must be a string when set");
              })();
      let created: CreatedKey;
      if (obj["apiKey"] !== undefined) {
        if (typeof obj["apiKey"] !== "string") {
          throw new GatewayConfigError("apiKey must be a string when set");
        }
        created = this.addKey({
          apiKey: obj["apiKey"],
          allowedPrefixes,
          ...(label !== undefined ? { label } : {}),
          ...(tenantId !== undefined ? { tenantId } : {}),
        });
      } else {
        created = this.createKey({
          allowedPrefixes,
          ...(label !== undefined ? { label } : {}),
          ...(tenantId !== undefined ? { tenantId } : {}),
        });
      }
      return jsonResponse(201, created);
    } catch (err) {
      if (err instanceof GatewayConfigError) {
        const status = err.message.includes("already") ? 409 : 400;
        const code = status === 409 ? "KEY_EXISTS" : "VALIDATION";
        return errorResponse(status, code, err.message);
      }
      throw err;
    }
  }
}

/**
 * Parse and validate a request body against a route schema. A body
 * that is not valid JSON is itself a violation (keyword "json"), so a
 * schema route never forwards unparseable input.
 */
function validateRequestBody(body: string, schema: JsonSchema): SchemaViolation[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return [
      { path: "$", keyword: "json", message: "request body is not valid JSON" },
    ];
  }
  return validateAgainstSchema(parsed, schema);
}

/**
 * Extract the token from an `Authorization: Bearer <token>` header.
 * Returns undefined when the header is absent or uses another scheme
 * (not this gateway's credential to judge); a Bearer scheme with an
 * empty token returns "" so it fails verification as malformed rather
 * than looking like no credential at all.
 */
function parseBearerToken(authorization: string | undefined): string | undefined {
  if (authorization === undefined) return undefined;
  const match = /^Bearer(?:\s+(.*))?$/i.exec(authorization.trim());
  if (match === null) return undefined;
  return (match[1] ?? "").trim();
}

/** Named introspection failure: 401 for the token, 503 for the endpoint. */
function oauthErrorResponse(failure: IntrospectionError): GatewayResponse {
  return errorResponse(failure.httpStatus, failure.code, failure.message, {
    ...(failure.httpStatus === 401
      ? {
          "www-authenticate":
            'Bearer realm="api-gateway", error="invalid_token"',
        }
      : {}),
  });
}

/** RFC 6750 invalid_token response for a presented-but-invalid JWT. */
function jwtErrorResponse(failure: { code: string; message: string }): GatewayResponse {
  return errorResponse(401, failure.code, failure.message, {
    "www-authenticate": 'Bearer realm="api-gateway", error="invalid_token"',
  });
}

function normalizeHeaders(
  headers: Record<string, string | string[] | undefined> | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (headers === undefined) return out;
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    out[name.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value;
  }
  return out;
}

function jsonResponse(status: number, payload: unknown): GatewayResponse {
  return {
    status,
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  };
}

function errorResponse(
  status: number,
  code: string,
  message: string,
  extraHeaders: Record<string, string> = {},
): GatewayResponse {
  return {
    status,
    headers: { "content-type": "application/json", ...extraHeaders },
    body: JSON.stringify({ error: { code, message } }),
  };
}

function bannedResponse(
  ban: Ban,
  nowMs: number,
  extraHeaders: Record<string, string> = {},
): GatewayResponse {
  const retryAfterSeconds = Math.max(1, Math.ceil((ban.expiresAt - nowMs) / 1000));
  return {
    status: 403,
    headers: {
      "content-type": "application/json",
      ...extraHeaders,
      "retry-after": String(retryAfterSeconds),
    },
    body: JSON.stringify({
      error: {
        code: "KEY_BANNED",
        message: `${ban.keyId} is temporarily banned (${ban.reason})`,
      },
      ban: { ...ban, retryAfterSeconds },
    }),
  };
}
