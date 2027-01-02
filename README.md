# api-gateway-ts

A zero-runtime-dependency API gateway in TypeScript (Node ≥ 20): a route-table reverse-proxy core with four-track auth (hashed API keys with dual-key rotation grace windows, revocation, and stale-key hygiene reporting for server integrations, OAuth 2.0 JWT bearer tokens with JWKS key selection and per-route scope gates for user-context requests, opaque OAuth tokens validated by RFC 7662 introspection with revocation-aware bounded caching, mTLS client-certificate bindings with expiry/revocation guards for B2B partners), per-caller+route token-bucket rate limiting, multi-tenant usage quotas, usage metering with a JSONL log, abuse detection that temporarily bans misbehaving callers, opt-in per-route upstream resilience (circuit breaker, timeouts, bounded retries), per-route JSON request schemas and query/header parameter contracts that are both enforced before forwarding and emitted into a generated OpenAPI 3.1 document, API version lifecycle governance (RFC 9745/8594 deprecation and sunset headers, per-caller deprecated-call counting, and post-sunset rejection), a per-route CORS policy for browser callers (origin allowlists with subdomain wildcards, gateway-answered preflights, credential rules that fail closed), a per-route response cache with strong ETags and conditional requests (private responses excluded by default), W3C trace-context propagation (validated `traceparent` in, child span id upstream, trace id on logs and error bodies), response compression with `Accept-Encoding` q-value negotiation (gzip vs identity, `406` when neither is acceptable, named exclusions counted), upstream pool load balancing (weighted round-robin or least-connections over weighted members, passive health ejection, slow-start recovery), canary traffic splitting (deterministic principal cohorts, monotone runtime ramp, per-variant metering), and CIDR allow/deny network access control (per-route and gateway-wide IPv4/IPv6 policies, trusted-proxy handling for forwarded addresses, named denials before authentication), and weighted fair queuing for tenant isolation (per-tenant queues admitted by WFQ virtual finish tags under global and per-tenant concurrency caps, so a noisy neighbor cannot occupy every upstream slot).

Built to be read as much as run: every decision path is pinned by tests (344 tests, all passing), the clock, sleep, and jitter randomness are injectable so rate-limit, quota-window, ban, breaker, backoff, and token-expiry math are all tested deterministically, and the HTTP layer is a thin `node:http` adapter over the same core.

## Quickstart

```bash
npm install
npm test        # build + full test suite
npm run demo    # scripted fake-clock walkthrough of every decision path
npm start       # HTTP server on :8787 with an echo upstream and a demo key
```

## Architecture

```mermaid
flowchart LR
  C[Client] -->|"x-api-key / Bearer JWT"| G[ApiGateway.handle]
  G --> A{Auth: hashed key, JWT, introspected token, or client cert<br/>+ scope / route permission}
  A --> B{Ban check}
  B --> S{Request schema<br/>per route}
  S --> Q{Tenant quota<br/>per window}
  Q --> FQ{Fair queue<br/>per tenant, WFQ}
  FQ --> CB{Circuit breaker<br/>per route}
  CB --> R{Token bucket<br/>per key + route}
  R --> U[Upstream handler<br/>timeout + retries]
  G --> M[(Usage counters<br/>+ JSONL log)]
  AD[Admin] -->|"x-admin-key"| G
```

Every request walks the same decision chain, in this order: **route match → CIDR network gate (`403 IP_NOT_ALLOWED`, before CORS preflights and authentication) → credential authentication → auth-mode gate → identity tenant/scope gate → ban check → method allowlist → route permission → version lifecycle gate → encoding negotiation gate (`406` when neither gzip nor identity is acceptable) → canary cohort assignment → parameter-contract validation (`422 CONTRACT_VIOLATION`) → idempotency-key dedupe → response-cache lookup → request-schema validation → GraphQL query-cost guard (`400 QUERY_*`, opt-in per route) → burst heuristic → tenant quota → weighted fair queue (opt-in; quota is re-checked on dequeue) → circuit breaker → pool-exhaustion check → token bucket → upstream pool member (with timeout/retries) → response compression (gzip transform of the finished response, after CORS and tracing decoration)**. Routing comes first because the auth mode is per-route, but rejection precedence still protects the route table: without a valid credential an unknown path is `401`, never `404`. Each step either rejects with a named error code or passes the request along, and every decision is written to the usage log. The quota check sits before both so an over-quota tenant gets its own named `429 QUOTA_EXCEEDED` without spending a probe slot or a token, the breaker sits before the token bucket so fast-fails never consume a client's tokens, the pool-exhaustion check sits right after the breaker (an open breaker keeps its own named `503`) and before the bucket so a fully ejected pool also consumes no token or quota, schema validation sits before both so a malformed body never consumes a token, a half-open probe slot, or an upstream call, dedupe sits before all three so a replayed response consumes nothing at all, and the cache lookup sits after authentication, permission, and the version gate (a cached body never leaks to a caller who could not have fetched it live, and a sunset version replays nothing) but before schema, burst, quota, breaker, and bucket, so a hit consumes none of them.

## Routing

Routes are a prefix table; the longest matching prefix wins, and the upstream receives the path with the prefix stripped (`/api/users/42` → `/users/42`):

```ts
const gateway = new ApiGateway({
  routes: [
    { prefix: "/api", upstream: "api", methods: ["GET", "POST"] },
    { prefix: "/api/v2", upstream: "apiV2" },
    { prefix: "/billing", upstream: "billing", rateLimit: { capacity: 10, refillPerSecond: 2 } },
  ],
  upstreams: { api, apiV2, billing }, // (req) => ({ status, body })
  adminKey: process.env.GATEWAY_ADMIN_KEY,
});
```

## API version deprecation and sunset

A route can declare the API version it serves and that version's lifecycle — when it became deprecated, when it is removed, and where callers should migrate:

```ts
{ prefix: "/api/v1", upstream: "apiV1",
  version: { version: "v1",
             deprecatedAt: "2026-06-01T00:00:00Z",
             sunsetAt: "2027-01-01T00:00:00Z",
             successor: "/api/v2" } }
```

Three states follow from the (injectable) clock. Before `deprecatedAt` the route is **current**: requests proxy with no lifecycle headers. In the **deprecated** window requests still proxy, but every response from the version gate onward — proxied answers and gateway rejections alike — carries the RFC 9745 `Deprecation` header (the deprecation instant as an SF date, `@1780272000`), the RFC 8594 `Sunset` header (the removal instant as an HTTP-date), and `Link: </api/v2>; rel="successor-version"`. Each authorized call in the window increments the caller's `deprecatedCalls` counter, so `GET /admin/usage` shows exactly who is still on the old version before it disappears. At and after `sunsetAt` the version is **gone**: requests are rejected `410 VERSION_SUNSET` with the successor named in the body, judged after authentication and route permission (an unauthenticated caller still gets `401`, never a peek at the route table's versions) and before idempotency replay, schema validation, quota, breaker, and rate limiting — a removed version consumes nothing, replays nothing, and never reaches the upstream. The exact sunset instant already rejects; both boundaries belong to the later state.

Declarations fail closed at construction: an empty version label, neither instant declared, an unparseable date, a sunset before the deprecation, a successor that is neither a gateway path nor an https URL, or a misspelled key (`sunset` for `sunsetAt`) are all `GatewayConfigError`s, so a typo cannot silently mean "never removed". Instants accept ISO 8601 strings or epoch milliseconds. A sunset-only declaration sends no warning headers until removal — declare `deprecatedAt` too for the announcement window; a deprecated-only declaration never sunsets. The generated OpenAPI document reads the same declaration: deprecated operations carry `deprecated: true` with `x-deprecated-at`, plus `x-api-version`, `x-sunset`, `x-successor-version`, and the `410` response when a sunset is scheduled. `gateway.versionStates()` and `GET /admin/versions` report each versioned route's current state.

Migration worked example: on 2026-06-01 `/api/v1` starts answering `200` with `Deprecation: @1780272000`, `Sunset: Fri, 01 Jan 2027 00:00:00 GMT`, and the successor link; operators watch `deprecatedCalls` per key drain as clients move to `/api/v2`; at 2027-01-01T00:00:00Z the same call returns `410 {"error":{"code":"VERSION_SUNSET","message":"API version v1 on /api/v1 was removed; migrate to /api/v2",...}}` and the upstream sees nothing. Honest boundary: this is the gateway surface — headers, counting, and the post-sunset rejection. Whether clients actually migrate before the deadline is still the caller's job; the gateway makes the deadline machine-readable and the remaining traffic visible, it cannot move anyone.

## CORS for browser callers

A route that browser code calls directly declares a CORS policy — which origins may read its responses, which methods and headers a preflight may ask for, and whether credentialed requests are allowed:

```ts
{ prefix: "/web", upstream: "api", methods: ["GET", "POST"],
  cors: { allowedOrigins: ["https://app.example.com", "https://*.example.org"],
          allowCredentials: true, maxAgeSeconds: 900 } }
```

- **Preflights are answered by the gateway.** An `OPTIONS` request carrying `Origin` and `Access-Control-Request-Method` is judged against the policy and answered `204` with `Access-Control-Allow-Origin/-Methods/-Headers`, `Access-Control-Allow-Credentials` when configured, `Access-Control-Max-Age`, and `Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers` — before authentication, quota, and rate limiting, because browsers send preflights without credentials and they must consume nothing. The upstream is never called. A preflight outside the policy gets a named `403` — `CORS_ORIGIN_NOT_ALLOWED`, `CORS_METHOD_NOT_ALLOWED`, or `CORS_HEADERS_NOT_ALLOWED` naming the refused headers — instead of the usual silent header omission, so a misconfigured allowlist is debuggable with curl. CORS-safelisted request headers (`accept`, `accept-language`, `content-language`, `content-type`) always pass.
- **Actual responses carry the verdict.** A request from an allowed origin gets `Access-Control-Allow-Origin` (the origin reflected; `*` only for a wildcard policy), `Vary: Origin` merged with any upstream `Vary`, credentials when configured, and `Access-Control-Expose-Headers` (by default the gateway's decision headers: `x-gateway-route`, `x-ratelimit-*`, `retry-after`, `idempotent-replay`). This includes gateway rejections, so browser code can read the `401`/`429` error body. A request from a disallowed origin is still processed — CORS is not authentication, and the API-key/JWT gates still apply — but no allow-origin header is emitted, so a browser refuses to expose the response. Upstream-supplied `Access-Control-*` headers are stripped on CORS routes: the declared policy owns the surface and an upstream cannot widen it.
- **Origin patterns are exact or single-label wildcards.** `https://*.example.org` matches `https://app.example.org` but not `https://example.org`, `https://a.b.example.org`, `https://evilexample.org`, a different scheme, or a non-default port. Dev origins like `http://localhost:5173` work as exact entries. The opaque origin `null` and multi-origin header values never match.
- **Dangerous declarations fail closed at construction:** `allowCredentials: true` with a `*` origin, origins carrying a path, query, or trailing slash (they would silently never match a browser `Origin`), `allowedMethods` reaching beyond the route's `methods` allowlist (a preflight must not advertise a method the gateway then rejects `405`), wildcard header names, typo'd keys, and `maxAgeSeconds` outside 0–86400. Defaults: `allowedMethods` from the route allowlist, `allowedHeaders` covering the gateway's own credential headers (`content-type`, `x-api-key`, `authorization`, `idempotency-key`), max-age 600s.
- **Metering:** preflights are unauthenticated by design, so they count in `gateway.corsStats()` / `GET /admin/cors` (preflights answered and rejected, actual requests by origin verdict) and log outcomes `cors_preflight` / `cors_preflight_rejected`, rather than against a principal. Admin and OpenAPI traffic is never CORS-decorated, and routes without a policy are untouched.

Worked example (as the demo runs it): a preflight from `https://app.example.com` asking for `POST` with `content-type, x-api-key` returns `204` with the origin reflected and `max-age=600`, no API key presented and the upstream untouched; the same preflight from `https://evil.example` returns `403 CORS_ORIGIN_NOT_ALLOWED`; the actual `GET /web/items` with a key and the allowed origin returns `200` with `Access-Control-Allow-Origin: https://app.example.com` and `Vary: Origin`.

## Response cache and conditional requests

A route whose `GET` responses are caller-independent can declare a response cache — a per-route TTL, a bounded LRU store, declared `Vary` partitioning, and the named private-response override:

```ts
{ prefix: "/catalog", upstream: "catalog", methods: ["GET"],
  cache: { ttlMs: 60_000, maxEntries: 512, varyHeaders: ["accept-language"] } }
```

- **Hits consume nothing downstream.** The lookup runs after authentication, route permission, ban, version, and idempotency gates — an unauthenticated or forbidden caller never receives a cached body, and a sunset version replays nothing — and before schema validation, the burst heuristic, quota, breaker, and token bucket. A hit answers with the stored status and headers plus `x-cache: HIT` and `Age`; a miss that stores answers `x-cache: MISS`. The cache key is method + full path (query string included) + the declared `varyHeaders` values, which also ride the response `Vary` header.
- **Strong ETags and `If-None-Match`.** Every cacheable response carries a strong `ETag` (SHA-256 of the body; an upstream-supplied validator is kept verbatim) and, when the upstream sent none, `Cache-Control: public, max-age=<ttl>`. `If-None-Match` is judged with the weak comparison function RFC 9110 mandates (`W/"x"` matches `"x"`, lists and `*` included): a match answers `304` with an empty body, on a cache hit and on a fresh upstream answer alike, so a revalidating client whose copy is still current pays no body transfer either way.
- **Private responses are excluded by default.** The cache is shared across callers, so a request carrying `Authorization` or `Cookie`, or a response carrying `Set-Cookie`, is never stored (`x-cache: BYPASS`, counted as `privateSkips`) — storing a personalized body would serve it to the next caller. `cachePrivateResponses: true` is the explicit, named override for routes whose upstream is known to ignore those headers. An upstream `Cache-Control: no-store | private | no-cache` is always respected, override or not, as is a `Vary: *` or a `Vary` naming headers outside the declared `varyHeaders` (the gateway cannot key what it did not declare); each skip reason is counted by name. Varying on a credential header (`authorization`, `cookie`, `x-api-key`, `idempotency-key`) is a construction error, not a partitioning strategy.
- **TTL is the only invalidation.** An entry stored at T is fresh strictly before T + `ttlMs` and expired at the exact instant; there is no purge API and no stale-while-revalidate. Only `GET` is cached, and only `cacheableStatuses` (default `[200]`, each 200–299). Malformed declarations — non-positive TTL, fractional `maxEntries`, typo'd keys — fail closed at construction.
- **Metering:** per-principal `cacheHits` / `cacheMisses` / `cacheNotModified` counters, usage-log outcomes `cache_hit` / `cache_not_modified`, and per-route `gateway.cacheStats()` / `GET /admin/cache` (hits, misses, 304s, stores, the three named skip counts, expirations, evictions, live entries).

Worked example (as the demo runs it): the first `GET /catalog/items` answers `200 x-cache: MISS` with a strong ETag; the second answers the same body `x-cache: HIT` with `Age`, upstream untouched; the same call with `If-None-Match: <etag>` answers `304` with an empty body; and `GET /catalog/private` carrying an `Authorization` header answers `x-cache: BYPASS` and stores nothing. Honest boundary: the cache is process-local — multiple gateway instances do not share entries — and a route whose upstream personalizes by API key or tenant must not enable caching unless the response is caller-independent, because that personalization is invisible to the private-response exclusion.

## Response compression and content negotiation

A route (or the whole gateway) can declare response compression — `Accept-Encoding` negotiation, a minimum body size, a zlib level, and a compressible content-type allowlist:

```ts
{ prefix: "/reports", upstream: "reports", methods: ["GET"],
  compression: { minBytes: 256, level: 6 } }
// or gateway-wide: new ApiGateway({ compression: { minBytes: 1024 }, ... })
// a route opts out with compression: { enabled: false }
```

- **Negotiation honors q-values (RFC 9110 §12.5.3).** No `Accept-Encoding` header means identity — the gateway never compresses unprompted. `gzip` (and the legacy `x-gzip` alias) is chosen when its q-value is at least identity's, so the browser-typical `gzip, deflate, br` gzips while `gzip;q=0.5` alone stays identity; `*` supplies the q-value for unlisted codings, and identity is acceptable unless excluded by `identity;q=0` or `*;q=0` without an explicit identity entry. Malformed entries are dropped, never guessed at. When neither gzip nor identity is acceptable — say a brotli-only client sending `identity;q=0, br` — the answer is `406 ENCODING_NOT_ACCEPTABLE`, judged after authentication, permission, ban, method, and version gates (an unauthenticated caller still gets `401`, learning nothing about the route table) and before idempotency replay, cache, schema, quota, breaker, bucket, and the upstream, so a refused representation executes nothing.
- **Eligibility is judged on the actual response, exclusions counted by name.** No-body statuses (1xx/204/304), `HEAD`, already-encoded bodies, upstream `Cache-Control: no-transform`, `206`/`Content-Range` partial content, and `Set-Cookie` responses (BREACH hygiene; `compressSetCookieResponses: true` is the named override) are never transformed. Bodies under `minBytes` (default 1024) and content types outside the allowlist (default `text/*`, JSON and `*+json`, XML and `*+xml`, JavaScript, form-urlencoded, SVG; patterns are exact, `type/*`, or `*+suffix`) stay identity — unless identity was refused, in which case those two optimizations yield and the body is gzipped anyway; if a hard exclusion still blocks transformation while identity is refused, the answer is `406` rather than a refused representation.
- **The transform rewrites what it must.** A gzipped response carries `Content-Encoding: gzip`, a corrected `Content-Length`, `Vary: Accept-Encoding` merged with any upstream `Vary`, a weakened `ETag` (`"x"` → `W/"x"`, because the compressed representation is not byte-identical), and no stale `Content-MD5`/digest/`Accept-Ranges` headers. Identity and skipped answers on compression routes also carry `Vary: Accept-Encoding`, so shared caches partition by coding. The gateway owns compression: the upstream is asked for `Accept-Encoding: identity`, so cache and idempotency stores keep the identity body and each request is compressed (or not) fresh — a cache hit can serve gzip to one caller and identity to the next from one stored entry, and the weak ETag still revalidates to `304`.
- **Metering:** `gateway.compressionStats()` / `GET /admin/compression` per route — compressed vs identity answers, `406` rejections, bytes in/out for the compressed set, and the eight named skip counts; every judged response lands in exactly one bucket, and `406`s log outcome `encoding_not_acceptable`. CORS preflights are never counted. `GatewayResponse.body` is now `string | Buffer`: a string for identity, wire bytes when compressed (the `node:http` adapter sends either as-is). Malformed declarations — negative `minBytes`, level outside 0–9, bad content-type patterns, `enabled: false` with dead options alongside, typo'd keys — fail closed at construction.

Worked example (as the demo runs it): `GET /reports/daily` with no `Accept-Encoding` answers `200` identity, 2150 bytes, `vary: Accept-Encoding`; with `Accept-Encoding: gzip, deflate, br` it answers `200` gzip, 327 bytes on the wire gunzipping to the same 2150; with `identity;q=0, br` it answers `406 ENCODING_NOT_ACCEPTABLE` and the upstream is never called. Honest boundary: gzip only — no brotli or deflate (a client offering only those gets identity, or `406` if it also refuses identity) — and compression runs on the whole buffered body, because this gateway is store-and-forward everywhere; the zlib work itself is async. The `Set-Cookie` exclusion is BREACH hygiene, not a proof: a route reflecting attacker input next to secrets in the same body should not enable compression at all.

## API-key auth

Keys are stored only as SHA-256 hashes and compared in constant time (`timingSafeEqual` over digests). Each key is bound to the route prefixes it may call (`"*"` for all). A missing or unknown key gets `401 UNAUTHORIZED` and the upstream is never called. A valid key on a route it is not permitted for gets `403 FORBIDDEN_ROUTE`.

```ts
const { apiKey } = gateway.createKey({ label: "ci", allowedPrefixes: ["/api"] });
// apiKey is shown exactly once; only its hash is kept.
```

**Rotation.** `gateway.rotateKey(id, { graceMs?, apiKey? })` (or `POST /admin/keys/:id/rotate`) mints a successor credential under the **same principal**: tenant, label, and route permissions carry over, and metering, rate-limit buckets, bans, and quota attribution do not move, so rotating never resets a client's limits or splits its usage history. The predecessor stays valid for a dual-key grace window (default 24h, max 30d, `0` ends it immediately) so clients can swap secrets without downtime; at or after `graceUntil` it is rejected `401 KEY_ROTATED_OUT`. Upstream handlers see the shared principal as `req.keyId` and the exact credential as `req.credentialId`. Rotating a revoked or already-rotated credential fails closed — rotate the current successor, which chains under the same principal.

**Revocation.** `gateway.revokeKey(id)` (or `DELETE /admin/keys/:id`) kills one credential on the next request, without touching its rotation siblings. A recognized dead credential is named and counted — `401 KEY_REVOKED` / `401 KEY_ROTATED_OUT`, metered as `revokedKeyRejections` / `rotatedOutKeyRejections` with log outcomes `key_revoked` / `key_rotated_out` — so a client still holding a rotated-out secret learns to swap it instead of debugging a generic auth failure. Only a caller already holding the exact secret learns this; unknown keys stay a plain `401 UNAUTHORIZED`, so there is no enumeration oracle.

**Hygiene.** Every credential tracks `lastUsedAt`, `useCount`, and `rejectionCount`. `gateway.keyHygiene({ staleAfterMs? })` (or `GET /admin/keys/hygiene?staleAfterMs=…`, default 90 days) snapshots each credential's status (`active` / `grace` / `rotated-out` / `revoked`), age, and idle time, flagging live-but-idle keys as stale rotation/revocation candidates; dead credentials are never stale. Snapshots never include plaintext or hashes.

Worked example (as the demo runs it): `key-b` rotates with a 60s grace window; inside it both the old and new secrets answer `200` on `/billing/invoices` under the same principal; 61s later the old secret answers `401 KEY_ROTATED_OUT` and the successor still answers `200`, with hygiene totals reporting 4 credentials across 3 principals and 1 rotated-out. Honest boundary: the key registry is in-process — no persistence, no secret-distribution channel, and no cross-instance revocation propagation; a restart forgets every credential, and distributing the successor secret to clients is the operator's job.

```bash
curl -H "x-api-key: gwk_..." http://localhost:8787/api/users
```

## JWT bearer auth

Real developer platforms run two auth tracks: API keys for server-side integrations, JWT bearer tokens for user-context requests. A route declares its track with `auth`: `"api-key"` (default), `"jwt"`, or `"either"` (whichever credential verifies; when both do, the API-key identity wins so dual-credential clients keep their metering). An invalid credential of the other kind never poisons a valid one. Verification keys and claim policy live in `GatewayOptions.jwt`:

```ts
const gateway = new ApiGateway({
  routes: [
    { prefix: "/api", upstream: "api" }, // API-key track (default)
    { prefix: "/me", upstream: "api", auth: "jwt", requiredScopes: ["profile:read"] },
    { prefix: "/both", upstream: "api", auth: "either", requiredScopes: ["profile:read"] },
  ],
  upstreams: { api },
  jwt: {
    // HS256 secrets by kid (or one kid-less default secret string)…
    secrets: { "hs-2026-01": process.env.JWT_SECRET! },
    // …and/or an injected JWKS document: oct keys verify HS256,
    // RSA keys verify RS256, selected by the token's kid.
    jwks: { keys: [/* JWKs as your IdP publishes them */] },
    issuer: "https://issuer.example",
    audience: "api-gateway",
    clockToleranceSec: 30,
  },
});
```

```bash
curl -H "Authorization: Bearer eyJhbGciOi..." http://localhost:8787/me/profile
```

- **Algorithms and keys.** Only `HS256` and `RS256` verify; `none` and everything else is `401 JWT_ALG_NOT_ALLOWED`. The token's `kid` selects the key and an unknown `kid` fails closed (`JWT_UNKNOWN_KID`); a kid-less token verifies only against a kid-less default secret or the sole configured key of its kind, so rotation never makes selection ambiguous. A key's kind is fixed at configuration time, so the classic algorithm-confusion attack — an `HS256` token naming an RSA key's `kid`, HMAC-signed with the public key bytes — is refused as `JWT_ALG_NOT_ALLOWED` before any HMAC check. Weak key material fails at construction: HS256 secrets under 32 bytes, RSA moduli under 2048 bits, duplicate `kid`s, non-signing (`use: "enc"`) or unsupported key types are all `GatewayConfigError`s. Declaring a JWT route without `jwt` config (or configuring `jwt` with no JWT route) is likewise a construction error, so the track can never be silently off.
- **Claims, checked only after the signature verifies.** `exp` is required by default (`requireExp: false` opts out) and a token is expired once `now >= exp + clockToleranceSec`; `nbf` is honored symmetrically (`JWT_EXPIRED` / `JWT_NOT_YET_VALID`). `iss` and `aud` must match the configured allowlists (`JWT_ISSUER_MISMATCH` / `JWT_AUDIENCE_MISMATCH`; `aud` may be a string or array). Malformed tokens and bad signatures get `JWT_MALFORMED` / `JWT_BAD_SIGNATURE`, and every JWT `401` carries an RFC 6750 `WWW-Authenticate: Bearer … error="invalid_token"` header; a missing token on a JWT route is `401 JWT_MISSING_TOKEN`. Tokens must carry `sub` (`JWT_MISSING_SUBJECT` otherwise): it is the caller's stable principal.
- **Scope gate.** `requiredScopes` lists scopes the token's scope claim (`scope` by default, space-delimited or string array; `scopeClaim: "scp"` for providers that emit that shape) must fully cover. Insufficient scope is `403 INSUFFICIENT_SCOPE` naming the required and missing scopes, with the RFC 6750 `insufficient_scope` challenge. On an `"either"` route, API-key callers are authorized by route-prefix permission instead and are not scope-gated.
- **Identity plumbing.** A JWT caller meters, rate-limits, bans, dedupes, and bills under the principal id `jwt:<sub>` alongside API keys, with `authType: "jwt"` on usage counters and log entries (rejected tokens log outcome `jwt_rejected`, unattributed — an unverified `sub` is never trusted). The tenant claim (`tenant_id` by default, `tenantClaim` to rename) binds quota attribution and must name a declared tenant (`403 JWT_UNKNOWN_TENANT` — an unknown tenant never silently bills `default`); absent means `default`. The upstream handler sees `req.authType`, `req.subject`, and `req.scopes`. The generated OpenAPI document declares a `BearerAuth` scheme and per-route security (with required scopes) from the same route table.

Worked example (as the demo runs it): `GET /me/profile` with no token is `401 JWT_MISSING_TOKEN`; a token with `profile:read` proxies and meters as `jwt:alice`; the same token with only `orders:write` is `403 INSUFFICIENT_SCOPE` naming `profile:read`; an expired token is `401 JWT_EXPIRED`.

## OAuth token introspection (RFC 7662)

JWTs verify locally, but opaque reference tokens carry no claims to check — only the issuer knows whether one is still good, above all whether it was revoked. A route declares `auth: "oauth"` to require an introspected token, and `GatewayOptions.oauthIntrospection` supplies the transport to the issuer's introspection endpoint:

```ts
const gateway = new ApiGateway({
  routes: [
    { prefix: "/me", upstream: "api", auth: "oauth", requiredScopes: ["profile:read"] },
    { prefix: "/both", upstream: "api", auth: "either" },
  ],
  upstreams: { api },
  oauthIntrospection: {
    // Caller-injected transport: POST the token to the issuer's
    // RFC 7662 endpoint with client auth, return the parsed JSON.
    // Throwing means "endpoint unreachable" and fails closed.
    introspect: async (token) => {
      const res = await fetch("https://issuer.example/oauth/introspect", {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          authorization: `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString("base64")}`,
        },
        body: new URLSearchParams({ token }),
      });
      if (!res.ok) throw new Error(`introspection ${res.status}`);
      return res.json();
    },
    cacheTtlMs: 30_000, // default; 0 disables caching
    issuer: "https://issuer.example",
    audience: "api-gateway",
  },
});
```

- **Judged fail-closed, by name.** `active` must be a boolean in a JSON object; anything else is `503 INTROSPECTION_MALFORMED`. `active: false` is `401 TOKEN_INACTIVE` (RFC 7662 does not distinguish revoked, expired, and unknown, so neither does the gateway). An unreachable endpoint is `503 INTROSPECTION_UNAVAILABLE` — never a silent pass. Even an `active: true` answer is cross-checked locally: past `exp` is `TOKEN_EXPIRED`, future `nbf` is `TOKEN_NOT_YET_VALID`, and configured `iss`/`aud` allowlists must match (`TOKEN_ISSUER_MISMATCH` / `TOKEN_AUDIENCE_MISMATCH`). An active token with neither `sub` nor `client_id` is `OAUTH_MISSING_SUBJECT`; client-credentials tokens meter under `oauth:<client_id>`, user tokens under `oauth:<sub>`. A missing token on an `"oauth"` route is `401 OAUTH_MISSING_TOKEN`.
- **Cache bound is the revocation latency, stated plainly.** Positive answers cache under the token's SHA-256 hash (the raw token is never stored) for at most `cacheTtlMs` and never past the token's `exp`, whichever ends first; the cache is LRU-bounded (`maxCacheEntries`, default 1000). Negative answers are never cached and evict any cached positive. A token revoked at the issuer may therefore ride the cache until the bound — keep the TTL short, or call `gateway.invalidateOAuthToken(token)` from a revocation webhook to force immediate re-introspection. Concurrent requests carrying the same token share one in-flight introspection instead of stampeding the endpoint.
- **Dispatch beside the other tracks is pinned.** On an `"either"` route the API-key identity still wins when both verify; a JWT-shaped token (three segments) goes to local JWT verification only when that track is configured and never falls back to introspection when it fails, so a revoked or expired JWT cannot sneak in through the other track; any other bearer token is introspected. Opaque tokens are never sent to the endpoint from routes that do not accept them. `requiredScopes` gates introspected scopes with the same `403 INSUFFICIENT_SCOPE`, the tenant field (`tenant_id` by default) binds quota attribution and must name a declared tenant (`403 OAUTH_UNKNOWN_TENANT`), and a certificate beside an introspected token is `401 AUTH_METHOD_MIXED`. The upstream sees `req.authType: "oauth"`, `req.subject`, `req.clientId`, and `req.scopes`; counters live at `gateway.oauthIntrospectionStats()` / `GET /admin/oauth-introspection`, and the generated OpenAPI document declares an `OAuthBearerAuth` scheme plus the introspection `503`.

Worked example (as the demo runs it): `GET /me/profile` with no token is `401 OAUTH_MISSING_TOKEN`; an active token proxies and meters as `oauth:alice`; a repeat call rides the cache (one endpoint call total); after the issuer revokes and the webhook hook invalidates, the same token is `401 TOKEN_INACTIVE`. Honest boundary: the transport is caller-injected — the gateway never opens a socket to the issuer, never sees the client credentials, and cannot verify the endpoint really is the issuer; wiring `introspect` to an authenticated endpoint over TLS is the operator's half of the contract.

## mTLS client-certificate auth

B2B partners authenticate with a client certificate instead of a shared secret. A route declares `auth: "mtls"` (an `"either"` route also accepts a certificate when bindings are configured), and `GatewayOptions.mtls` binds certificates to identities:

```ts
const gateway = new ApiGateway({
  routes: [
    { prefix: "/partner", upstream: "api", auth: "mtls" },
    { prefix: "/partner-write", upstream: "api", auth: "mtls", requiredScopes: ["orders:write"] },
  ],
  upstreams: { api },
  tenants: [{ id: "acme" }],
  mtls: {
    bindings: [
      // One exact certificate, by SHA-256 fingerprint (colon form ok):
      { fingerprint256: "9f:2c:…", principalId: "partner-a", tenantId: "acme", scopes: ["orders:read"] },
      // Or any certificate carrying this SAN (survives re-issuance, weaker):
      { subjectAltName: "partner-b.example", tenantId: "acme", scopes: ["orders:read", "orders:write"] },
    ],
    allowedIssuers: ["CN=Partner CA"],
    revokedFingerprints: ["ab:01:…"],
    revocationSnapshotAt: Date.now(),
    maxRevocationSnapshotAgeMs: 86_400_000,
  },
});
```

The TLS terminator (load balancer, reverse proxy, or `node:tls` server) verifies the chain and proof of private-key possession, then the transport adapter passes the verified metadata on the request object as `clientCertificate: { subject, subjectAltNames, fingerprint256, issuer, serialNumber?, notBefore, notAfter }` — never as a header, so a client cannot spoof an identity by sending one (adapters must strip inbound certificate headers). The gateway makes the authorization decision on that metadata:

- **Binding.** A fingerprint binding wins over a SAN binding when both match. The binding's principal id (default `mtls:<san>` or `mtls:fp:<fingerprint prefix>`), tenant, and scopes drive metering, rate-limit buckets, bans, quotas, and fair-queue tenant identity exactly like the other tracks; `requiredScopes` gates certificate callers with the same `403 INSUFFICIENT_SCOPE`. The upstream sees `req.authType: "mtls"`, `req.scopes`, and a `req.certificate` summary. Binding a tenant that is not declared, duplicate selectors/principals, and declaring an `"mtls"` route without config (or config no route can use) are construction errors.
- **Lifecycle guards, all named.** Malformed metadata `401 CERT_MALFORMED`, issuer outside the allowlist `401 CERT_UNTRUSTED_ISSUER`, revoked fingerprint `401 CERT_REVOKED`, not-yet-valid / expired `401 CERT_NOT_YET_VALID` / `CERT_EXPIRED` (expired at the `notAfter` instant; `clockSkewMs` widens both bounds), a verified certificate with no binding `403 CERT_UNBOUND`, and no certificate at all `401 CERT_MISSING`. A revocation snapshot older than `maxRevocationSnapshotAgeMs` fails every certificate closed with `503 CERT_REVOCATION_STALE` instead of trusting stale revocation data.
- **Expiry warning.** A certificate inside its warning window (default 14 days, `expiryWarningMs: 0` disables) still authenticates, and the response carries `x-client-certificate-expiring: true`, `x-client-certificate-not-after`, and `x-client-certificate-expires-in-ms` so the partner rotates before the hard cutoff.
- **One credential kind at a time.** A verified certificate presented beside a valid API key or JWT on a certificate-accepting route is `401 AUTH_METHOD_MIXED` — ambiguous identity fails closed rather than picking a principal to meter and bill. An invalid credential of another kind never poisons a valid certificate, and a certificate riding along on an API-key route is ignored whole.
- **Operator view.** `gateway.mtlsStats()` / `GET /admin/mtls` report bindings, revocation snapshot age, authenticated count, rejections by code, expiry warnings, and mixed-method rejections. The generated OpenAPI document declares a `mutualTLS` security scheme (`MutualTlsAuth`) on certificate routes and as an `"either"` alternative when bindings are configured.

Worked example (as the demo runs it): `GET /partner/orders` with no certificate is `401 CERT_MISSING`; the bound certificate proxies and meters as `partner-a`; the same certificate expiring in 3 days proxies with the `x-client-certificate-expiring` headers; once expired it is `401 CERT_EXPIRED`. Honest boundary: the gateway never parses X.509 or validates a chain — it consumes terminator-verified metadata, so its decisions are only as sound as the terminator and adapter supplying that metadata.

## GraphQL query depth and complexity limiting

A GraphQL endpoint takes its whole query shape from the caller, so REST-style path bounds do not apply: one crafted document can nest selections deeply, fan out through aliases (`a: user { ... } b: user { ... }` × 500), or multiply work through list fields whose children execute once per element. A route declares `graphql` to score every query before forwarding:

```ts
const gateway = new ApiGateway({
  routes: [
    {
      prefix: "/graphql",
      upstream: "graphql-api",
      graphql: {
        maxDepth: 8,               // root fields are depth 1
        maxComplexity: 500,        // exactly at the cap passes
        maxAliases: 50,
        fieldWeights: { search: 25 },
        listFields: ["users"],     // known list fields...
        assumedListSize: 50,       // ...charged this size when unpaginated
        quotaUnitsPerComplexity: 10,
      },
    },
  ],
  upstreams: { "graphql-api": api },
});
```

- **Scoring.** Every field occurrence costs its weight (`fieldWeights`, default 1) times the product of its ancestors' list sizes. A list-size argument (`first`, `last`, `limit` by default; literal or resolved from `variables`) multiplies the field's subtree, not the field itself: `users(first: 10) { id name }` costs 1 + 10 + 10 = 21, and nested lists compound. Aliases are separate occurrences and each pays, so alias amplification cannot hide behind one field name. `@skip(if: true)` / `@include(if: false)` selections are excluded as in execution (an unresolvable condition still counts); fragments expand, and a fragment cycle or unknown fragment fails closed.
- **Rejections are named and carry the breakdown.** Over depth is `400 QUERY_TOO_DEEP`, over complexity `QUERY_TOO_COMPLEX`, field/alias caps `QUERY_TOO_MANY_FIELDS` / `QUERY_TOO_MANY_ALIASES`, introspection (`__schema`/`__type`, disabled unless `allowIntrospection: true`; `__typename` always allowed) `INTROSPECTION_DISABLED`, and anything unparseable `QUERY_MALFORMED` — each with the measured depth/complexity/counts and the route limits, never variable values. The guard is judged after auth and the request-schema contract and before burst, quota, breaker, and bucket, so a rejected query consumes none of them and never reaches the upstream. Batches (a JSON array of envelopes) are judged envelope by envelope and one bad query rejects the batch; a `GET` may carry `?query=` (plus JSON `variables`).
- **Composition.** Admitted queries carry `x-graphql-complexity` and `x-graphql-depth` headers. With `quotaUnitsPerComplexity`, an admitted query charges `ceil(complexity / divisor)` tenant-quota units (minimum 1) at the usual commit point, and the hard-quota check judges the full charge up front — a multi-unit query is never partially admitted; the rate-limit bucket still charges one token per HTTP request. Counters live at `gateway.graphqlStats()` / `GET /admin/graphql` (checked, admitted, rejected by code, admitted complexity totals).

Worked example (as the demo runs it, `maxDepth: 5`, `maxComplexity: 100`): `{ users(first: 10) { id name } }` proxies with complexity 21; two aliases of `users(first: 40) { id }` score 82 and are admitted, while three would cross the cap and answer `QUERY_TOO_COMPLEX`; a six-deep nest is `QUERY_TOO_DEEP`; `{ __schema { types { name } } }` is `INTROSPECTION_DISABLED`. Honest boundary: the guard parses the caller's query text (operations, fragments, aliases, arguments, directives) but does not validate against a schema and does not execute anything; which fields return lists is known only from the declared list-size arguments and `listFields`, and weights are operator policy, not measured upstream cost.

## Rate limiting

A token bucket per (key, route) pair: `capacity` is the burst size, `refillPerSecond` accrues continuously (fractional tokens count, so the math is exact under a fake clock). Over-limit requests get `429 RATE_LIMITED` with a `Retry-After` header in whole seconds; every routed response carries `X-RateLimit-Limit` and `X-RateLimit-Remaining`. Buckets are fully isolated: one key exhausting `/api` does not touch another key, or the same key on `/billing`.

Worked example (capacity 3, refill 1/s): three requests pass, the fourth is `429` with `Retry-After: 1`; after 500 ms the bucket holds half a token and still rejects; at 1000 ms a full token has accrued and the next request passes. `npm run demo` prints exactly this sequence.

## Multi-tenant quotas

Rate limiting bounds a key's instantaneous rate; a quota bounds a tenant's total admitted requests in a billing period. Every key belongs to one tenant: declare tenants in `GatewayOptions.tenants`, bind keys with `tenantId` at creation (`addKey` / `createKey` / `POST /admin/keys`), and keys created without one land in the built-in `default` tenant, which is unlimited unless you declare it with a quota. Binding a key to an undeclared tenant, duplicate tenant ids, and malformed quota config (including typo'd option names) fail closed with `GatewayConfigError`.

```ts
const gateway = new ApiGateway({
  routes: [{ prefix: "/api", upstream: "api" }],
  upstreams: { api },
  tenants: [
    { id: "acme", label: "Acme", quota: { limit: 10_000, windowMs: 86_400_000 } },
    { id: "softco", quota: { limit: 1_000, windowMs: 3_600_000, overage: "soft" } },
    { id: "internal" }, // unlimited, still metered
  ],
});
const { apiKey } = gateway.createKey({ label: "acme-prod", allowedPrefixes: ["/api"], tenantId: "acme" });
```

- Windows are fixed and epoch-aligned: a quota with `windowMs` W covers `[floor(now / W) * W, +W)`, so the reset instant is predictable from the clock alone and a request at exactly the reset instant belongs to the next window. The gateway's injectable `now` drives the window math.
- A request that brings usage exactly to `limit` is admitted. Under the default **hard** policy the next request is `429 QUOTA_EXCEEDED` (distinct from `RATE_LIMITED`) with `Retry-After` to the window reset and a `quota` object in the body; the upstream is never called. Under **soft**, over-quota requests are admitted and marked `x-quota-exceeded: true` so billing can meter the overage. `limit: 0` blocks a hard tenant from its first request.
- Quota counts only requests admitted toward an upstream: schema violations, circuit-open fast-fails, rate-limited attempts, and idempotent replays consume nothing, while an admitted request counts even if the upstream answers 5xx. The check runs before the breaker and token bucket, the count lands synchronously on admission, so concurrent calls in one process cannot both slip past a hard limit.
- Quota-bearing responses carry `X-Quota-Limit`, `X-Quota-Remaining` (post-admission on proxied responses), `X-Quota-Reset` (epoch seconds), and `X-Quota-Tenant`; unlimited tenants get no quota headers. The upstream handler also sees `req.tenantId`.
- Operator view: `gateway.tenantUsage()` / `gateway.tenantUsageFor(id)` / `GET /admin/tenants[/:id]` report per-tenant limit, used, remaining, window start/reset, lifetime hard-rejection count, and per-key admitted counts for the current window (idle keys included at zero). Per-key metering gains `quotaRejections`, and usage-log entries carry `tenantId` with outcome `quota_exceeded` for hard rejections.

Worked example (acme, limit 3 per 60 s, as the demo runs it): three requests pass with `x-quota-remaining` 2, 1, 0; the fourth is `429 QUOTA_EXCEEDED` with `retry-after` to the reset; at the reset instant the next request passes in the fresh window.

## Weighted fair queuing: tenant isolation under contention

Quotas bound a tenant's total, rate limits bound a key's rate, but neither stops one tenant's burst from occupying every upstream concurrency slot while other tenants wait behind a global FIFO. Opt in with `fairQueue` and each tenant (the same identity quotas bill against, from the authenticated key or JWT tenant claim) gets its own waiting queue, admitted by weighted fair queuing:

```ts
const gateway = new ApiGateway({
  routes: [{ prefix: "/api", upstream: "api" }],
  upstreams: { api },
  tenants: [{ id: "acme" }, { id: "beta" }],
  fairQueue: {
    maxConcurrent: 32,          // global in-flight cap
    perTenantMaxConcurrent: 16, // no tenant holds more than half the slots
    perTenantQueueLimit: 100,   // waiting bound per tenant (default 100)
    weights: { acme: 3, beta: 1 },
    starvationThresholdMs: 30_000,
  },
});
```

- **WFQ virtual finish tags, pinned.** Every queued request takes a start tag `max(virtualTime, tenantLastFinishTag)` and a finish tag `startTag + 1 / weight`. When a slot frees, the eligible per-tenant queue head with the smallest finish tag is admitted (ties by arrival; per-tenant FIFO is strict). Under sustained contention admissions track the weight ratio — at 3:1 the first eight queued admissions split exactly 6:2 — and a tenant that was idle returns at the current virtual time, banking no credit for its absence. Tags reset when the system drains.
- **Two caps compose, work-conserving.** A tenant at `perTenantMaxConcurrent` is skipped while other tenants use free slots; the scheduler never idles a slot an eligible tenant could use. `perTenantQueueLimit: 0` means no waiting at all.
- **Overflow is shed by name.** A request that would exceed its tenant's waiting bound is `429 TENANT_QUEUE_FULL` with `Retry-After: 1` and a `queue` object in the body, metered as `queueFullRejections` with log outcome `tenant_queue_full`. It consumes no rate-limit token, no breaker probe, and no quota, and no virtual service either — a rejected request never advances its tenant's tag.
- **Composition order is pinned.** The quota check runs before enqueueing, so an over-quota tenant never occupies queue space; because waiting separates check from commit, quota is re-checked on dequeue, so concurrent queued requests cannot jointly slip past a hard limit. The breaker, pool-exhaustion check, token bucket, and upstream/pool member selection all run after dequeue, judged fresh at admission time. Cache hits and idempotent replays never queue — they need no upstream slot. Admitted responses carry `x-queue-wait-ms` and `x-queue-tenant`.
- **Operator surface.** `gateway.fairQueueStats()` / `GET /admin/fair-queue` report caps, in-flight/queued totals, virtual time, and per-tenant weight, admitted/completed/rejected counts, total/max/average wait, throughput share vs expected (weight) share, oldest queued wait, and a `starving` flag once the oldest wait reaches `starvationThresholdMs` (exact threshold counts), plus the `starvingTenants` list. Malformed declarations — non-positive or non-integer caps, a per-tenant cap above the global cap, zero/negative/NaN weights, unknown fields — fail closed at construction.

Worked example (as the demo runs it): one upstream slot, queue limit 2. Acme occupies the slot and queues two more; a fourth acme request is shed `429 TENANT_QUEUE_FULL` (`2/2 waiting`). Beta queues behind acme's burst, yet when the slot frees after 250 ms beta is admitted next — its finish tag (1) beats acme's queued tags (2, 3) — with `x-queue-wait-ms: 250`, and acme's queued requests follow in FIFO order. Honest boundary: scheduling state is in-process, so fairness holds per gateway instance, not across a fleet; weights are relative shares under contention, not guaranteed rates when the system is not saturated.

## Request schemas and OpenAPI

A route may declare a `requestSchema` — a JSON Schema subset written inline in the route table. Every request body on that route is parsed as JSON and validated before forwarding; a violation returns `422 SCHEMA_VIOLATION` with one entry per offending field (JSON path, keyword, message), the upstream is never called, and no rate-limit token is spent:

```ts
{
  prefix: "/orders",
  upstream: "orders",
  methods: ["POST"],
  summary: "Create an order",
  responses: { "201": "Order created." },
  requestSchema: {
    type: "object",
    required: ["customerId", "total"],
    additionalProperties: false,
    properties: {
      customerId: { type: "string", pattern: "^cust_" },
      total: { type: "number", minimum: 0 },
    },
  },
}
```

```bash
curl -H "x-api-key: gwk_..." -d '{"customerId":"bob","total":-5}' http://localhost:8787/orders
# 422 {"error":{"code":"SCHEMA_VIOLATION","message":"request body failed schema validation",
#   "violations":[{"path":"$.customerId","keyword":"pattern",...},{"path":"$.total","keyword":"minimum",...}]}}
```

The supported subset is `type` (single or union), `enum`, `properties`, `required`, `additionalProperties` (boolean or schema), `items`, `minimum`/`maximum`/`exclusiveMinimum`/`exclusiveMaximum`/`multipleOf`, `minLength`/`maxLength`/`pattern`, `minItems`/`maxItems`, `minProperties`/`maxProperties`, plus the annotations `title`, `description`, `format`, and `examples`. This is deliberately not the full JSON Schema draft 2020-12: composition keywords (`allOf`/`anyOf`/`oneOf`/`$ref`) are not supported, `format` is annotation-only (published for SDK generators, never enforced), and unknown keywords fail closed at gateway construction so a typo cannot silently weaken enforcement. A body that is not valid JSON is itself a violation (keyword `json`), so configure schemas on body-carrying routes. Schema rejections are counted per key as `schemaViolations` and logged with outcome `schema_violation`. Routes are deep-cloned at construction: mutating a schema object afterwards changes neither enforcement nor the spec.

The same route table generates the OpenAPI 3.1 document, served at `GET /openapi.json` (no API key; disable with `openApi: { enabled: false }` where the route table itself is sensitive, and set `openApi: { title, version, description }` for the `info` block) or produced in-process via `gateway.openApiDocument()` / the exported `generateOpenApi(routes, info)`. Because gateway routes are prefixes, each route yields two path items — the prefix itself (`/orders`) and its sub-path form (`/orders/{path}`, with a `path` parameter) — carrying the same operations. The `requestBody` schema of every operation is the route's `requestSchema` verbatim, so the published contract is exactly what the gateway enforces: change the schema and spec and validation move together (a test pins this). Gateway error responses are derived from each route's own configuration: `405` appears only with a method allowlist, `422` only with a schema, a parameter contract, or idempotency, `503`/`504` only with resilience (and a timeout). Authentication is declared as the `ApiKeyAuth` security scheme (`x-api-key` header) plus, when any route accepts JWTs, a `BearerAuth` scheme, and when certificate bindings are configured, a `MutualTlsAuth` (`mutualTLS`) scheme; each operation's security requirement follows its route's `auth` mode and `requiredScopes` (an `"either"` route declares both as alternatives). Admin endpoints are operator surface and are not part of the document. A fragment of the document generated for the route above (real output, trimmed):

```json
{
  "post": {
    "operationId": "post_orders",
    "summary": "Create an order",
    "responses": {
      "201": { "description": "Order created." },
      "422": {
        "description": "Request body failed schema validation (SCHEMA_VIOLATION); the upstream is never called.",
        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/GatewaySchemaError" } } }
      }
    },
    "security": [{ "ApiKeyAuth": [] }],
    "requestBody": {
      "required": true,
      "content": {
        "application/json": {
          "schema": {
            "type": "object",
            "required": ["customerId", "total"],
            "additionalProperties": false,
            "properties": {
              "customerId": { "type": "string", "pattern": "^cust_" },
              "total": { "type": "number", "minimum": 0 }
            }
          }
        }
      }
    }
  }
}
```

## Parameter contracts: query and header validation

A route may also declare the query-string and header inputs its contract accepts. The same declaration is enforced on every request and emitted as the operation's `parameters` in the generated OpenAPI document:

```ts
{
  prefix: "/search",
  upstream: "search",
  methods: ["GET"],
  strictQueryParameters: true,
  parameters: [
    { name: "limit", in: "query", description: "Page size.",
      schema: { type: "integer", minimum: 1, maximum: 100, default: 20 } },
    { name: "sort", in: "query", schema: { type: "string", enum: ["newest", "oldest"] } },
    { name: "tag", in: "query", schema: { type: "array", items: { type: "string" }, maxItems: 3 } },
    { name: "x-tenant-region", in: "header", required: true,
      schema: { type: "string", enum: ["eu", "us"] } },
  ],
}
```

- **Strict coercion, then schema validation.** Wire values are strings, so integers must be canonical decimal (`5`, not `05`, `1e3`, or ` 5`), numbers must be JSON-number grammar, booleans are exactly `true`/`false`; the coerced value is then judged against the schema (bounds, enum, pattern, length). Array parameters use the OpenAPI defaults: query arrays repeat the name (`?tag=a&tag=b`), header arrays are comma-joined. A scalar presented twice is a `multipleValues` violation, never silently first-or-last. An absent optional parameter with a `default` fills the default (validated against its own schema at construction); a required parameter may not declare one.
- **Violations are named and consume nothing.** A request outside the contract gets `422 CONTRACT_VIOLATION` with one entry per offending parameter (`path` like `$.query.limit` or `$.header.x-tenant-region`, `keyword`, and the parameter's `name`/`in`), judged after authentication, permission, ban, method, version, and encoding gates and before idempotency replay, the response cache, quota, breaker, and bucket — so a contract violation is never answered from a store and spends no token. With `strictQueryParameters: true`, undeclared query parameters are `unknownParameter` violations instead of being ignored (the usual way a typo'd `?limt=5` silently does nothing). Coerced values reach the upstream handler as `req.parameters = { query: {...}, header: {...} }`, defaults filled.
- **Declarations fail closed.** A parameter schema must declare exactly one scalar type (or an array of scalars with `items`); object/null/union types, duplicate parameters, gateway-owned headers (`x-api-key`, `authorization`, `traceparent`, …), enum values or defaults that violate their own schema, and typo'd keys are construction errors. Header names match case-insensitively; `deprecated: true` publishes in the spec while validation continues.
- **Metering:** per-principal `contractViolations`, log outcome `contract_violation`, and per-route `gateway.contractStats()` / `GET /admin/contracts` (checked/accepted/rejected/violations). The generated document declares each parameter with its schema verbatim (arrays carry `style`/`explode`) and adds the `422` response only on contract routes.

Worked example (as the demo runs it): `GET /search?limit=5&sort=newest` with `x-tenant-region: eu` answers `200` and the handler sees `limit` as the number `5`; `GET /search` with only the region header answers `200` with `limit` defaulted to `20`; `?limit=0`, a missing region header, and an undeclared `?utm_source=ad` under strict mode each answer `422 CONTRACT_VIOLATION` naming the parameter, upstream untouched. Honest boundary: path parameters are not declarable (routes are prefixes; the sub-path forwards verbatim) and neither are cookie parameters; `format` stays annotation-only, as in the body-schema subset.

## Idempotency-Key dedupe: safe POST retries

The gateway's own retries only cover idempotent methods, but clients retry too — and a client that timed out on a `POST /payments/charge` cannot tell whether the charge landed. Routes that opt in with `idempotency` accept an `Idempotency-Key` header that makes that retry safe:

```ts
{ prefix: "/payments", upstream: "pay", methods: ["POST"], idempotency: { ttlMs: 86_400_000 } }
```

- The first request with a key executes; its response (status, headers, body) is stored under the key, scoped per API key + route. The response carries `idempotent-replay: false`.
- A retry with the same key and the same request fingerprint (method + path + exact body bytes, SHA-256) replays the stored response with `idempotent-replay: true` — no upstream call, no rate-limit token, no breaker sample.
- The same key with a *different* fingerprint is `422 IDEMPOTENCY_KEY_REUSED`: the key was recycled for a different operation, and silently replaying the first operation's result would be a lie.
- A duplicate arriving while the first attempt is still executing is `409 IDEMPOTENCY_IN_PROGRESS` with `Retry-After: 1`; the client retries and then replays the completed response.
- Only upstream answers below 500 are stored. A 5xx, timeout, upstream throw, or a gateway-side rejection (schema, rate limit, open circuit, ban) releases the key, so the legitimate retry can still execute — storing a failure would replay the failure forever.
- Entries expire after `ttlMs` (default 24h; at the exact expiry instant the key is already reusable) and the store is bounded by `maxEntries` (default 1000): expired entries are pruned first, then the oldest completed ones evicted; in-flight entries are never evicted. `gateway.idempotencyStats()` and `GET /admin/idempotency` report entries, replays, conflicts, expirations, and evictions.
- Requests without the header are never deduped, and malformed keys (empty, over 255 chars) are `400 INVALID_IDEMPOTENCY_KEY`. Enabled routes declare the header parameter and the 409/422 responses in the generated OpenAPI document.

Retry timeline, as the demo runs it:

```
POST /orders  Idempotency-Key: order-7   -> 200 replay=false   (executed)
   ... client times out, retries ...
POST /orders  Idempotency-Key: order-7   -> 200 replay=true    (stored response, upstream untouched)
POST /orders  Idempotency-Key: order-7, total changed -> 422 IDEMPOTENCY_KEY_REUSED
```

## Upstream resilience: circuit breaker, timeout, retries

Opt-in per route (or gateway-wide via `resilience` in `GatewayOptions`); routes without it keep single-attempt behavior. A route's policy merges over the gateway policy and the defaults (`failureRateThreshold: 0.5`, `minSamples: 10`, `windowMs: 60000`, `cooldownMs: 30000`, `maxRetries: 0`, `retryBaseDelayMs: 100`, `retryMaxDelayMs: 2000`, no timeout unless `timeoutMs` is set):

```ts
{ prefix: "/api", upstream: "api", resilience: { timeoutMs: 2_000, maxRetries: 2 } }
```

**Circuit breaker.** Each resilience-enabled route gets a three-state breaker fed by final upstream outcomes (status ≥ 500, thrown errors, and timeouts are failures; 4xx means the upstream answered and counts as success):

```mermaid
stateDiagram-v2
  closed --> open: failure rate ≥ threshold<br/>over ≥ minSamples in window
  open --> half_open: cooldown elapsed
  half_open --> closed: probe succeeds
  half_open --> open: probe fails (fresh cooldown)
```

While open, requests fast-fail with `503 CIRCUIT_OPEN` and `Retry-After` without touching the upstream; after the cooldown exactly one probe is admitted (concurrent requests still fast-fail), and its outcome closes the breaker or re-opens it. Responses on resilience-enabled routes carry `x-circuit-state` and `x-gateway-attempts`. Worked example (threshold 0.5, minSamples 4): outcomes 500, 500, 200, 500 trip the breaker on the fourth response (which still proxies); the fifth request is a 503 fast-fail; 30 s later a probe goes through, and its success closes the breaker. `npm run demo` prints this sequence.

**Timeout.** `timeoutMs` bounds each attempt. The attempt's `AbortSignal` (exposed as `req.signal`) fires when the timeout wins, so cooperative handlers — e.g. a `fetch` wrapper forwarding the signal — stop consuming the upstream; the client gets `504 UPSTREAM_TIMEOUT`. A late upstream settlement after a timeout is ignored.

**Retries.** Failures (5xx, throw, timeout) are retried up to `maxRetries` extra attempts, but only for idempotent methods (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `TRACE`) — a `POST` is never replayed. The delay before retry *n* is `min(retryMaxDelayMs, retryBaseDelayMs · 2ⁿ + jitter)`. The breaker and abuse heuristics judge the final outcome only, so one request's retries never multiply their samples. Clock, sleep, and jitter randomness are injectable (`now`, `sleep`, `random`), which is how the tests pin exact backoff sequences like `[100, 200]` without waiting.

Breaker state is operator-visible: `gateway.circuitStates()` / `GET /admin/circuits` report state, window samples/failures, failure rate, fast-fail and probe counts per route, and `gateway.resetCircuit(prefix)` forces a breaker closed.

## Upstream pools: load balancing, passive health, slow start

A route may bind a pool of weighted upstream members instead of a single handler. The named `upstream` must still exist (it stays the route's identity in circuit and OpenAPI views); the pool replaces it for proxying:

```ts
{ prefix: "/api", upstream: "api-a",
  pool: {
    members: [{ upstream: "api-a", weight: 3 }, { upstream: "api-b" }],
    strategy: "weighted-round-robin", // or "least-connections"
    failureThreshold: 3,              // consecutive failures to eject
    ejectionCooldownMs: 30_000,       // minimum dwell out of rotation
    slowStartMs: 30_000,              // weight ramp after returning; 0 = full weight
  } }
```

- **Selection.** Weighted round-robin is the smooth (nginx-style) variant: eligible members accrue their effective weight, the highest total wins (ties go to declaration order), and the winner pays back the eligible total — a 3:1 pool splits exactly `a a b a` per cycle instead of bursting. Least-connections picks the member minimizing in-flight / effective weight (ties: heavier member, then declaration order), so double weight carries roughly double concurrency. The serving member is named on every pooled response as `x-upstream-member` and exposed to handlers as `req.upstreamName`.
- **Passive health.** Only real attempt outcomes count: a thrown handler, a timeout, or a status ≥ 500 is a failure; a 4xx means the member answered and counts as success. `failureThreshold` consecutive failures eject the member for `ejectionCooldownMs` (successes reset the count; late outcomes from pre-ejection attempts neither lift nor extend an ejection). After the cooldown the member re-enters under slow start — effective weight ramps linearly from a 1% floor to full over `slowStartMs` — and a failure that reaches the threshold during the ramp re-ejects it for a fresh cooldown.
- **Composition with resilience.** Pool health judges every attempt (a member that just failed accrues toward ejection even when a retry saves the request), while the circuit breaker and abuse heuristics still judge the final outcome only, and the breaker stays per route. Retries exclude members already tried by the request and stop when no untried eligible member remains, returning the last outcome. When every member is ejected the gateway answers `503 UPSTREAM_POOL_EXHAUSTED` with `Retry-After` to the soonest return — named distinctly from the breaker's `CIRCUIT_OPEN`, judged after the breaker and before the token bucket so it consumes no token or quota; cache hits and idempotent replays are still served. Pooled routes document the 503 in the generated OpenAPI.
- **Operators.** `gateway.poolStates()` / `GET /admin/pools` report per-member state (`healthy` / `ejected` / `slow-start`), effective weight, in-flight, consecutive failures, selection/success/failure/ejection counters, and ejection remaining; `gateway.resetPool(prefix)` forces members healthy. Exhaustion rejections meter per principal as `poolExhaustedRejections` and log outcome `upstream_pool_exhausted`. Malformed declarations — empty or duplicate members, non-positive weights, unknown strategy or keys, members naming no handler — fail closed at construction.

Worked example (as the demo runs it): `/pool` binds `pool-a` (weight 2) and `pool-b` (weight 1), so the first three calls land `pool-a, pool-b, pool-a`; when `pool-a` starts answering 500, two consecutive failures eject it and traffic goes to `pool-b` alone; 35 s later (30 s cooldown + 5 s into the 10 s ramp) `pool-a` returns under slow start at effective weight 1 of 2 and takes the next call. Honest boundary: health is passive only — there is no active probing, so a member that fails while receiving no traffic stays in rotation until traffic proves it bad, and recovery is discovered when the cooldown expires and traffic returns. Pool state is in-process; instances do not share it.

## Canary traffic splitting: deterministic cohorts, monotone ramp

A route may declare a canary variant — a challenger upstream, or its own pool — that receives a deterministic cohort of principals while the route's own `upstream`/`pool` serves the stable remainder:

```ts
{ prefix: "/checkout", upstream: "checkout-v1",
  canary: {
    upstream: "checkout-v2",   // or pool: { members: [...] }
    percent: 10,               // 0..100, fractional allowed (0.01 steps)
    fallbackToStable: false,   // default: named 503, never silent
    salt: "checkout-v2",       // optional cohort namespace
  } }
```

- **Deterministic assignment.** A principal's cohort bucket is a pure hash of (salt, route prefix, principal id) — SHA-256, first four bytes big-endian, modulo 10000 — and the principal is canary when `bucket < percent * 100`. The same caller lands on the same variant on every request, across restarts and instances, with no stored state; `cohortBucket(salt, route, principalId)` is exported so operators can predict a caller's side before ramping. The salt defaults to the route prefix; changing it re-rolls the whole cohort as a new experiment namespace. Assignment is decided right after authentication, before idempotency and cache, and both stores partition by variant, so a stored canary answer is never replayed to a stable principal even after a ramp move.
- **Monotone ramp.** Raising the percent only ever adds principals to the canary (the threshold grows over fixed buckets); lowering it removes the highest-bucket principals first, which is the deterministic rollback order. The percent moves at runtime via `gateway.setCanaryPercent(prefix, percent)` or `POST /admin/canary` (`{ route, percent }`), and an out-of-range or non-finite value fails closed with the running percent untouched.
- **Per-variant metering.** Requests and errors (final outcome timeout / throw / status ≥ 500) count separately for stable and canary, with the error rate derived in `gateway.canaryStates()` / `GET /admin/canary`; the serving variant is named on every canary-route response as `x-variant`, usage counters add `canaryRequests`/`canaryFallbacks` per principal, and usage-log entries carry the `variant`.
- **Composition with pool ejection.** When the canary is a pool and every member is ejected, canary-assigned traffic answers `503 CANARY_POOL_EXHAUSTED` — it is never silently served by stable, because that would corrupt the experiment's error comparison. Only an explicit `fallbackToStable: true` reroutes those requests at admission; each reroute is counted and marked `x-canary-fallback: true`. Stable and canary pools eject independently, retries stay inside the serving variant's pool, and the circuit breaker remains per route. The generated OpenAPI documents the canary 503 when no fallback is declared. Malformed declarations — both or neither of `upstream`/`pool`, percent outside 0..100, unknown upstream or option, canary naming the stable upstream itself — fail closed at construction.

Worked example (as the demo runs it): `/checkout` serves `checkout-v1` stable with `checkout-v2` canary at 0%, so both demo keys answer `variant=stable`; an admin ramp to 100% moves every principal, and the same keys answer `variant=canary`, with `canaryStates()` reporting 2 stable and 2 canary requests. Honest boundary: the split is in-process configuration with no automatic rollback judgment — per-variant error rates are reported for a human or an external controller to act on, and the gateway never moves the percent by itself. Hashing gives a statistically uniform split over many principals, not an exact percentage for a handful of callers.

## CIDR allow/deny access control

A route, the whole gateway, or both may declare a network policy over IPv4 and IPv6 CIDR ranges (a bare address is a host route, host bits are masked off, and IPv4-mapped IPv6 peers match IPv4 ranges and vice versa):

```ts
const gateway = new ApiGateway({
  ipAccess: { deny: ["198.51.100.0/24"] },          // gateway-wide
  routes: [
    { prefix: "/internal", upstream: "internal",
      ipAccess: { allow: ["203.0.113.0/24", "2001:db8:1::/48"],
                  deny: ["203.0.113.66/32"],
                  trustedProxies: ["10.0.0.0/8"] } },
    { prefix: "/public", upstream: "public",
      ipAccess: { enabled: false } },               // opt out of the gateway-wide policy
  ],
  upstreams: { internal, public },
});
```

- **Judged before authentication.** The network gate runs right after route matching, before CORS preflights and credential checks, so a caller outside the policy learns nothing about origins, keys, or scopes. Denials answer `403 IP_NOT_ALLOWED` with a named `reason` (`denylist`, `not-in-allowlist`, `missing-client-ip`, `invalid-client-ip`, `invalid-forwarded-for`); the configured ranges are never echoed back, and the denial is metered unattributed even when a key was presented, so probing with someone else's key charges them nothing. A missing or unparseable peer address on a policy route fails closed.
- **Deny wins, allowlists are closed.** An address matching both lists is denied. A non-empty `allow` admits only matching clients; with no `allow`, every address not denied passes. Merge rule: a route `allow` replaces the gateway-wide `allow` wholesale, `deny` accumulates across both levels (a route can never escape a gateway-wide deny), `trustedProxies` is route-or-gateway, and `{ enabled: false }` opts a route out entirely.
- **Forwarded addresses are distrusted by default.** `X-Forwarded-For` is ignored unless the transport peer itself matches `trustedProxies` — an untrusted caller naming an allowed address is the classic spoof, and the header is ignored whole. Behind a trusted proxy, the chain `[...forwarded, peer]` is walked right to left past trusted hops and the first untrusted address is the client; entries left of it are never believed, and a malformed forwarded entry from a trusted peer fails closed instead of being skipped. The peer address comes from the transport (`GatewayRequest.clientIp`; the `node:http` adapter fills it from the socket), and the resolved client address is exposed to upstreams as `req.clientIp` on policy routes.
- **Operator surface.** `gateway.ipAccessStats()` / `GET /admin/ip-access` report per-route ranges and counters (checked, allowed, denied by reason, forwarded resolved vs ignored). The generated OpenAPI documents the `403 IP_NOT_ALLOWED` on policy routes without publishing the ranges. Malformed declarations — unknown keys, empty lists, bad addresses, out-of-range prefix lengths, leading-zero octets, zone ids, oversized lists — fail closed at construction.

Worked example (as the demo runs it): `/internal` allows `203.0.113.0/24` behind trusted proxies `10.0.0.0/8`, so a direct caller at `203.0.113.7` passes, a caller at `198.51.100.9` is denied `not-in-allowlist` even with a valid key, that same caller spoofing `X-Forwarded-For: 203.0.113.7` is still denied (forwarded ignored), and a request arriving via proxy `10.0.0.2` with `X-Forwarded-For: 203.0.113.7` passes with the forwarded address resolved as the client. Honest boundary: the gateway judges the peer address the transport supplies, it does not prove it — behind a proxy the policy is only as sound as the `trustedProxies` declaration, the RFC 7239 `Forwarded` header is not read, and admin/OpenAPI endpoints are operator surface that is not network-gated (the admin key still applies).

## Usage metering

Per-principal counters track every attributed decision — `totalRequests`, `proxied`, `rateLimited`, `forbidden`, `bannedRejections`, `upstreamErrors`, plus the resilience counters `circuitOpenRejections`, `upstreamRetries`, `upstreamTimeouts`, the contract counters `schemaViolations` and `contractViolations`, the quota counter `quotaRejections`, the JWT scope counter `scopeRejections`, and the lifecycle counters `deprecatedCalls` and `sunsetRejections`, the cache counters `cacheHits`, `cacheMisses`, and `cacheNotModified`, the pool counter `poolExhaustedRejections`, the fair-queue counter `queueFullRejections`, and the canary counters `canaryRequests` and `canaryFallbacks` (each counter set also carries the principal's `tenantId` and `authType`; JWT principals appear as `jwt:<sub>` on first verified token) — and each decision appends one JSONL entry (`ts`, `keyId`, `tenantId`, `authType`, `method`, `path`, `route`, `status`, `outcome`). Unauthenticated rejections are logged with `keyId: null` and attributed to nobody.

```bash
curl -H "x-admin-key: $GATEWAY_ADMIN_KEY" http://localhost:8787/admin/usage
curl -H "x-admin-key: $GATEWAY_ADMIN_KEY" http://localhost:8787/admin/usage/key_abc123
```

## Abuse detection and bans

Two heuristics watch each key over a sliding window:

| Heuristic | Trigger | Reason code |
| --- | --- | --- |
| Burst rate | authorized attempts in the window exceed `burstLimit` | `BURST` |
| Upstream error rate | upstream 5xx/throw ratio ≥ `errorRateThreshold` over ≥ `errorMinSamples` proxied requests | `UPSTREAM_ERROR_RATE` |

A trigger bans the key for `banDurationMs`: requests get `403 KEY_BANNED` with the ban detail and `Retry-After`. Bans are key-wide, never extend (attempts made while banned don't push the expiry out), and expire on their own — expiry also clears the key's abuse windows so stale events can't immediately re-ban it. Admins can list and lift bans early:

```bash
curl -H "x-admin-key: $GATEWAY_ADMIN_KEY" http://localhost:8787/admin/bans
curl -X DELETE -H "x-admin-key: $GATEWAY_ADMIN_KEY" http://localhost:8787/admin/bans/key_abc123
```

## Admin endpoints

Enabled only when `adminKey` is configured (otherwise `/admin/*` is `404 ADMIN_DISABLED`), and guarded by a separate `x-admin-key` header compared the same hashed, constant-time way. Admin traffic is excluded from usage metering.

| Endpoint | Effect |
| --- | --- |
| `POST /admin/keys` | Create a key (`{ label?, allowedPrefixes, apiKey?, tenantId? }`); returns the plaintext once |
| `GET /admin/keys` | List key metadata (never plaintext or hashes) |
| `DELETE /admin/keys/:id` | Revoke a credential (immediate; rotation siblings unaffected) |
| `POST /admin/keys/:id/rotate` | Rotate a key (`{ graceMs?, apiKey? }`); returns the successor plaintext once |
| `GET /admin/keys/hygiene?staleAfterMs=` | Key-hygiene snapshot: status, last use, idle time, stale flags |
| `GET /admin/usage` / `GET /admin/usage/:keyId` | Per-key counters |
| `GET /admin/bans` / `DELETE /admin/bans/:keyId` | List active bans / lift one |
| `GET /admin/circuits` | Circuit-breaker state per resilience-enabled route |
| `GET /admin/pools` | Pool member health per pooled route (state, effective weight, in-flight, ejections) |
| `GET /admin/canary` | Canary split state per canary route (percent, per-variant requests/errors/error rate, fallbacks) |
| `POST /admin/canary` | Ramp a canary route (`{ route, percent }`); out-of-range percent fails closed |
| `GET /admin/idempotency` | Idempotency-store counters (entries, replays, conflicts, evictions) |
| `GET /admin/tenants` / `GET /admin/tenants/:id` | Per-tenant quota usage with per-key detail |
| `GET /admin/versions` | Version lifecycle state per versioned route (current / deprecated / sunset) |
| `GET /admin/cors` | CORS counters per policy route (preflights, origin verdicts) |
| `GET /admin/cache` | Cache counters per policy route (hits, misses, 304s, named skips) |
| `GET /admin/tracing` | Trace-context counters (propagated / generated / invalid-downgraded) |
| `GET /admin/compression` | Compression counters per policy route (compressed / identity / 406, bytes, named skips) |
| `GET /admin/ip-access` | CIDR policy ranges and counters per policy route (checked / allowed / denied by reason, forwarded resolved vs ignored) |
| `GET /admin/fair-queue` | Fair-queue caps and per-tenant wait/throughput statistics with starvation flags |
| `GET /admin/mtls` | mTLS counters (bindings, revocation snapshot age, authenticated, rejections by code, expiry warnings, mixed-method rejections) |
| `GET /admin/oauth-introspection` | Introspection counters (authenticated, endpoint calls, cache hits/misses/coalesced, evictions, rejections by code) |
| `GET /admin/graphql` | GraphQL guard counters per route (checked, admitted, rejected by code, admitted complexity) |

Errors everywhere carry a named code in `error.code`: `UNAUTHORIZED`, `KEY_REVOKED`, `KEY_ROTATED_OUT`, `JWT_MISSING_TOKEN`, `JWT_MALFORMED`, `JWT_ALG_NOT_ALLOWED`, `JWT_UNKNOWN_KID`, `JWT_BAD_SIGNATURE`, `JWT_EXPIRED`, `JWT_NOT_YET_VALID`, `JWT_ISSUER_MISMATCH`, `JWT_AUDIENCE_MISMATCH`, `JWT_MISSING_SUBJECT`, `JWT_UNKNOWN_TENANT`, `INSUFFICIENT_SCOPE`, `FORBIDDEN_ROUTE`, `KEY_BANNED`, `RATE_LIMITED`, `QUOTA_EXCEEDED`, `CIRCUIT_OPEN`, `UPSTREAM_POOL_EXHAUSTED`, `CANARY_POOL_EXHAUSTED`, `NO_ROUTE`, `METHOD_NOT_ALLOWED`, `SCHEMA_VIOLATION`, `IDEMPOTENCY_KEY_REUSED`, `IDEMPOTENCY_IN_PROGRESS`, `INVALID_IDEMPOTENCY_KEY`, `UPSTREAM_ERROR`, `UPSTREAM_TIMEOUT`, `INVALID_JSON`, `VALIDATION`, `KEY_EXISTS`, `NOT_FOUND`, `ADMIN_DISABLED`, `VERSION_SUNSET`, `CORS_ORIGIN_NOT_ALLOWED`, `CORS_METHOD_NOT_ALLOWED`, `CORS_HEADERS_NOT_ALLOWED`, `ENCODING_NOT_ACCEPTABLE`, `IP_NOT_ALLOWED`, `TENANT_QUEUE_FULL`, `CERT_MISSING`, `CERT_MALFORMED`, `CERT_UNTRUSTED_ISSUER`, `CERT_REVOKED`, `CERT_REVOCATION_STALE`, `CERT_NOT_YET_VALID`, `CERT_EXPIRED`, `CERT_UNBOUND`, `AUTH_METHOD_MIXED`, `OAUTH_MISSING_TOKEN`, `TOKEN_INACTIVE`, `TOKEN_EXPIRED`, `TOKEN_NOT_YET_VALID`, `TOKEN_ISSUER_MISMATCH`, `TOKEN_AUDIENCE_MISMATCH`, `OAUTH_MISSING_SUBJECT`, `OAUTH_UNKNOWN_TENANT`, `INTROSPECTION_MALFORMED`, `INTROSPECTION_UNAVAILABLE`. An upstream that throws becomes `502 UPSTREAM_ERROR` without leaking the internal error detail; a timed-out attempt becomes `504 UPSTREAM_TIMEOUT`.

## Trace-context propagation

Every request carries a W3C trace context through the gateway hop, on by default (`tracing: { enabled: false }` restores the exact pre-tracing behavior):

- **Valid inbound `traceparent` propagates.** The header is validated strictly (version, 32-hex non-zero trace id, 16-hex non-zero parent id, 2-hex flags; uppercase hex and version `ff` are malformed). The upstream receives `traceparent` with the same trace id, a fresh child span id minted by the gateway, and the caller's sampled flag preserved; `tracestate` is forwarded untouched. The response echoes the same child context, and upstream handlers also see `req.traceId` / `req.spanId` / `req.traceSampled`.
- **Absent or malformed headers start a fresh trace.** A malformed header never rejects the request — it is downgraded to a new trace and counted (`invalidDowngraded`), because a broken tracing header must not become an availability problem. Gateway-started traces are sampled unless `tracing: { defaultSampled: false }`.
- **The trace id lands where operators look.** Every usage-log entry carries `traceId` (so the JSONL log joins with upstream logs), and gateway error bodies carry `error.traceId` for callers to quote in bug reports (`tracing: { includeTraceIdInErrors: false }` turns that off). Counters are exposed via `gateway.tracingStats()` / `GET /admin/tracing`: propagated, generated, invalid-downgraded.

Worked example (as the demo runs it): `GET /api/ping` with `traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01` reaches the upstream as `00-4bf92f3577b34da6a3ce929d0e0e4736-<gateway-span>-01` and answers with that same value; a `traceparent: not-a-traceparent` call still returns `200`, under a fresh trace id. Honest boundary: this is context propagation only — the gateway creates no span records, collects no timings, and exports nothing to a tracing backend; it is not an OpenTelemetry SDK.

## Honest boundaries

- **Single-process, in-memory state.** Keys, buckets, bans, usage, tenant quota counters, circuit breakers, the idempotency store, and the response cache live in the gateway process; a restart loses them, and multiple gateway instances do not share rate-limit, quota, ban, breaker, or dedupe state (a multi-instance quota needs shared storage with the same epoch-aligned window arithmetic, or each instance enforces the full limit independently) — there is no distributed consistency story. Breaker windows are per-process observations, so N instances each need their own failure samples before tripping, an idempotency key is only deduped within the instance that stored it (a multi-instance deployment needs shared storage, e.g. Redis `SET NX` with the same fingerprint rules), and cached responses are per-instance with TTL-only invalidation (no purge, no cross-instance coherence).
- **Idempotency covers the gateway hop, not the upstream's own side effects.** Dedupe prevents the gateway from forwarding the same operation twice; if the first attempt executed upstream but the gateway crashed before storing the response, a retry can still double-execute. Exactly-once end to end requires the upstream to honor the key too — the gateway forwards headers unchanged, so it can.
- **Canary assignment is hashing, not traffic shaping.** The cohort share tracks the percent statistically over many principals (0.01 granularity), not exactly per request; the percent is in-process state each instance ramps independently, and there is no automatic rollback — error rates are reported, never acted on by the gateway.
- **Pool health is passive.** There is no active probing: a member that fails while idle stays in rotation until traffic proves it bad, ejection is a minimum dwell (late successes do not lift it early), and slow start is time-based, not success-based. Members are injected handlers like every upstream here, so least-connections counts gateway attempts, not real sockets.
- **Retries assume idempotency is honest.** The gateway retries only methods that are idempotent by HTTP semantics; an upstream whose `PUT` or `DELETE` is not actually idempotent can still be replayed. Retries also do not re-check bans or rate limits between attempts.
- **Upstreams are injected handlers**, not real network proxies. The core is transport-agnostic by design (the `node:http` adapter is ~40 lines); wiring real HTTP upstreams means writing a handler that forwards with `fetch`.
- **Demo-grade auth shape.** Hashed keys, constant-time comparison, and JWT signature/claim verification are real, but there is no TLS. API-key rotation, revocation, and hygiene reporting are real but in-process: no persistence, no secret-distribution channel, and no cross-instance revocation propagation. The JWKS document is injected at construction: there is no OIDC discovery, no remote JWKS fetching or refresh, and no token revocation list, so JWT signing-key rotation means rebuilding the gateway with the new document and a leaked token is trusted until it expires (which is why `exp` is required by default). See [SECURITY.md](SECURITY.md).
- **CORS is a browser-enforced read barrier, not authorization.** It decides which web pages may read responses; it does not stop curl, server-side callers, or a page from sending requests, which is why a disallowed-origin actual request is processed without an allow-origin header rather than rejected. Authentication and route permission remain the actual access control, and a credentialed policy is only as safe as the origins listed — a subdomain wildcard trusts every single-label subdomain, including any future takeover-prone one.
- **Deprecation governance is a gateway surface, not a migration.** Headers, per-caller counting, and the post-sunset `410` are enforced exactly as declared, but clients that ignore `Deprecation`/`Sunset`/`Link` still break at the sunset instant; the counters exist so operators can find those callers before the deadline, not after.
- **Burst counting is per authorized attempt**, including rate-limited ones — that is deliberate, so a key hammering past its bucket still trips the burst heuristic. Schema rejections are the one exception: they are decided before the burst step, so malformed-body spam is cheap to reject but does not feed the burst heuristic.
- **Fair queuing is per-instance.** The WFQ scheduler, its queues, and its virtual time live in the gateway process; N instances each admit up to `maxConcurrent` and fairness holds within each instance, not across the fleet. Weights shape admission shares only while tenants contend for slots — an unsaturated gateway admits everyone immediately whatever the weights.
- **Network policy judges supplied addresses, it does not prove them.** CIDR allow/deny is only as sound as the transport peer address and the `trustedProxies` declaration: a caller who can reach the gateway directly while spoofing a trusted peer at the network layer is outside the model, only `X-Forwarded-For` is read (not RFC 7239 `Forwarded`), and admin/OpenAPI endpoints are not network-gated.
- **Introspection answers are only as trustworthy as the injected transport.** The gateway judges the returned JSON strictly and fails closed, but it cannot verify the endpoint is the real issuer, that client auth was presented, or that the answer was not replayed; positive-answer caching trades a bounded revocation latency (the smaller of `cacheTtlMs` and time-to-`exp`) for endpoint load, and each instance caches independently.
- **mTLS identity is terminator-supplied metadata.** The gateway does not parse X.509, build chains, or check proof of possession; it authorizes on the `clientCertificate` metadata the adapter supplies. If an adapter fills that field from client-controlled headers, or the terminator does not actually verify the handshake, certificate identity is spoofable — the same trust shape as `clientIp`, with the same adapter discipline required. SAN bindings trust re-issuance by that name; fingerprint bindings pin one exact certificate.
- **The schema subset is not full JSON Schema, and the spec endpoint is public by default.** Composition keywords and `$ref` are unsupported and fail closed at construction; `format` is never enforced. `GET /openapi.json` needs no key and discloses the route table and request contracts — disable it (`openApi: { enabled: false }`) for private deployments. The generated document describes gateway behavior and declared upstream responses; it cannot verify that an upstream actually honors its declared `201`.

## License

MIT
