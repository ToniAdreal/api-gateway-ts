# Changelog

## 0.5.0

- Multi-tenant usage quotas: `GatewayOptions.tenants` declares tenants with an optional per-window admitted-request quota (`limit`, epoch-aligned `windowMs`, `overage: "hard" | "soft"`); keys bind via `tenantId` at creation (`addKey` / `createKey` / `POST /admin/keys`) and unassigned keys land in the unlimited `default` tenant (configurable with its own quota). Unknown tenants, duplicate ids, and malformed quota config fail closed at construction/creation.
- The quota check runs before the circuit breaker and token bucket: hard over-quota requests get `429 QUOTA_EXCEEDED` (distinct from `RATE_LIMITED`) with `Retry-After` to the window reset and never reach the upstream; soft overage is admitted and marked `x-quota-exceeded: true`. Only requests admitted toward an upstream count — schema violations, circuit-open fast-fails, rate-limited attempts, and idempotent replays consume nothing; admitted 5xx counts. Admission counting is synchronous, so concurrent calls cannot both slip past a hard limit.
- Quota-bearing responses carry `x-quota-limit` / `x-quota-remaining` / `x-quota-reset` (epoch seconds) / `x-quota-tenant`; `UpstreamRequest` gains `tenantId`. Metering gains per-key `quotaRejections` and `tenantId` on usage counters and JSONL entries (outcome `quota_exceeded`). Operator views via `gateway.tenantQuota()` / `tenantUsage()` / `tenantUsageFor()` and `GET /admin/tenants[/:id]` with per-key current-window detail. The generated OpenAPI `429` description now names both rate-limit and quota codes. New exports: `TenantQuotaTracker`, `resolveTenants`, `quotaHeaders`, `DEFAULT_TENANT_ID`, `QuotaConfigError`, and the tenant/quota types.
- 15 new tests (106 total); demo extended with an acme tenant quota walkthrough (admit to the limit, hard rejection, window roll at the reset instant).

## 0.4.0

- Idempotency-Key dedupe (opt-in per route or gateway-wide): `RouteConfig.idempotency` / `GatewayOptions.idempotency` with `ttlMs` (default 24h) and `maxEntries` (default 1000). The first request with a key executes and stores its response; a same-key/same-fingerprint retry (method + path + body SHA-256) replays it with `idempotent-replay: true` without an upstream call or a rate-limit token; same key with a different fingerprint is `422 IDEMPOTENCY_KEY_REUSED`; a duplicate mid-execution is `409 IDEMPOTENCY_IN_PROGRESS`. Only upstream answers below 500 are stored — 5xx/timeout/throw and gateway-side rejections release the key for a legitimate retry. Entries are scoped per API key + route, expire at the exact TTL instant, and the bounded store prunes expired entries before evicting the oldest completed ones (in-flight entries are never evicted).
- Metering gains `idempotentReplays` and `idempotencyConflicts`; dedupe decisions log outcomes `idempotent_replay` / `idempotency_conflict` / `idempotency_in_progress` / `idempotency_invalid_key`. Store counters via `gateway.idempotencyStats()` and `GET /admin/idempotency`. Enabled routes declare the `Idempotency-Key` header parameter and 409/422 responses in the generated OpenAPI document. New exports: `IdempotencyStore`, `requestFingerprint`, `DEFAULT_IDEMPOTENCY`, and the idempotency types.
- 19 new tests (91 total); demo extended with a keyed `/orders` retry timeline (execute → replay → key-reuse rejection).

## 0.3.0

- Per-route request contracts: `RouteConfig.requestSchema` (a fail-closed JSON Schema subset — types, enum, properties/required/additionalProperties, items, numeric and length bounds, pattern) is validated before forwarding. Violations return `422 SCHEMA_VIOLATION` with per-field `{path, keyword, message}` entries and never reach the upstream, the breaker, or the token bucket; non-JSON bodies are violations too. Unknown schema keywords and malformed bounds are construction-time `GatewayConfigError`s.
- OpenAPI 3.1 generation from the same route table: `generateOpenApi(routes, info)` / `gateway.openApiDocument()` / `GET /openapi.json` (disable with `openApi: { enabled: false }`). Each prefix route yields prefix and `{path}` path items; the `requestBody` schema is the enforced `requestSchema` verbatim, and gateway error responses (405/422/503/504) are derived from route configuration. `ApiKeyAuth` (`x-api-key`) is declared as the security scheme.
- Routes are deep-cloned at construction, so mutating a schema afterwards changes neither enforcement nor the generated spec.
- Metering gains `schemaViolations`; schema rejections log outcome `schema_violation`, spec fetches log `openapi`.
- 22 new tests (72 total); demo extended with a schema-guarded `/orders` route and the generated spec.

## 0.2.0

- Upstream resilience (opt-in per route or gateway-wide): per-route circuit breaker (failure-rate window opens it, cooldown admits a single half-open probe, probe outcome closes or re-opens), per-attempt timeouts that abort the upstream's `AbortSignal` and return `504 UPSTREAM_TIMEOUT`, and bounded exponential-backoff retries for idempotent methods only.
- Open breakers fast-fail with `503 CIRCUIT_OPEN` + `Retry-After` before the token bucket, so fast-fails never consume client tokens; resilience responses carry `x-circuit-state` and `x-gateway-attempts`.
- Metering gains `circuitOpenRejections`, `upstreamRetries`, and `upstreamTimeouts`; breaker state is exposed via `gateway.circuitStates()`, `gateway.resetCircuit()`, and `GET /admin/circuits`.
- `UpstreamRequest` now carries a per-attempt `signal: AbortSignal`; `sleep` and `random` are injectable alongside `now` for deterministic timeout/backoff tests.
- 21 new tests (50 total); demo extended with the breaker lifecycle and a retried request.

## 0.1.0

- Initial release: route-table reverse-proxy core with longest-prefix matching and per-route method allowlists.
- API-key auth with SHA-256 hashed storage, constant-time comparison, and per-key route permissions.
- Token-bucket rate limiting per key+route with fake-clock-testable refill math and `Retry-After` on 429.
- Usage metering: per-key counters plus a JSONL usage log, queryable through admin endpoints.
- Abuse detection: burst-rate and upstream-error-rate heuristics trigger temporary key bans with reason codes and automatic unban.
- Admin endpoints (separate admin key): create/revoke keys, query usage, list and lift bans.
- Node `http` server adapter, scripted demo (`npm run demo`), and 29 tests.
