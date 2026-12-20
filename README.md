# api-gateway-ts

A zero-runtime-dependency API gateway in TypeScript (Node ≥ 20): a route-table reverse-proxy core with hashed API-key auth, per-key+route token-bucket rate limiting, usage metering with a JSONL log, abuse detection that temporarily bans misbehaving keys, and opt-in per-route upstream resilience (circuit breaker, timeouts, bounded retries).

Built to be read as much as run: every decision path is pinned by tests (50 tests, all passing), the clock, sleep, and jitter randomness are injectable so rate-limit, ban, breaker, and backoff math are all tested deterministically, and the HTTP layer is a thin `node:http` adapter over the same core.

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
  C[Client] -->|"x-api-key"| G[ApiGateway.handle]
  G --> A{Auth: hashed key<br/>+ route permission}
  A --> B{Ban check}
  B --> CB{Circuit breaker<br/>per route}
  CB --> R{Token bucket<br/>per key + route}
  R --> U[Upstream handler<br/>timeout + retries]
  G --> M[(Usage counters<br/>+ JSONL log)]
  AD[Admin] -->|"x-admin-key"| G
```

Every request walks the same decision chain, in this order: **authenticate → ban check → route match → method allowlist → route permission → burst heuristic → circuit breaker → token bucket → upstream (with timeout/retries)**. Each step either rejects with a named error code or passes the request along, and every decision is written to the usage log. The breaker sits before the token bucket so fast-fails never consume a client's tokens.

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

## API-key auth

Keys are stored only as SHA-256 hashes and compared in constant time (`timingSafeEqual` over digests). Each key is bound to the route prefixes it may call (`"*"` for all). Missing, unknown, and revoked keys are indistinguishable: all get `401 UNAUTHORIZED`, and the upstream is never called. A valid key on a route it is not permitted for gets `403 FORBIDDEN_ROUTE`.

```ts
const { apiKey } = gateway.createKey({ label: "ci", allowedPrefixes: ["/api"] });
// apiKey is shown exactly once; only its hash is kept.
```

```bash
curl -H "x-api-key: gwk_..." http://localhost:8787/api/users
```

## Rate limiting

A token bucket per (key, route) pair: `capacity` is the burst size, `refillPerSecond` accrues continuously (fractional tokens count, so the math is exact under a fake clock). Over-limit requests get `429 RATE_LIMITED` with a `Retry-After` header in whole seconds; every routed response carries `X-RateLimit-Limit` and `X-RateLimit-Remaining`. Buckets are fully isolated: one key exhausting `/api` does not touch another key, or the same key on `/billing`.

Worked example (capacity 3, refill 1/s): three requests pass, the fourth is `429` with `Retry-After: 1`; after 500 ms the bucket holds half a token and still rejects; at 1000 ms a full token has accrued and the next request passes. `npm run demo` prints exactly this sequence.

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

## Usage metering

Per-key counters track every attributed decision — `totalRequests`, `proxied`, `rateLimited`, `forbidden`, `bannedRejections`, `upstreamErrors`, plus the resilience counters `circuitOpenRejections`, `upstreamRetries`, `upstreamTimeouts` — and each decision appends one JSONL entry (`ts`, `keyId`, `method`, `path`, `route`, `status`, `outcome`). Unauthenticated rejections are logged with `keyId: null` and attributed to nobody.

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
| `POST /admin/keys` | Create a key (`{ label?, allowedPrefixes, apiKey? }`); returns the plaintext once |
| `GET /admin/keys` | List key metadata (never plaintext or hashes) |
| `DELETE /admin/keys/:id` | Revoke a key |
| `GET /admin/usage` / `GET /admin/usage/:keyId` | Per-key counters |
| `GET /admin/bans` / `DELETE /admin/bans/:keyId` | List active bans / lift one |
| `GET /admin/circuits` | Circuit-breaker state per resilience-enabled route |

Errors everywhere carry a named code in `error.code`: `UNAUTHORIZED`, `FORBIDDEN_ROUTE`, `KEY_BANNED`, `RATE_LIMITED`, `CIRCUIT_OPEN`, `NO_ROUTE`, `METHOD_NOT_ALLOWED`, `UPSTREAM_ERROR`, `UPSTREAM_TIMEOUT`, `INVALID_JSON`, `VALIDATION`, `KEY_EXISTS`, `NOT_FOUND`, `ADMIN_DISABLED`. An upstream that throws becomes `502 UPSTREAM_ERROR` without leaking the internal error detail; a timed-out attempt becomes `504 UPSTREAM_TIMEOUT`.

## Honest boundaries

- **Single-process, in-memory state.** Keys, buckets, bans, usage, and circuit breakers live in the gateway process; a restart loses them, and multiple gateway instances do not share rate-limit, ban, or breaker state — there is no distributed consistency story. Breaker windows are per-process observations, so N instances each need their own failure samples before tripping.
- **Retries assume idempotency is honest.** The gateway retries only methods that are idempotent by HTTP semantics; an upstream whose `PUT` or `DELETE` is not actually idempotent can still be replayed. Retries also do not re-check bans or rate limits between attempts.
- **Upstreams are injected handlers**, not real network proxies. The core is transport-agnostic by design (the `node:http` adapter is ~40 lines); wiring real HTTP upstreams means writing a handler that forwards with `fetch`.
- **Demo-grade auth shape.** Hashed keys and constant-time comparison are real, but there is no TLS, no key-rotation workflow, and no per-key scoping beyond route prefixes. See [SECURITY.md](SECURITY.md).
- **Burst counting is per authorized attempt**, including rate-limited ones — that is deliberate, so a key hammering past its bucket still trips the burst heuristic.

## License

MIT
