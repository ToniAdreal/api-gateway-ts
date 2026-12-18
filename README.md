# api-gateway-ts

A zero-runtime-dependency API gateway in TypeScript (Node ≥ 20): a route-table reverse-proxy core with hashed API-key auth, per-key+route token-bucket rate limiting, usage metering with a JSONL log, and abuse detection that temporarily bans misbehaving keys.

Built to be read as much as run: the gateway core is one file with every decision path pinned by tests (29 tests, all passing), the clock is injectable so rate-limit and ban math are tested by advancing fake time, and the HTTP layer is a thin `node:http` adapter over the same core.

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
  B --> R{Token bucket<br/>per key + route}
  R --> U[Upstream handler]
  G --> M[(Usage counters<br/>+ JSONL log)]
  AD[Admin] -->|"x-admin-key"| G
```

Every request walks the same decision chain, in this order: **authenticate → ban check → route match → method allowlist → route permission → burst heuristic → token bucket → upstream**. Each step either rejects with a named error code or passes the request along, and every decision is written to the usage log.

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

## Usage metering

Per-key counters track every attributed decision — `totalRequests`, `proxied`, `rateLimited`, `forbidden`, `bannedRejections`, `upstreamErrors` — and each decision appends one JSONL entry (`ts`, `keyId`, `method`, `path`, `route`, `status`, `outcome`). Unauthenticated rejections are logged with `keyId: null` and attributed to nobody.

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

Errors everywhere carry a named code in `error.code`: `UNAUTHORIZED`, `FORBIDDEN_ROUTE`, `KEY_BANNED`, `RATE_LIMITED`, `NO_ROUTE`, `METHOD_NOT_ALLOWED`, `UPSTREAM_ERROR`, `INVALID_JSON`, `VALIDATION`, `KEY_EXISTS`, `NOT_FOUND`, `ADMIN_DISABLED`. An upstream that throws becomes `502 UPSTREAM_ERROR` without leaking the internal error detail.

## Honest boundaries

- **Single-process, in-memory state.** Keys, buckets, bans, and usage live in the gateway process; a restart loses them, and multiple gateway instances do not share rate-limit or ban state — there is no distributed consistency story.
- **Upstreams are injected handlers**, not real network proxies. The core is transport-agnostic by design (the `node:http` adapter is ~40 lines); wiring real HTTP upstreams means writing a handler that forwards with `fetch`.
- **Demo-grade auth shape.** Hashed keys and constant-time comparison are real, but there is no TLS, no key-rotation workflow, and no per-key scoping beyond route prefixes. See [SECURITY.md](SECURITY.md).
- **Burst counting is per authorized attempt**, including rate-limited ones — that is deliberate, so a key hammering past its bucket still trips the burst heuristic.

## License

MIT
