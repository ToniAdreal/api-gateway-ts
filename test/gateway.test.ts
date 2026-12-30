import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  GatewayConfigError,
  type GatewayOptions,
  type GatewayResponse,
  type UpstreamHandler,
  type UpstreamRequest,
} from "../src/gateway.js";

class FakeClock {
  t = 1_700_000_000_000;
  now = (): number => this.t;
  advance(ms: number): void {
    this.t += ms;
  }
}

interface Stub {
  handler: UpstreamHandler;
  calls: UpstreamRequest[];
  setStatus: (status: number) => void;
  setSequence: (statuses: number[]) => void;
}

function makeStub(): Stub {
  const calls: UpstreamRequest[] = [];
  let fixed = 200;
  let sequence: number[] | undefined;
  return {
    calls,
    setStatus(status: number) {
      fixed = status;
      sequence = undefined;
    },
    setSequence(statuses: number[]) {
      sequence = [...statuses];
    },
    handler: (req) => {
      calls.push(req);
      const status = sequence !== undefined ? (sequence.shift() ?? fixed) : fixed;
      return {
        status,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ upstreamPath: req.upstreamPath }),
      };
    },
  };
}

function makeGateway(clock: FakeClock, overrides: Partial<GatewayOptions> = {}) {
  const api = makeStub();
  const billing = makeStub();
  const gateway = new ApiGateway({
    routes: [
      { prefix: "/api", upstream: "api", rateLimit: { capacity: 3, refillPerSecond: 1 } },
      { prefix: "/billing", upstream: "billing" },
    ],
    upstreams: { api: api.handler, billing: billing.handler },
    adminKey: "test-admin-key",
    abuse: { windowMs: 10_000, burstLimit: 100, banDurationMs: 30_000 },
    now: clock.now,
    ...overrides,
  });
  return { gateway, api, billing };
}

function errorCode(res: GatewayResponse): string {
  return (JSON.parse(res.body as string) as { error: { code: string } }).error.code;
}

const KEY_A = "test-key-a-0001";
const KEY_B = "test-key-b-0002";

// --------------------------------------------------------------- auth

test("missing API key is 401 and never reaches the upstream", async () => {
  const clock = new FakeClock();
  const { gateway, api } = makeGateway(clock);
  const res = await gateway.handle({ method: "GET", path: "/api/users" });
  assert.equal(res.status, 401);
  assert.equal(errorCode(res), "UNAUTHORIZED");
  assert.equal(api.calls.length, 0);
});

test("wrong API key is 401", async () => {
  const clock = new FakeClock();
  const { gateway, api } = makeGateway(clock);
  gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["/api"] });
  const res = await gateway.handle({
    method: "GET",
    path: "/api/users",
    headers: { "x-api-key": "test-key-wrong-9999" },
  });
  assert.equal(res.status, 401);
  assert.equal(api.calls.length, 0);
});

test("revoked API key is 401 KEY_REVOKED, named for its holder", async () => {
  const clock = new FakeClock();
  const { gateway, api } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["/api"] });
  assert.equal(gateway.revokeKey(key.id), true);
  const res = await gateway.handle({
    method: "GET",
    path: "/api/users",
    headers: { "x-api-key": KEY_A },
  });
  assert.equal(res.status, 401);
  assert.equal(errorCode(res), "KEY_REVOKED");
  assert.equal(api.calls.length, 0);
});

test("valid key is proxied with the route prefix stripped", async () => {
  const clock = new FakeClock();
  const { gateway, api } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["/api"] });
  const res = await gateway.handle({
    method: "GET",
    path: "/api/users/42?verbose=1",
    headers: { "X-API-Key": KEY_A },
  });
  assert.equal(res.status, 200);
  assert.equal(api.calls.length, 1);
  assert.equal(api.calls[0]?.upstreamPath, "/users/42");
  assert.equal(api.calls[0]?.path, "/api/users/42");
  assert.equal(api.calls[0]?.keyId, key.id);
});

test("valid key on a route it is not permitted for is 403 FORBIDDEN_ROUTE", async () => {
  const clock = new FakeClock();
  const { gateway, billing } = makeGateway(clock);
  gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["/api"] });
  const res = await gateway.handle({
    method: "GET",
    path: "/billing/invoices",
    headers: { "x-api-key": KEY_A },
  });
  assert.equal(res.status, 403);
  assert.equal(errorCode(res), "FORBIDDEN_ROUTE");
  assert.equal(billing.calls.length, 0);
});

test("unknown path with a valid key is 404 NO_ROUTE", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["*"] });
  const res = await gateway.handle({
    method: "GET",
    path: "/nowhere",
    headers: { "x-api-key": KEY_A },
  });
  assert.equal(res.status, 404);
  assert.equal(errorCode(res), "NO_ROUTE");
});

test("method outside the route allowlist is 405 with an Allow header", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const gateway = new ApiGateway({
    routes: [{ prefix: "/api", upstream: "api", methods: ["GET"] }],
    upstreams: { api: stub.handler },
    now: clock.now,
  });
  gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["*"] });
  const res = await gateway.handle({
    method: "POST",
    path: "/api/users",
    headers: { "x-api-key": KEY_A },
  });
  assert.equal(res.status, 405);
  assert.equal(errorCode(res), "METHOD_NOT_ALLOWED");
  assert.equal(res.headers["allow"], "GET");
  assert.equal(stub.calls.length, 0);
});

test("longest matching prefix wins routing", async () => {
  const clock = new FakeClock();
  const v1 = makeStub();
  const v2 = makeStub();
  const gateway = new ApiGateway({
    routes: [
      { prefix: "/api", upstream: "v1" },
      { prefix: "/api/v2", upstream: "v2" },
    ],
    upstreams: { v1: v1.handler, v2: v2.handler },
    now: clock.now,
  });
  gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["/api/v2"] });
  const res = await gateway.handle({
    method: "GET",
    path: "/api/v2/items",
    headers: { "x-api-key": KEY_A },
  });
  assert.equal(res.status, 200);
  assert.equal(v2.calls.length, 1);
  assert.equal(v2.calls[0]?.upstreamPath, "/items");
  assert.equal(v1.calls.length, 0);
});

// ---------------------------------------------------------- rate limiting

test("token bucket: capacity burst passes, next request is 429 with Retry-After", async () => {
  const clock = new FakeClock();
  const { gateway, api } = makeGateway(clock);
  gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["/api"] });
  for (let i = 0; i < 3; i += 1) {
    const res = await gateway.handle({
      method: "GET",
      path: "/api/users",
      headers: { "x-api-key": KEY_A },
    });
    assert.equal(res.status, 200);
  }
  const limited = await gateway.handle({
    method: "GET",
    path: "/api/users",
    headers: { "x-api-key": KEY_A },
  });
  assert.equal(limited.status, 429);
  assert.equal(errorCode(limited), "RATE_LIMITED");
  assert.equal(limited.headers["retry-after"], "1");
  assert.equal(api.calls.length, 3);
});

test("token bucket refill math follows the fake clock exactly", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["/api"] });
  const call = () =>
    gateway.handle({
      method: "GET",
      path: "/api/users",
      headers: { "x-api-key": KEY_A },
    });
  await call();
  await call();
  await call();
  assert.equal((await call()).status, 429);
  clock.advance(500); // half a token at 1/s: still limited
  const half = await call();
  assert.equal(half.status, 429);
  assert.equal(half.headers["retry-after"], "1");
  clock.advance(500); // one full token accrued
  assert.equal((await call()).status, 200);
  assert.equal((await call()).status, 429);
});

test("buckets are isolated per key and per route", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["*"] });
  gateway.addKey({ apiKey: KEY_B, allowedPrefixes: ["*"] });
  const call = (path: string, key: string) =>
    gateway.handle({ method: "GET", path, headers: { "x-api-key": key } });
  for (let i = 0; i < 3; i += 1) assert.equal((await call("/api/x", KEY_A)).status, 200);
  assert.equal((await call("/api/x", KEY_A)).status, 429);
  assert.equal((await call("/api/x", KEY_B)).status, 200); // other key unaffected
  assert.equal((await call("/billing/x", KEY_A)).status, 200); // other route unaffected
});

test("proxied responses carry rate-limit headers", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["/api"] });
  const res = await gateway.handle({
    method: "GET",
    path: "/api/users",
    headers: { "x-api-key": KEY_A },
  });
  assert.equal(res.headers["x-ratelimit-limit"], "3");
  assert.equal(res.headers["x-ratelimit-remaining"], "2");
  assert.equal(res.headers["x-gateway-route"], "/api");
});

// --------------------------------------------------------------- metering

test("usage counters are exact across outcomes", async () => {
  const clock = new FakeClock();
  const { gateway, api } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["/api"] });
  const call = (path: string) =>
    gateway.handle({ method: "GET", path, headers: { "x-api-key": KEY_A } });
  await call("/api/a"); // proxied 200
  await call("/api/b"); // proxied 200
  await call("/api/c"); // proxied 200 (bucket now empty)
  await call("/api/d"); // 429
  await call("/billing/x"); // 403 forbidden
  clock.advance(1000); // refill one token
  api.setStatus(500);
  await call("/api/e"); // proxied 500
  const usage = gateway.usageFor(key.id);
  assert.deepEqual(usage, {
    keyId: key.id,
    label: "",
    tenantId: "default",
    authType: "api-key",
    totalRequests: 6,
    proxied: 4,
    rateLimited: 1,
    forbidden: 1,
    bannedRejections: 0,
    upstreamErrors: 1,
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
});

test("usage log is valid JSONL with one entry per decision", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["/api"] });
  await gateway.handle({ method: "GET", path: "/api/a", headers: { "x-api-key": KEY_A } });
  await gateway.handle({ method: "GET", path: "/billing/x", headers: { "x-api-key": KEY_A } });
  await gateway.handle({ method: "GET", path: "/api/a" }); // unauthorized, unattributed
  const lines = gateway.usageLogJsonl().split("\n");
  assert.equal(lines.length, 3);
  const entries = lines.map(
    (l) => JSON.parse(l) as { keyId: string | null; outcome: string; status: number },
  );
  assert.deepEqual(
    entries.map((e) => e.outcome),
    ["proxied", "forbidden", "unauthorized"],
  );
  assert.equal(entries[0]?.keyId, key.id);
  assert.equal(entries[2]?.keyId, null);
  assert.equal(entries[2]?.status, 401);
});

// ----------------------------------------------------------- abuse / bans

test("burst heuristic bans the key and rejects the triggering attempt", async () => {
  const clock = new FakeClock();
  const { gateway, billing } = makeGateway(clock, {
    abuse: { windowMs: 10_000, burstLimit: 5, banDurationMs: 30_000 },
  });
  const key = gateway.addKey({ apiKey: KEY_B, allowedPrefixes: ["*"] });
  const call = () =>
    gateway.handle({ method: "GET", path: "/billing/x", headers: { "x-api-key": KEY_B } });
  for (let i = 0; i < 5; i += 1) assert.equal((await call()).status, 200);
  const banned = await call();
  assert.equal(banned.status, 403);
  assert.equal(errorCode(banned), "KEY_BANNED");
  const ban = (JSON.parse(banned.body as string) as { ban: { reason: string } }).ban;
  assert.equal(ban.reason, "BURST");
  assert.equal(billing.calls.length, 5);
  assert.equal(gateway.usageFor(key.id)?.bannedRejections, 1);
});

test("bans auto-expire: after the duration the key works again", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock, {
    abuse: { windowMs: 10_000, burstLimit: 2, banDurationMs: 30_000 },
  });
  gateway.addKey({ apiKey: KEY_B, allowedPrefixes: ["*"] });
  const call = () =>
    gateway.handle({ method: "GET", path: "/billing/x", headers: { "x-api-key": KEY_B } });
  await call();
  await call();
  assert.equal((await call()).status, 403);
  clock.advance(29_999);
  assert.equal((await call()).status, 403);
  clock.advance(1); // exactly at expiry
  assert.equal((await call()).status, 200);
  assert.deepEqual(gateway.listBans(), []);
});

test("attempts made while banned do not extend the ban", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock, {
    abuse: { windowMs: 10_000, burstLimit: 1, banDurationMs: 30_000 },
  });
  gateway.addKey({ apiKey: KEY_B, allowedPrefixes: ["*"] });
  const call = () =>
    gateway.handle({ method: "GET", path: "/billing/x", headers: { "x-api-key": KEY_B } });
  await call(); // 200, attempt 1
  assert.equal((await call()).status, 403); // attempt 2 triggers the ban at t0
  clock.advance(20_000);
  assert.equal((await call()).status, 403); // rejected mid-ban
  clock.advance(10_000); // t0 + 30s: original expiry, not extended by the mid-ban attempt
  assert.equal((await call()).status, 200);
});

test("upstream error-rate heuristic bans after enough failing samples", async () => {
  const clock = new FakeClock();
  const { gateway, billing } = makeGateway(clock, {
    abuse: {
      windowMs: 60_000,
      burstLimit: 100,
      errorRateThreshold: 0.5,
      errorMinSamples: 4,
      banDurationMs: 30_000,
    },
  });
  gateway.addKey({ apiKey: KEY_B, allowedPrefixes: ["*"] });
  billing.setSequence([500, 500, 500, 500, 200]);
  const call = () =>
    gateway.handle({ method: "GET", path: "/billing/x", headers: { "x-api-key": KEY_B } });
  for (let i = 0; i < 4; i += 1) assert.equal((await call()).status, 500);
  const banned = await call();
  assert.equal(banned.status, 403);
  const ban = (JSON.parse(banned.body as string) as { ban: { reason: string } }).ban;
  assert.equal(ban.reason, "UPSTREAM_ERROR_RATE");
  assert.equal(billing.calls.length, 4);
});

test("error rate below the threshold does not ban", async () => {
  const clock = new FakeClock();
  const { gateway, billing } = makeGateway(clock, {
    abuse: {
      windowMs: 60_000,
      burstLimit: 100,
      errorRateThreshold: 0.5,
      errorMinSamples: 4,
      banDurationMs: 30_000,
    },
  });
  gateway.addKey({ apiKey: KEY_B, allowedPrefixes: ["*"] });
  billing.setSequence([500, 200, 200, 200, 200]);
  const call = () =>
    gateway.handle({ method: "GET", path: "/billing/x", headers: { "x-api-key": KEY_B } });
  assert.equal((await call()).status, 500);
  for (let i = 0; i < 4; i += 1) assert.equal((await call()).status, 200);
  assert.deepEqual(gateway.listBans(), []);
});

test("manual unban lifts the ban immediately", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock, {
    abuse: { windowMs: 10_000, burstLimit: 1, banDurationMs: 30_000 },
  });
  const key = gateway.addKey({ apiKey: KEY_B, allowedPrefixes: ["*"] });
  const call = () =>
    gateway.handle({ method: "GET", path: "/billing/x", headers: { "x-api-key": KEY_B } });
  await call();
  assert.equal((await call()).status, 403);
  assert.equal(gateway.unban(key.id), true);
  assert.equal((await call()).status, 200);
  assert.equal(gateway.unban(key.id), false);
});

test("upstream throw becomes 502 UPSTREAM_ERROR and counts as an upstream error", async () => {
  const clock = new FakeClock();
  const gateway = new ApiGateway({
    routes: [{ prefix: "/api", upstream: "broken" }],
    upstreams: {
      broken: () => {
        throw new Error("connection refused to internal host");
      },
    },
    now: clock.now,
  });
  const key = gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["*"] });
  const res = await gateway.handle({
    method: "GET",
    path: "/api/x",
    headers: { "x-api-key": KEY_A },
  });
  assert.equal(res.status, 502);
  assert.equal(errorCode(res), "UPSTREAM_ERROR");
  assert.ok(!(res.body as string).includes("internal host"), "internal error detail must not leak");
  const usage = gateway.usageFor(key.id);
  assert.equal(usage?.proxied, 1);
  assert.equal(usage?.upstreamErrors, 1);
});

// ------------------------------------------------------------------ admin

const ADMIN = { "x-admin-key": "test-admin-key" };

test("admin can create a key, it works immediately, revoke kills it, list hides secrets", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const created = await gateway.handle({
    method: "POST",
    path: "/admin/keys",
    headers: ADMIN,
    body: JSON.stringify({ label: "ci", allowedPrefixes: ["/api"] }),
  });
  assert.equal(created.status, 201);
  const { id, apiKey } = JSON.parse(created.body as string) as { id: string; apiKey: string };
  assert.ok(apiKey.startsWith("gwk_"));

  const ok = await gateway.handle({
    method: "GET",
    path: "/api/users",
    headers: { "x-api-key": apiKey },
  });
  assert.equal(ok.status, 200);

  const list = await gateway.handle({ method: "GET", path: "/admin/keys", headers: ADMIN });
  assert.equal(list.status, 200);
  assert.ok(!(list.body as string).includes(apiKey), "key list must not contain the plaintext key");
  assert.ok(!(list.body as string).includes("keyHash"), "key list must not contain key hashes");

  const revoked = await gateway.handle({
    method: "DELETE",
    path: `/admin/keys/${id}`,
    headers: ADMIN,
  });
  assert.equal(revoked.status, 200);
  const after = await gateway.handle({
    method: "GET",
    path: "/api/users",
    headers: { "x-api-key": apiKey },
  });
  assert.equal(after.status, 401);
});

test("admin create-key rejects malformed JSON and invalid bodies", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const malformed = await gateway.handle({
    method: "POST",
    path: "/admin/keys",
    headers: ADMIN,
    body: "{not json",
  });
  assert.equal(malformed.status, 400);
  assert.equal(errorCode(malformed), "INVALID_JSON");

  const invalid = await gateway.handle({
    method: "POST",
    path: "/admin/keys",
    headers: ADMIN,
    body: JSON.stringify({ allowedPrefixes: [] }),
  });
  assert.equal(invalid.status, 400);
  assert.equal(errorCode(invalid), "VALIDATION");
});

test("admin create-key with a duplicate supplied key is 409", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const body = JSON.stringify({ apiKey: KEY_A, allowedPrefixes: ["/api"] });
  const first = await gateway.handle({
    method: "POST",
    path: "/admin/keys",
    headers: ADMIN,
    body,
  });
  assert.equal(first.status, 201);
  const second = await gateway.handle({
    method: "POST",
    path: "/admin/keys",
    headers: ADMIN,
    body,
  });
  assert.equal(second.status, 409);
  assert.equal(errorCode(second), "KEY_EXISTS");
});

test("admin usage endpoints report counters and require the admin key", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["/api"], label: "a" });
  await gateway.handle({ method: "GET", path: "/api/x", headers: { "x-api-key": KEY_A } });

  const noAdmin = await gateway.handle({ method: "GET", path: "/admin/usage" });
  assert.equal(noAdmin.status, 401);
  const wrongAdmin = await gateway.handle({
    method: "GET",
    path: "/admin/usage",
    headers: { "x-admin-key": "wrong-admin-key" },
  });
  assert.equal(wrongAdmin.status, 401);

  const all = await gateway.handle({ method: "GET", path: "/admin/usage", headers: ADMIN });
  assert.equal(all.status, 200);
  const keys = (JSON.parse(all.body as string) as { keys: { keyId: string; proxied: number }[] }).keys;
  assert.equal(keys.find((k) => k.keyId === key.id)?.proxied, 1);

  const single = await gateway.handle({
    method: "GET",
    path: `/admin/usage/${key.id}`,
    headers: ADMIN,
  });
  assert.equal(single.status, 200);
  const missing = await gateway.handle({
    method: "GET",
    path: "/admin/usage/key_nope",
    headers: ADMIN,
  });
  assert.equal(missing.status, 404);
});

test("admin endpoints are 404 ADMIN_DISABLED when no admin key is configured", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const gateway = new ApiGateway({
    routes: [{ prefix: "/api", upstream: "api" }],
    upstreams: { api: stub.handler },
    now: clock.now,
  });
  const res = await gateway.handle({ method: "GET", path: "/admin/usage", headers: ADMIN });
  assert.equal(res.status, 404);
  assert.equal(errorCode(res), "ADMIN_DISABLED");
});

test("admin can list bans and lift them", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock, {
    abuse: { windowMs: 10_000, burstLimit: 1, banDurationMs: 30_000 },
  });
  const key = gateway.addKey({ apiKey: KEY_B, allowedPrefixes: ["*"] });
  const call = () =>
    gateway.handle({ method: "GET", path: "/billing/x", headers: { "x-api-key": KEY_B } });
  await call();
  await call(); // triggers ban

  const bans = await gateway.handle({ method: "GET", path: "/admin/bans", headers: ADMIN });
  assert.equal(bans.status, 200);
  const listed = (JSON.parse(bans.body as string) as { bans: { keyId: string; reason: string }[] }).bans;
  assert.equal(listed.length, 1);
  assert.equal(listed[0]?.keyId, key.id);
  assert.equal(listed[0]?.reason, "BURST");

  const lifted = await gateway.handle({
    method: "DELETE",
    path: `/admin/bans/${key.id}`,
    headers: ADMIN,
  });
  assert.equal(lifted.status, 200);
  assert.equal((await call()).status, 200);
});

// -------------------------------------------------------------- validation

test("invalid gateway configuration fails closed with GatewayConfigError", () => {
  const stub = makeStub();
  const base: GatewayOptions = {
    routes: [{ prefix: "/api", upstream: "api" }],
    upstreams: { api: stub.handler },
  };
  assert.throws(
    () => new ApiGateway({ ...base, routes: [{ prefix: "api", upstream: "api" }] }),
    GatewayConfigError,
  );
  assert.throws(
    () => new ApiGateway({ ...base, routes: [{ prefix: "/api", upstream: "ghost" }] }),
    GatewayConfigError,
  );
  assert.throws(
    () =>
      new ApiGateway({
        ...base,
        routes: [
          { prefix: "/api", upstream: "api" },
          { prefix: "/api", upstream: "api" },
        ],
      }),
    GatewayConfigError,
  );
  assert.throws(
    () => new ApiGateway({ ...base, rateLimit: { capacity: 0, refillPerSecond: 1 } }),
    GatewayConfigError,
  );
  assert.throws(
    () => new ApiGateway({ ...base, abuse: { errorRateThreshold: 1.5 } }),
    GatewayConfigError,
  );
  const gateway = new ApiGateway(base);
  assert.throws(
    () => gateway.addKey({ apiKey: "short", allowedPrefixes: ["/api"] }),
    GatewayConfigError,
  );
  assert.throws(
    () => gateway.addKey({ apiKey: KEY_A, allowedPrefixes: ["api"] }),
    GatewayConfigError,
  );
});
