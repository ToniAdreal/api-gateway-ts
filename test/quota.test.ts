import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  GatewayConfigError,
  TenantQuotaTracker,
  resolveTenants,
  type GatewayOptions,
  type GatewayResponse,
  type UpstreamHandler,
} from "../src/gateway.js";

class FakeClock {
  t = 1_700_000_000_000;
  now = (): number => this.t;
  advance(ms: number): void {
    this.t += ms;
  }
}

function makeGateway(
  clock: FakeClock,
  overrides: Partial<GatewayOptions> = {},
  upstream?: UpstreamHandler,
) {
  let calls = 0;
  const handler: UpstreamHandler =
    upstream ??
    (() => {
      calls += 1;
      return { status: 200, body: "ok" };
    });
  const gateway = new ApiGateway({
    routes: [{ prefix: "/api", upstream: "api" }],
    upstreams: { api: handler },
    adminKey: "test-admin-key",
    abuse: { windowMs: 10_000, burstLimit: 1000, banDurationMs: 30_000 },
    rateLimit: { capacity: 1000, refillPerSecond: 1000 },
    tenants: [
      { id: "acme", label: "Acme", quota: { limit: 3, windowMs: 60_000 } },
      { id: "globex", quota: { limit: 1, windowMs: 60_000 } },
      { id: "softco", quota: { limit: 2, windowMs: 60_000, overage: "soft" } },
    ],
    now: clock.now,
    ...overrides,
  });
  return { gateway, calls: () => calls };
}

function errorCode(res: GatewayResponse): string {
  return (JSON.parse(res.body as string) as { error: { code: string } }).error.code;
}

const call = (gateway: ApiGateway, apiKey: string, path = "/api/x") =>
  gateway.handle({ method: "GET", path, headers: { "x-api-key": apiKey } });

test("hard quota admits exactly the limit, then rejects QUOTA_EXCEEDED without touching the upstream", async () => {
  const clock = new FakeClock();
  const { gateway, calls } = makeGateway(clock);
  const key = gateway.addKey({
    apiKey: "acme-key-0001",
    allowedPrefixes: ["*"],
    tenantId: "acme",
  });
  assert.equal(key.tenantId, "acme");
  for (let i = 0; i < 3; i += 1) {
    const res = await call(gateway, key.apiKey);
    assert.equal(res.status, 200);
    assert.equal(res.headers["x-quota-limit"], "3");
    assert.equal(res.headers["x-quota-remaining"], String(2 - i));
    assert.equal(res.headers["x-quota-tenant"], "acme");
  }
  const over = await call(gateway, key.apiKey);
  assert.equal(over.status, 429);
  assert.equal(errorCode(over), "QUOTA_EXCEEDED");
  assert.equal(over.headers["x-quota-remaining"], "0");
  assert.ok(Number(over.headers["retry-after"]) >= 1);
  const body = JSON.parse(over.body as string) as {
    quota: { tenantId: string; limit: number; used: number; remaining: number };
  };
  assert.deepEqual(
    { ...body.quota, resetAt: undefined },
    { tenantId: "acme", limit: 3, used: 3, remaining: 0, resetAt: undefined },
  );
  assert.equal(calls(), 3, "over-quota request never reaches the upstream");
  assert.equal(gateway.usageFor(key.id)?.quotaRejections, 1);
  assert.equal(gateway.usageFor(key.id)?.rateLimited, 0);
  const last = gateway.usageLog().at(-1);
  assert.equal(last?.outcome, "quota_exceeded");
  assert.equal(last?.tenantId, "acme");
});

test("quota window rolls at the reset instant and usage resets", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({
    apiKey: "globex-key-01",
    allowedPrefixes: ["*"],
    tenantId: "globex",
  });
  assert.equal((await call(gateway, key.apiKey)).status, 200);
  const snap = gateway.tenantQuota("globex")!;
  assert.equal(snap.used, 1);
  assert.equal(snap.remaining, 0);
  clock.t = snap.resetAt! - 1;
  assert.equal((await call(gateway, key.apiKey)).status, 429);
  clock.t = snap.resetAt!;
  const res = await call(gateway, key.apiKey);
  assert.equal(res.status, 200, "request at exactly the reset instant is in the new window");
  assert.equal(res.headers["x-quota-remaining"], "0");
  const rolled = gateway.tenantQuota("globex")!;
  assert.equal(rolled.used, 1);
  assert.equal(rolled.windowStartedAt, snap.resetAt);
  assert.equal(rolled.quotaRejections, 1, "rejection counter is not window-scoped");
});

test("tenants are isolated, and keys of one tenant share its quota", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const a1 = gateway.addKey({ apiKey: "acme-key-a1", allowedPrefixes: ["*"], tenantId: "acme" });
  const a2 = gateway.addKey({ apiKey: "acme-key-a2", allowedPrefixes: ["*"], tenantId: "acme" });
  const g1 = gateway.addKey({ apiKey: "globex-key-1", allowedPrefixes: ["*"], tenantId: "globex" });
  assert.equal((await call(gateway, a1.apiKey)).status, 200);
  assert.equal((await call(gateway, a2.apiKey)).status, 200);
  assert.equal((await call(gateway, a1.apiKey)).status, 200);
  assert.equal((await call(gateway, a2.apiKey)).status, 429, "shared tenant quota exhausted");
  assert.equal((await call(gateway, g1.apiKey)).status, 200, "other tenant unaffected");
  const usage = gateway.tenantUsageFor("acme")!;
  assert.equal(usage.used, 3);
  assert.deepEqual(
    usage.keys.map((k) => [k.keyId, k.used]),
    [
      [a1.id, 2],
      [a2.id, 1],
    ],
  );
});

test("soft quota admits overage, marks the response, and records no rejection", async () => {
  const clock = new FakeClock();
  const { gateway, calls } = makeGateway(clock);
  const key = gateway.addKey({
    apiKey: "softco-key-01",
    allowedPrefixes: ["*"],
    tenantId: "softco",
  });
  const first = await call(gateway, key.apiKey);
  const second = await call(gateway, key.apiKey);
  const third = await call(gateway, key.apiKey);
  assert.equal(first.headers["x-quota-exceeded"], undefined);
  assert.equal(second.headers["x-quota-exceeded"], undefined, "exactly at limit is not overage");
  assert.equal(third.status, 200);
  assert.equal(third.headers["x-quota-exceeded"], "true");
  assert.equal(third.headers["x-quota-remaining"], "0");
  assert.equal(calls(), 3);
  assert.equal(gateway.usageFor(key.id)?.quotaRejections, 0);
  const snap = gateway.tenantQuota("softco")!;
  assert.equal(snap.used, 3);
  assert.equal(snap.exceeded, true);
});

test("quota headers recompute from the snapshot (remaining and reset epoch seconds)", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: "acme-key-hdr", allowedPrefixes: ["*"], tenantId: "acme" });
  const res = await call(gateway, key.apiKey);
  const snap = gateway.tenantQuota("acme")!;
  assert.equal(res.headers["x-quota-limit"], String(snap.limit));
  assert.equal(res.headers["x-quota-remaining"], String(snap.remaining));
  assert.equal(res.headers["x-quota-reset"], String(Math.ceil(snap.resetAt! / 1000)));
  assert.equal(snap.windowStartedAt! % 60_000, 0, "window is epoch-aligned");
  assert.equal(snap.resetAt! - snap.windowStartedAt!, 60_000);
});

test("keys without a tenant land in the unlimited default tenant with no quota headers", async () => {
  const clock = new FakeClock();
  let seenTenant: string | undefined;
  const { gateway } = makeGateway(clock, {}, (req) => {
    seenTenant = req.tenantId;
    return { status: 200, body: "ok" };
  });
  const key = gateway.addKey({ apiKey: "legacy-key-01", allowedPrefixes: ["*"] });
  assert.equal(key.tenantId, "default");
  assert.equal(gateway.listKeys()[0]?.tenantId, "default");
  assert.equal(gateway.usageFor(key.id)?.tenantId, "default");
  for (let i = 0; i < 5; i += 1) {
    const res = await call(gateway, key.apiKey);
    assert.equal(res.status, 200);
    assert.equal(res.headers["x-quota-limit"], undefined);
  }
  assert.equal(seenTenant, "default");
  const snap = gateway.tenantQuota("default")!;
  assert.equal(snap.limit, null);
  assert.equal(snap.used, 5, "unlimited usage is still metered");
  assert.equal(snap.resetAt, null);
});

test("a quota configured on the default tenant applies to legacy keys", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock, {
    tenants: [{ id: "default", quota: { limit: 1, windowMs: 60_000 } }],
  });
  const key = gateway.addKey({ apiKey: "legacy-key-02", allowedPrefixes: ["*"] });
  assert.equal((await call(gateway, key.apiKey)).status, 200);
  const over = await call(gateway, key.apiKey);
  assert.equal(over.status, 429);
  assert.equal(errorCode(over), "QUOTA_EXCEEDED");
});

test("unknown tenant at key creation and invalid tenant config fail closed", () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  assert.throws(
    () => gateway.addKey({ apiKey: "some-key-0001", allowedPrefixes: ["*"], tenantId: "nope" }),
    GatewayConfigError,
  );
  const bad: Partial<GatewayOptions>[] = [
    { tenants: [{ id: "acme" }, { id: "acme" }] },
    { tenants: [{ id: "bad id!" }] },
    { tenants: [{ id: "acme", quota: { limit: -1, windowMs: 1000 } }] },
    { tenants: [{ id: "acme", quota: { limit: 1.5, windowMs: 1000 } }] },
    { tenants: [{ id: "acme", quota: { limit: 1, windowMs: 0 } }] },
    {
      tenants: [
        { id: "acme", quota: { limit: 1, windowMs: 1000, overage: "bogus" as never } },
      ],
    },
    {
      tenants: [
        { id: "acme", quota: { limt: 1, windowMs: 1000 } as never },
      ],
    },
  ];
  for (const overrides of bad) {
    assert.throws(() => makeGateway(clock, overrides), GatewayConfigError);
  }
});

test("quota is checked before the token bucket; rate-limited attempts do not consume quota", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock, {
    routes: [{ prefix: "/api", upstream: "api", rateLimit: { capacity: 1, refillPerSecond: 1 } }],
    tenants: [{ id: "acme", quota: { limit: 2, windowMs: 60_000 } }],
  });
  const key = gateway.addKey({ apiKey: "acme-key-rl1", allowedPrefixes: ["*"], tenantId: "acme" });
  assert.equal((await call(gateway, key.apiKey)).status, 200);
  const limited = await call(gateway, key.apiKey);
  assert.equal(limited.status, 429);
  assert.equal(errorCode(limited), "RATE_LIMITED");
  assert.equal(limited.headers["x-quota-remaining"], "1", "quota headers ride rate-limit responses");
  assert.equal(gateway.tenantQuota("acme")?.used, 1, "rate-limited attempt consumed no quota");
  clock.advance(1000);
  assert.equal((await call(gateway, key.apiKey)).status, 200);
  clock.advance(1000);
  const over = await call(gateway, key.apiKey);
  assert.equal(over.status, 429);
  assert.equal(errorCode(over), "QUOTA_EXCEEDED", "quota rejection is named distinctly from rate limiting");
});

test("schema violations and idempotent replays do not consume quota; upstream 5xx does", async () => {
  const clock = new FakeClock();
  let status = 200;
  const { gateway } = makeGateway(
    clock,
    {
      routes: [
        {
          prefix: "/orders",
          upstream: "api",
          methods: ["POST"],
          idempotency: { ttlMs: 60_000 },
          requestSchema: {
            type: "object",
            required: ["total"],
            properties: { total: { type: "number", minimum: 0 } },
          },
        },
      ],
      tenants: [{ id: "acme", quota: { limit: 2, windowMs: 60_000 } }],
    },
    () => ({ status, body: "ok" }),
  );
  const key = gateway.addKey({ apiKey: "acme-key-sc1", allowedPrefixes: ["*"], tenantId: "acme" });
  const post = (body: string, idem?: string) =>
    gateway.handle({
      method: "POST",
      path: "/orders",
      headers: {
        "x-api-key": key.apiKey,
        ...(idem === undefined ? {} : { "idempotency-key": idem }),
      },
      body,
    });
  assert.equal((await post(JSON.stringify({ total: -1 }))).status, 422);
  assert.equal(gateway.tenantQuota("acme")?.used, 0);
  assert.equal((await post(JSON.stringify({ total: 5 }), "order-1")).status, 200);
  const replay = await post(JSON.stringify({ total: 5 }), "order-1");
  assert.equal(replay.headers["idempotent-replay"], "true");
  assert.equal(gateway.tenantQuota("acme")?.used, 1, "replay consumed no quota");
  status = 500;
  assert.equal((await post(JSON.stringify({ total: 6 }))).status, 500);
  assert.equal(gateway.tenantQuota("acme")?.used, 2, "admitted 5xx still spent upstream work");
  status = 200;
  const over = await post(JSON.stringify({ total: 7 }));
  assert.equal(errorCode(over), "QUOTA_EXCEEDED");
});

test("circuit-open fast-fails do not consume quota", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(
    clock,
    {
      routes: [
        {
          prefix: "/api",
          upstream: "api",
          resilience: { failureRateThreshold: 0.5, minSamples: 2, cooldownMs: 30_000 },
        },
      ],
      tenants: [{ id: "acme", quota: { limit: 10, windowMs: 60_000 } }],
    },
    () => ({ status: 500, body: "err" }),
  );
  const key = gateway.addKey({ apiKey: "acme-key-cb1", allowedPrefixes: ["*"], tenantId: "acme" });
  assert.equal((await call(gateway, key.apiKey)).status, 500);
  assert.equal((await call(gateway, key.apiKey)).status, 500);
  assert.equal(gateway.tenantQuota("acme")?.used, 2);
  const fastFail = await call(gateway, key.apiKey);
  assert.equal(fastFail.status, 503);
  assert.equal(errorCode(fastFail), "CIRCUIT_OPEN");
  assert.equal(gateway.tenantQuota("acme")?.used, 2, "fast-fail consumed no quota");
});

test("a zero hard quota blocks the tenant from the first request", async () => {
  const clock = new FakeClock();
  const { gateway, calls } = makeGateway(clock, {
    tenants: [{ id: "acme", quota: { limit: 0, windowMs: 60_000 } }],
  });
  const key = gateway.addKey({ apiKey: "acme-key-z01", allowedPrefixes: ["*"], tenantId: "acme" });
  const res = await call(gateway, key.apiKey);
  assert.equal(res.status, 429);
  assert.equal(errorCode(res), "QUOTA_EXCEEDED");
  assert.equal(calls(), 0);
});

test("concurrent calls cannot both slip past a hard limit of one", async () => {
  const clock = new FakeClock();
  let release: (() => void) | undefined;
  const { gateway } = makeGateway(
    clock,
    { tenants: [{ id: "acme", quota: { limit: 1, windowMs: 60_000 } }] },
    () =>
      new Promise((resolve) => {
        release = () => resolve({ status: 200, body: "ok" });
      }),
  );
  const key = gateway.addKey({ apiKey: "acme-key-cc1", allowedPrefixes: ["*"], tenantId: "acme" });
  const first = call(gateway, key.apiKey);
  // Race a timeout so a broken quota check fails this test instead of
  // hanging it on the never-released upstream promise.
  const second = await Promise.race([
    call(gateway, key.apiKey),
    new Promise<never>((_, reject) =>
      setTimeout(() => reject(new Error("second call was not quota-rejected")), 2000),
    ),
  ]);
  assert.equal(second.status, 429);
  assert.equal(errorCode(second), "QUOTA_EXCEEDED");
  release!();
  assert.equal((await first).status, 200);
  assert.equal(gateway.tenantQuota("acme")?.used, 1);
});

test("admin tenant views list usage with per-key detail; unknown tenant is 404", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({
    apiKey: "acme-key-ad1",
    allowedPrefixes: ["*"],
    tenantId: "acme",
    label: "acme-main",
  });
  const idle = gateway.addKey({
    apiKey: "acme-key-ad2",
    allowedPrefixes: ["*"],
    tenantId: "acme",
  });
  await call(gateway, key.apiKey);
  await call(gateway, key.apiKey);
  const admin = (method: string, path: string, body?: string) =>
    gateway.handle({
      method,
      path,
      headers: { "x-admin-key": "test-admin-key" },
      ...(body === undefined ? {} : { body }),
    });

  const list = await admin("GET", "/admin/tenants");
  assert.equal(list.status, 200);
  const tenants = (JSON.parse(list.body as string) as { tenants: { tenantId: string }[] }).tenants;
  assert.deepEqual(
    tenants.map((t) => t.tenantId),
    ["acme", "globex", "softco", "default"],
  );

  const single = await admin("GET", "/admin/tenants/acme");
  assert.equal(single.status, 200);
  const view = JSON.parse(single.body as string) as {
    used: number;
    remaining: number;
    resetAt: number;
    keys: { keyId: string; used: number }[];
  };
  assert.equal(view.used, 2);
  assert.equal(view.remaining, 1);
  assert.ok(view.resetAt > clock.t);
  assert.deepEqual(view.keys, [
    { keyId: key.id, used: 2 },
    { keyId: idle.id, used: 0 },
  ]);

  assert.equal((await admin("GET", "/admin/tenants/nope")).status, 404);

  const created = await admin(
    "POST",
    "/admin/keys",
    JSON.stringify({ allowedPrefixes: ["*"], tenantId: "globex", label: "via-admin" }),
  );
  assert.equal(created.status, 201);
  assert.equal((JSON.parse(created.body as string) as { tenantId: string }).tenantId, "globex");
  const badTenant = await admin(
    "POST",
    "/admin/keys",
    JSON.stringify({ allowedPrefixes: ["*"], tenantId: "nope" }),
  );
  assert.equal(badTenant.status, 400);
});

test("tracker unit: epoch-aligned windows, check does not count, commit does", () => {
  const tracker = new TenantQuotaTracker(
    resolveTenants([{ id: "acme", quota: { limit: 1, windowMs: 1000 } }]),
  );
  assert.equal(tracker.check("acme", 1500).allowed, true);
  assert.equal(tracker.snapshot("acme", 1500).used, 0, "check alone counts nothing");
  const committed = tracker.commit("acme", "key_1", 1500);
  assert.equal(committed.windowStartedAt, 1000);
  assert.equal(committed.resetAt, 2000);
  assert.equal(committed.remaining, 0);
  assert.equal(tracker.check("acme", 1999).allowed, false);
  assert.equal(tracker.snapshot("acme", 1999).quotaRejections, 1);
  assert.equal(tracker.check("acme", 2000).allowed, true, "new window at exactly resetAt");
  assert.equal(tracker.usage("acme", 2000).keys.length, 0, "per-key counts roll with the window");
  assert.equal(tracker.snapshot("default", 2000).limit, null);
});
