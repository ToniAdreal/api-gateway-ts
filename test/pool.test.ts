import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  GatewayConfigError,
  resolvePoolConfig,
  UpstreamPool,
  type GatewayResponse,
  type PoolConfig,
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

const KEY = "pool-key-0001";

interface Stub {
  handler: UpstreamHandler;
  calls: UpstreamRequest[];
  setStatus: (status: number) => void;
}

function makeStub(initial = 200): Stub {
  const calls: UpstreamRequest[] = [];
  let status = initial;
  return {
    calls,
    setStatus(next: number) {
      status = next;
    },
    handler: (req) => {
      calls.push(req);
      return { status, body: JSON.stringify({ member: req.upstreamName }) };
    },
  };
}

function makeGateway(
  clock: FakeClock,
  members: Record<string, Stub>,
  pool: PoolConfig,
  route: Record<string, unknown> = {},
) {
  const delays: number[] = [];
  const gateway = new ApiGateway({
    routes: [{ prefix: "/api", upstream: "a", pool, ...route }],
    upstreams: Object.fromEntries(
      Object.entries(members).map(([name, stub]) => [name, stub.handler]),
    ),
    adminKey: "pool-admin-key",
    now: clock.now,
    sleep: (ms: number) => {
      delays.push(ms);
      return Promise.resolve();
    },
    random: () => 0,
  });
  gateway.addKey({ apiKey: KEY, allowedPrefixes: ["*"] });
  const call = (method = "GET", path = "/api/x"): Promise<GatewayResponse> =>
    gateway.handle({ method, path, headers: { "x-api-key": KEY } });
  return { gateway, call, delays };
}

function poolOf(config: PoolConfig): UpstreamPool {
  return new UpstreamPool(resolvePoolConfig(config, "test"));
}

/** Select + immediately succeed, returning the picked member names. */
function pickSuccesses(pool: UpstreamPool, now: number, n: number): string[] {
  const picked: string[] = [];
  for (let i = 0; i < n; i += 1) {
    const name = pool.select(now);
    assert.ok(name !== undefined);
    picked.push(name);
    pool.recordOutcome(name, true, now);
  }
  return picked;
}

test("weighted round-robin: exact 3:1 split, smoothly interleaved", () => {
  const pool = poolOf({
    members: [
      { upstream: "a", weight: 3 },
      { upstream: "b", weight: 1 },
    ],
  });
  assert.deepEqual(pickSuccesses(pool, 0, 8), ["a", "a", "b", "a", "a", "a", "b", "a"]);
  const snap = pool.snapshot(0);
  assert.equal(snap.members[0]!.selections, 6);
  assert.equal(snap.members[1]!.selections, 2);
  assert.equal(snap.members[0]!.inFlight, 0);
  assert.equal(snap.eligibleMembers, 2);
});

test("weighted round-robin: equal weights alternate in declaration order", () => {
  const pool = poolOf({ members: [{ upstream: "a" }, { upstream: "b" }] });
  assert.deepEqual(pickSuccesses(pool, 0, 4), ["a", "b", "a", "b"]);
});

test("least-connections: idle member wins, weight scales the busy score", () => {
  const pool = poolOf({
    strategy: "least-connections",
    members: [
      { upstream: "a", weight: 2 },
      { upstream: "b", weight: 1 },
    ],
  });
  // No outcomes recorded: in-flight accumulates. a(0/2) tie -> heavier a;
  // then b idle; then a 1/2 < b 1/1; then 2/2 = 1/1 tie -> heavier a.
  const picked = [pool.select(0), pool.select(0), pool.select(0), pool.select(0)];
  assert.deepEqual(picked, ["a", "b", "a", "a"]);
  const snap = pool.snapshot(0);
  assert.equal(snap.members[0]!.inFlight, 3);
  assert.equal(snap.members[1]!.inFlight, 1);
  pool.recordOutcome("a", true, 0);
  assert.equal(pool.snapshot(0).members[0]!.inFlight, 2);
});

test("ejection: consecutive failures eject, success resets the count", () => {
  const pool = poolOf({
    members: [{ upstream: "a" }, { upstream: "b" }],
    failureThreshold: 3,
    ejectionCooldownMs: 10_000,
    slowStartMs: 0,
  });
  const forceA = (success: boolean) => {
    const name = pool.select(0, new Set(["b"]));
    assert.equal(name, "a");
    pool.recordOutcome("a", success, 0);
  };
  forceA(false);
  forceA(false);
  forceA(true); // resets: two more failures must not eject
  forceA(false);
  forceA(false);
  assert.equal(pool.snapshot(0).members[0]!.state, "healthy");
  forceA(false); // third consecutive: eject
  const snap = pool.snapshot(0);
  assert.equal(snap.members[0]!.state, "ejected");
  assert.equal(snap.members[0]!.ejections, 1);
  assert.equal(snap.members[0]!.effectiveWeight, 0);
  assert.equal(snap.members[0]!.ejectionRemainingMs, 10_000);
  assert.deepEqual(pickSuccesses(pool, 0, 4), ["b", "b", "b", "b"]);
});

test("least-connections: ejected member is never selected, even idle and first", () => {
  const pool = poolOf({
    strategy: "least-connections",
    members: [{ upstream: "a" }, { upstream: "b" }],
    failureThreshold: 1,
    ejectionCooldownMs: 60_000,
  });
  assert.equal(pool.select(0), "a");
  pool.recordOutcome("a", false, 0);
  assert.deepEqual(pickSuccesses(pool, 0, 3), ["b", "b", "b"]);
});

test("cooldown boundary and slow-start weight ramp are exact", () => {
  const pool = poolOf({
    members: [
      { upstream: "a", weight: 2 },
      { upstream: "b", weight: 1 },
    ],
    failureThreshold: 1,
    ejectionCooldownMs: 10_000,
    slowStartMs: 20_000,
  });
  assert.equal(pool.select(0, new Set(["b"])), "a");
  pool.recordOutcome("a", false, 0);
  assert.equal(pool.snapshot(9_999).members[0]!.state, "ejected");
  const atReturn = pool.snapshot(10_000).members[0]!;
  assert.equal(atReturn.state, "slow-start");
  assert.equal(atReturn.effectiveWeight, 0.02); // 1% floor of weight 2
  assert.equal(pool.snapshot(20_000).members[0]!.effectiveWeight, 1); // half ramp
  const recovered = pool.snapshot(30_000).members[0]!;
  assert.equal(recovered.state, "healthy");
  assert.equal(recovered.effectiveWeight, 2);
});

test("slow start: returning member takes a reduced share until ramped", () => {
  const pool = poolOf({
    members: [{ upstream: "a" }, { upstream: "b" }],
    failureThreshold: 1,
    ejectionCooldownMs: 10_000,
    slowStartMs: 20_000,
  });
  assert.equal(pool.select(0, new Set(["b"])), "a");
  pool.recordOutcome("a", false, 0);
  // Half-way through the ramp a's effective weight is 0.5 vs b's 1:
  // smooth WRR over 6 picks splits 2:4.
  assert.deepEqual(pickSuccesses(pool, 20_000, 6), ["b", "a", "b", "b", "a", "b"]);
});

test("failure during slow start re-ejects for a fresh cooldown", () => {
  const pool = poolOf({
    members: [{ upstream: "a" }, { upstream: "b" }],
    failureThreshold: 2,
    ejectionCooldownMs: 10_000,
    slowStartMs: 20_000,
  });
  for (let i = 0; i < 2; i += 1) {
    assert.equal(pool.select(0, new Set(["b"])), "a");
    pool.recordOutcome("a", false, 0);
  }
  assert.equal(pool.snapshot(0).members[0]!.ejections, 1);
  // Returns at 10_000 under slow start; first failure re-ejects,
  // because the consecutive count was never reset by a success.
  assert.equal(pool.select(10_000, new Set(["b"])), "a");
  pool.recordOutcome("a", false, 10_000);
  const snap = pool.snapshot(10_000).members[0]!;
  assert.equal(snap.state, "ejected");
  assert.equal(snap.ejections, 2);
  assert.equal(snap.ejectedUntilMs, 20_000);
});

test("late outcomes neither lift nor extend an ejection", () => {
  const pool = poolOf({
    members: [{ upstream: "a" }, { upstream: "b" }],
    failureThreshold: 1,
    ejectionCooldownMs: 10_000,
    slowStartMs: 0,
  });
  assert.equal(pool.select(0, new Set(["b"])), "a");
  pool.recordOutcome("a", false, 0);
  pool.recordOutcome("a", true, 1_000); // late success from a pre-ejection attempt
  let snap = pool.snapshot(1_000).members[0]!;
  assert.equal(snap.state, "ejected");
  assert.equal(snap.ejectionRemainingMs, 9_000);
  pool.recordOutcome("a", false, 2_000); // late failure must not extend
  snap = pool.snapshot(2_000).members[0]!;
  assert.equal(snap.ejectedUntilMs, 10_000);
  assert.equal(snap.ejections, 1);
  assert.equal(pool.snapshot(10_000).members[0]!.state, "healthy");
});

test("exhausted selection is counted; exclusion-only misses are not", () => {
  const pool = poolOf({
    members: [{ upstream: "a" }],
    failureThreshold: 1,
    ejectionCooldownMs: 10_000,
  });
  assert.equal(pool.select(0), "a");
  pool.recordOutcome("a", false, 0);
  assert.equal(pool.select(0), undefined);
  assert.equal(pool.snapshot(0).exhaustedSelections, 1);

  const healthy = poolOf({ members: [{ upstream: "a" }, { upstream: "b" }] });
  assert.equal(healthy.select(0, new Set(["a", "b"])), undefined);
  assert.equal(healthy.snapshot(0).exhaustedSelections, 0);
});

test("pool config validation fails closed; defaults are applied", () => {
  const resolved = resolvePoolConfig({ members: [{ upstream: "a" }] }, "route /x");
  assert.deepEqual(resolved, {
    members: [{ upstream: "a", weight: 1 }],
    strategy: "weighted-round-robin",
    failureThreshold: 3,
    ejectionCooldownMs: 30_000,
    slowStartMs: 30_000,
  });
  const bad: unknown[] = [
    { members: [] },
    { members: [{ upstream: "a" }, { upstream: "a" }] },
    { members: [{ upstream: "a", weight: 0 }] },
    { members: [{ upstream: "a", weight: Number.NaN }] },
    { members: [{ upstream: "" }] },
    { members: [{ upstream: "a", bogus: 1 }] },
    { members: [{ upstream: "a" }], strategy: "random" },
    { members: [{ upstream: "a" }], failureThreshold: 0 },
    { members: [{ upstream: "a" }], failureThreshold: 1.5 },
    { members: [{ upstream: "a" }], ejectionCooldownMs: 0 },
    { members: [{ upstream: "a" }], slowStartMs: -1 },
    { members: [{ upstream: "a" }], bogus: true },
  ];
  for (const cfg of bad) {
    assert.throws(
      () => resolvePoolConfig(cfg as PoolConfig, "route /x"),
      /route \/x/,
      JSON.stringify(cfg),
    );
  }
  // Unknown member upstream is a gateway construction error.
  assert.throws(
    () =>
      new ApiGateway({
        routes: [
          { prefix: "/api", upstream: "a", pool: { members: [{ upstream: "ghost" }] } },
        ],
        upstreams: { a: () => ({ status: 200 }) },
      }),
    (err: unknown) =>
      err instanceof GatewayConfigError && /pool references unknown upstream: ghost/.test(err.message),
  );
});

test("gateway: weighted split, member header, and handler upstreamName", async () => {
  const clock = new FakeClock();
  const a = makeStub();
  const b = makeStub();
  const { gateway, call } = makeGateway(clock, { a, b }, {
    members: [
      { upstream: "a", weight: 3 },
      { upstream: "b", weight: 1 },
    ],
  });
  const members: string[] = [];
  for (let i = 0; i < 8; i += 1) {
    const res = await call();
    assert.equal(res.status, 200);
    members.push(res.headers["x-upstream-member"]!);
  }
  assert.deepEqual(members, ["a", "a", "b", "a", "a", "a", "b", "a"]);
  assert.equal(a.calls[0]!.upstreamName, "a");
  assert.equal(b.calls[0]!.upstreamName, "b");
  const states = gateway.poolStates();
  assert.equal(states.length, 1);
  assert.equal(states[0]!.route, "/api");
  assert.equal(states[0]!.members[0]!.selections, 6);
  assert.equal(states[0]!.members[1]!.selections, 2);
});

test("gateway: ejected member stops receiving traffic", async () => {
  const clock = new FakeClock();
  const a = makeStub(500);
  const b = makeStub(200);
  const { gateway, call } = makeGateway(clock, { a, b }, {
    members: [{ upstream: "a" }, { upstream: "b" }],
    failureThreshold: 2,
    ejectionCooldownMs: 60_000,
  });
  const statuses: number[] = [];
  for (let i = 0; i < 6; i += 1) statuses.push((await call()).status);
  assert.deepEqual(statuses, [500, 200, 500, 200, 200, 200]);
  assert.equal(a.calls.length, 2);
  assert.equal(b.calls.length, 4);
  const memberA = gateway.poolStates()[0]!.members[0]!;
  assert.equal(memberA.state, "ejected");
  assert.equal(memberA.failures, 2);
  assert.equal(memberA.ejections, 1);
});

test("gateway: fully ejected pool is a named 503 that consumes no token", async () => {
  const clock = new FakeClock();
  const a = makeStub(500);
  const { gateway, call } = makeGateway(
    clock,
    { a },
    { members: [{ upstream: "a" }], failureThreshold: 1, ejectionCooldownMs: 30_000, slowStartMs: 0 },
    { rateLimit: { capacity: 2, refillPerSecond: 0.001 } },
  );
  assert.equal((await call()).status, 500);
  const exhausted = await call();
  assert.equal(exhausted.status, 503);
  assert.equal(JSON.parse(exhausted.body as string).error.code, "UPSTREAM_POOL_EXHAUSTED");
  assert.equal(exhausted.headers["retry-after"], "30");
  assert.equal(exhausted.headers["x-pool-state"], "exhausted");
  // A second exhausted answer (not 429) proves the first consumed
  // no bucket token: capacity was 2 and only the proxied call spent one.
  assert.equal((await call()).status, 503);
  assert.equal(a.calls.length, 1);
  const usage = gateway.allUsage()[0]!;
  assert.equal(usage.poolExhaustedRejections, 2);
  assert.equal(usage.proxied, 1);
  assert.equal(
    gateway.usageLog().filter((e) => e.outcome === "upstream_pool_exhausted").length,
    2,
  );
  // After the cooldown the member returns (slow start disabled).
  clock.advance(30_000);
  a.setStatus(200);
  assert.equal((await call()).status, 200);
});

test("gateway: retry moves to a different member and pool judges each attempt", async () => {
  const clock = new FakeClock();
  const a = makeStub(500);
  const b = makeStub(200);
  const { gateway, call, delays } = makeGateway(
    clock,
    { a, b },
    { members: [{ upstream: "a" }, { upstream: "b" }], failureThreshold: 10 },
    { resilience: { maxRetries: 2, retryBaseDelayMs: 100, minSamples: 100 } },
  );
  const res = await call();
  assert.equal(res.status, 200);
  assert.equal(res.headers["x-upstream-member"], "b");
  assert.equal(res.headers["x-gateway-attempts"], "2");
  assert.deepEqual(delays, [100]);
  const snap = gateway.poolStates()[0]!;
  assert.equal(snap.members[0]!.failures, 1);
  assert.equal(snap.members[0]!.consecutiveFailures, 1);
  assert.equal(snap.members[1]!.successes, 1);
  assert.equal(gateway.allUsage()[0]!.upstreamRetries, 1);
});

test("gateway: retries stop when no untried member remains", async () => {
  const clock = new FakeClock();
  const a = makeStub(500);
  const b = makeStub(500);
  const { call, delays } = makeGateway(
    clock,
    { a, b },
    { members: [{ upstream: "a" }, { upstream: "b" }], failureThreshold: 10 },
    { resilience: { maxRetries: 5, retryBaseDelayMs: 100, minSamples: 100 } },
  );
  const res = await call();
  assert.equal(res.status, 500);
  assert.equal(a.calls.length, 1);
  assert.equal(b.calls.length, 1);
  assert.deepEqual(delays, [100]);
});

test("gateway: open breaker keeps its named 503 ahead of pool exhaustion", async () => {
  const clock = new FakeClock();
  const a = makeStub(500);
  const { gateway, call } = makeGateway(
    clock,
    { a },
    { members: [{ upstream: "a" }], failureThreshold: 1, ejectionCooldownMs: 30_000, slowStartMs: 0 },
    {
      resilience: {
        failureRateThreshold: 0.5,
        minSamples: 1,
        windowMs: 60_000,
        cooldownMs: 60_000,
      },
    },
  );
  assert.equal((await call()).status, 500); // ejects member and opens breaker
  const second = await call();
  assert.equal(second.status, 503);
  assert.equal(JSON.parse(second.body as string).error.code, "CIRCUIT_OPEN");
  assert.equal(gateway.allUsage()[0]!.poolExhaustedRejections, 0);
  clock.advance(30_000); // pool cooldown over, breaker still open
  assert.equal(JSON.parse((await call()).body as string).error.code, "CIRCUIT_OPEN");
  clock.advance(30_000); // breaker half-open probe; member healthy again
  a.setStatus(200);
  assert.equal((await call()).status, 200);
});

test("gateway: least-connections routes around a busy member", async () => {
  const clock = new FakeClock();
  const gates: (() => void)[] = [];
  const blocking = (name: string): UpstreamHandler =>
    (req) =>
      new Promise((resolve) => {
        gates.push(() =>
          resolve({ status: 200, body: JSON.stringify({ member: req.upstreamName }) }),
        );
        void name;
      });
  const gateway = new ApiGateway({
    routes: [
      {
        prefix: "/api",
        upstream: "a",
        pool: {
          strategy: "least-connections",
          members: [{ upstream: "a" }, { upstream: "b" }],
        },
      },
    ],
    upstreams: { a: blocking("a"), b: blocking("b") },
    now: clock.now,
    sleep: () => Promise.resolve(),
  });
  gateway.addKey({ apiKey: KEY, allowedPrefixes: ["*"] });
  const tick = () => new Promise((resolve) => setImmediate(resolve));
  const first = gateway.handle({ method: "GET", path: "/api/x", headers: { "x-api-key": KEY } });
  await tick();
  const second = gateway.handle({ method: "GET", path: "/api/x", headers: { "x-api-key": KEY } });
  await tick();
  const third = gateway.handle({ method: "GET", path: "/api/x", headers: { "x-api-key": KEY } });
  await tick();
  const snap = gateway.poolStates()[0]!;
  assert.equal(snap.members[0]!.inFlight, 2); // first + third (tie -> declaration order)
  assert.equal(snap.members[1]!.inFlight, 1); // second routed around busy a
  for (const release of gates) release();
  const bodies = await Promise.all([first, second, third]);
  assert.deepEqual(
    bodies.map((r) => JSON.parse(r.body as string).member),
    ["a", "b", "a"],
  );
});

test("gateway: 4xx counts as member success; timeout counts as failure", async () => {
  const clock = new FakeClock();
  const a = makeStub(404);
  const { gateway, call } = makeGateway(clock, { a }, {
    members: [{ upstream: "a" }],
    failureThreshold: 1,
  });
  assert.equal((await call()).status, 404);
  assert.equal(gateway.poolStates()[0]!.members[0]!.state, "healthy");
  assert.equal((await call()).status, 404);
  assert.equal(a.calls.length, 2);

  const hanging = new ApiGateway({
    routes: [
      {
        prefix: "/api",
        upstream: "a",
        pool: { members: [{ upstream: "a" }], failureThreshold: 1 },
        resilience: { timeoutMs: 1_000, minSamples: 100 },
      },
    ],
    upstreams: { a: () => new Promise(() => {}) },
    now: clock.now,
    sleep: () => Promise.resolve(),
  });
  hanging.addKey({ apiKey: KEY, allowedPrefixes: ["*"] });
  const timedOut = await hanging.handle({
    method: "GET",
    path: "/api/x",
    headers: { "x-api-key": KEY },
  });
  assert.equal(timedOut.status, 504);
  assert.equal(timedOut.headers["x-upstream-member"], "a");
  const member = hanging.poolStates()[0]!.members[0]!;
  assert.equal(member.state, "ejected");
  assert.equal(member.inFlight, 0);
});

test("gateway: cache hit is served while the pool is exhausted", async () => {
  const clock = new FakeClock();
  const a = makeStub(200);
  const { call } = makeGateway(
    clock,
    { a },
    { members: [{ upstream: "a" }], failureThreshold: 1, ejectionCooldownMs: 60_000 },
    { cache: { ttlMs: 60_000 } },
  );
  assert.equal((await call()).status, 200); // stored in cache
  a.setStatus(500);
  assert.equal((await call("POST")).status, 500); // ejects the only member
  const hit = await call();
  assert.equal(hit.status, 200);
  assert.equal(hit.headers["x-cache"], "HIT");
});

test("gateway: admin pools snapshot and resetPool", async () => {
  const clock = new FakeClock();
  const a = makeStub(500);
  const b = makeStub(200);
  const { gateway, call } = makeGateway(clock, { a, b }, {
    members: [{ upstream: "a" }, { upstream: "b" }],
    failureThreshold: 1,
    ejectionCooldownMs: 60_000,
  });
  await call(); // a fails and is ejected
  const denied = await gateway.handle({ method: "GET", path: "/admin/pools" });
  assert.equal(denied.status, 401);
  const admin = await gateway.handle({
    method: "GET",
    path: "/admin/pools",
    headers: { "x-admin-key": "pool-admin-key" },
  });
  assert.equal(admin.status, 200);
  const pools = JSON.parse(admin.body as string).pools;
  assert.equal(pools[0].route, "/api");
  assert.equal(pools[0].members[0].state, "ejected");
  assert.equal(pools[0].ejectedMembers, 1);
  assert.equal(gateway.resetPool("/nope"), false);
  assert.equal(gateway.resetPool("/api"), true);
  const memberA = gateway.poolStates()[0]!.members[0]!;
  assert.equal(memberA.state, "healthy");
  assert.equal(memberA.failures, 0);
  a.setStatus(200);
  const res = await call();
  assert.equal(res.headers["x-upstream-member"], "a");
});

test("gateway: OpenAPI documents the pool-exhaustion 503", async () => {
  const clock = new FakeClock();
  const a = makeStub();
  const { gateway } = makeGateway(clock, { a }, { members: [{ upstream: "a" }] });
  const doc = gateway.openApiDocument() as {
    paths: Record<string, Record<string, { responses: Record<string, { description: string }> }>>;
  };
  const description = doc.paths["/api"]!["get"]!.responses["503"]!.description;
  assert.match(description, /UPSTREAM_POOL_EXHAUSTED/);
  assert.doesNotMatch(description, /CIRCUIT_OPEN/);
});
