import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  cohortBucket,
  GatewayConfigError,
  variantForBucket,
  type CanaryConfig,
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
      return {
        status,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ upstream: req.upstreamName }),
      };
    },
  };
}

function makeGateway(
  clock: FakeClock,
  members: Record<string, Stub>,
  canary: CanaryConfig,
  route: Record<string, unknown> = {},
) {
  const gateway = new ApiGateway({
    routes: [{ prefix: "/api", upstream: "stable", canary, ...route }],
    upstreams: Object.fromEntries(
      Object.entries(members).map(([name, stub]) => [name, stub.handler]),
    ),
    adminKey: "canary-admin-key",
    now: clock.now,
    sleep: async () => {},
  });
  return gateway;
}

function call(gateway: ApiGateway, apiKey: string): Promise<GatewayResponse> {
  return gateway.handle({
    method: "GET",
    path: "/api/ping",
    headers: { "x-api-key": apiKey },
  });
}

test("cohort bucket is deterministic, in range, and salt-sensitive", () => {
  for (let i = 0; i < 500; i++) {
    const bucket = cohortBucket("/api", "/api", `principal-${i}`);
    assert.ok(Number.isInteger(bucket) && bucket >= 0 && bucket < 10_000);
    assert.equal(bucket, cohortBucket("/api", "/api", `principal-${i}`));
  }
  // A different salt re-rolls the cohort namespace.
  const rerolled = Array.from({ length: 50 }, (_, i) =>
    cohortBucket("exp-2", "/api", `principal-${i}`),
  );
  const original = Array.from({ length: 50 }, (_, i) =>
    cohortBucket("/api", "/api", `principal-${i}`),
  );
  assert.notDeepEqual(rerolled, original);
  // Route prefix is part of the assignment: cohorts differ per route.
  assert.notEqual(
    cohortBucket("s", "/api", "principal-1"),
    cohortBucket("s", "/billing", "principal-1"),
  );
});

test("variant threshold honors 0, 100, and fractional percents exactly", () => {
  assert.equal(variantForBucket(0, 0), "stable");
  assert.equal(variantForBucket(9_999, 100), "canary");
  assert.equal(variantForBucket(249, 2.5), "canary");
  assert.equal(variantForBucket(250, 2.5), "stable");
});

test("ramp-up is monotone and rollback removes highest buckets first", () => {
  const principals = Array.from({ length: 300 }, (_, i) => `principal-${i}`);
  const percents = [0, 5, 10, 25, 50, 75, 100];
  let previous = new Set<string>();
  for (const percent of percents) {
    const cohort = new Set(
      principals.filter(
        (id) => variantForBucket(cohortBucket("/api", "/api", id), percent) === "canary",
      ),
    );
    for (const id of previous) {
      assert.ok(cohort.has(id), `${id} left the cohort ramping to ${percent}%`);
    }
    previous = cohort;
  }
  assert.equal(previous.size, principals.length);
});

test("cohort share tracks the percent over many principals", () => {
  let canary = 0;
  for (let i = 0; i < 2000; i++) {
    if (variantForBucket(cohortBucket("/api", "/api", `principal-${i}`), 10) === "canary") {
      canary += 1;
    }
  }
  // Deterministic hash: 202 of 2000 at authoring time; bounds stay loose
  // enough to pin uniformity without pinning the exact hash output.
  assert.ok(canary >= 150 && canary <= 250, `canary cohort ${canary}/2000 at 10%`);
});

test("percent 0 serves stable only; percent 100 serves canary only", async () => {
  const clock = new FakeClock();
  const stable = makeStub();
  const canaryUp = makeStub();
  const gateway = makeGateway(clock, { stable, "api-v2": canaryUp }, {
    upstream: "api-v2",
    percent: 0,
  });
  const key = gateway.addKey({ apiKey: "k-zero-0001", allowedPrefixes: ["*"] });

  const atZero = await call(gateway, "k-zero-0001");
  assert.equal(atZero.status, 200);
  assert.equal(atZero.headers["x-variant"], "stable");
  assert.equal(canaryUp.calls.length, 0);

  assert.equal(gateway.setCanaryPercent("/api", 100), 0);
  const atHundred = await call(gateway, "k-zero-0001");
  assert.equal(atHundred.headers["x-variant"], "canary");
  assert.equal(JSON.parse(atHundred.body as string).upstream, "api-v2");
  assert.equal(stable.calls.length, 1);
  void key;
});

test("the same principal stays on one variant across requests", async () => {
  const clock = new FakeClock();
  const stable = makeStub();
  const canaryUp = makeStub();
  const gateway = makeGateway(clock, { stable, "api-v2": canaryUp }, {
    upstream: "api-v2",
    percent: 50,
  });
  const variants = new Set<string>();
  for (let i = 0; i < 12; i++) {
    const secret = `k-sticky-${i}`;
    const created = gateway.addKey({ apiKey: secret, allowedPrefixes: ["*"] });
    const expected = variantForBucket(
      cohortBucket("/api", "/api", created.principalId),
      50,
    );
    for (let j = 0; j < 3; j++) {
      const res = await call(gateway, secret);
      assert.equal(res.headers["x-variant"], expected);
    }
    variants.add(expected);
  }
  assert.equal(variants.size, 2, "both variants exercised");
});

test("runtime ramp via admin fails closed on invalid percent", async () => {
  const clock = new FakeClock();
  const gateway = makeGateway(clock, { stable: makeStub(), "api-v2": makeStub() }, {
    upstream: "api-v2",
    percent: 10,
  });
  const admin = { "x-admin-key": "canary-admin-key" };

  const ramp = await gateway.handle({
    method: "POST",
    path: "/admin/canary",
    headers: admin,
    body: JSON.stringify({ route: "/api", percent: 25 }),
  });
  assert.equal(ramp.status, 200);
  assert.deepEqual(JSON.parse(ramp.body as string), {
    route: "/api",
    percent: 25,
    previousPercent: 10,
  });

  for (const percent of [101, -1, "50", null]) {
    const bad = await gateway.handle({
      method: "POST",
      path: "/admin/canary",
      headers: admin,
      body: JSON.stringify({ route: "/api", percent }),
    });
    assert.equal(bad.status, 400, `percent ${String(percent)} rejected`);
  }
  assert.throws(() => gateway.setCanaryPercent("/api", Number.NaN), GatewayConfigError);
  assert.equal(gateway.canaryStates()[0]!.percent, 25, "running percent untouched");

  const unknown = await gateway.handle({
    method: "POST",
    path: "/admin/canary",
    headers: admin,
    body: JSON.stringify({ route: "/nope", percent: 5 }),
  });
  assert.equal(unknown.status, 404);
  assert.equal(gateway.setCanaryPercent("/nope", 5), undefined);

  const states = await gateway.handle({
    method: "GET",
    path: "/admin/canary",
    headers: admin,
  });
  const parsed = JSON.parse(states.body as string) as {
    canary: { route: string; stableUpstream: string; canaryUpstream: string }[];
  };
  assert.equal(parsed.canary[0]!.route, "/api");
  assert.equal(parsed.canary[0]!.stableUpstream, "stable");
  assert.equal(parsed.canary[0]!.canaryUpstream, "api-v2");
});

test("per-variant metering recounts requests, errors, usage, and log", async () => {
  const clock = new FakeClock();
  const stable = makeStub();
  const canaryUp = makeStub(500);
  const gateway = makeGateway(clock, { stable, "api-v2": canaryUp }, {
    upstream: "api-v2",
    percent: 100,
  });
  gateway.addKey({ apiKey: "k-meter-001", allowedPrefixes: ["*"] });
  await call(gateway, "k-meter-001");
  await call(gateway, "k-meter-001");
  canaryUp.setStatus(200);
  await call(gateway, "k-meter-001");
  gateway.setCanaryPercent("/api", 0);
  await call(gateway, "k-meter-001");

  const state = gateway.canaryStates()[0]!;
  assert.deepEqual(state.canary, { requests: 3, errors: 2, errorRate: 2 / 3 });
  assert.deepEqual(state.stable, { requests: 1, errors: 0, errorRate: 0 });
  assert.equal(state.rampChanges, 1);
  const usage = gateway.allUsage()[0]!;
  assert.equal(usage.canaryRequests, 3);
  assert.equal(usage.canaryFallbacks, 0);
  const variants = gateway
    .usageLog()
    .filter((entry) => entry.outcome === "proxied")
    .map((entry) => entry.variant);
  assert.deepEqual(variants, ["canary", "canary", "canary", "stable"]);
});

test("fully ejected canary pool answers named 503, never silent stable", async () => {
  const clock = new FakeClock();
  const stable = makeStub();
  const canaryMember = makeStub(500);
  const gateway = makeGateway(clock, { stable, "v2-a": canaryMember }, {
    pool: {
      members: [{ upstream: "v2-a" }],
      failureThreshold: 1,
      ejectionCooldownMs: 60_000,
      slowStartMs: 0,
    },
    percent: 100,
  });
  gateway.addKey({ apiKey: "k-eject-001", allowedPrefixes: ["*"] });

  const first = await call(gateway, "k-eject-001");
  assert.equal(first.status, 500, "the failing attempt itself is proxied");
  assert.equal(first.headers["x-variant"], "canary");

  const second = await call(gateway, "k-eject-001");
  assert.equal(second.status, 503);
  assert.equal(
    (JSON.parse(second.body as string) as { error: { code: string } }).error.code,
    "CANARY_POOL_EXHAUSTED",
  );
  assert.equal(second.headers["x-variant"], "canary");
  assert.equal(stable.calls.length, 0, "stable never silently serves canary traffic");
  const state = gateway.canaryStates()[0]!;
  assert.equal(state.exhaustedRejections, 1);
  assert.equal(state.fallbacks, 0);
  assert.equal(state.canaryPool!.ejectedMembers, 1);
  assert.equal(gateway.allUsage()[0]!.poolExhaustedRejections, 1);
  assert.equal(gateway.usageLog().at(-1)!.outcome, "canary_pool_exhausted");
});

test("explicit fallbackToStable reroutes ejected canary traffic, counted", async () => {
  const clock = new FakeClock();
  const stable = makeStub();
  const canaryMember = makeStub(500);
  const gateway = makeGateway(clock, { stable, "v2-a": canaryMember }, {
    pool: {
      members: [{ upstream: "v2-a" }],
      failureThreshold: 1,
      ejectionCooldownMs: 60_000,
      slowStartMs: 0,
    },
    percent: 100,
    fallbackToStable: true,
  });
  gateway.addKey({ apiKey: "k-fallback", allowedPrefixes: ["*"] });
  await call(gateway, "k-fallback"); // 500, ejects the only canary member
  const rerouted = await call(gateway, "k-fallback");
  assert.equal(rerouted.status, 200);
  assert.equal(rerouted.headers["x-variant"], "stable");
  assert.equal(rerouted.headers["x-canary-fallback"], "true");
  assert.equal(stable.calls.length, 1);
  const state = gateway.canaryStates()[0]!;
  assert.equal(state.fallbacks, 1);
  assert.equal(state.exhaustedRejections, 0);
  assert.equal(state.stable.requests, 1);
  assert.equal(gateway.allUsage()[0]!.canaryFallbacks, 1);
});

test("stable pool and canary upstream compose", async () => {
  const clock = new FakeClock();
  const a = makeStub();
  const b = makeStub();
  const canaryUp = makeStub();
  const gateway = makeGateway(
    clock,
    { stable: a, "stable-b": b, "api-v2": canaryUp },
    { upstream: "api-v2", percent: 0 },
    { pool: { members: [{ upstream: "stable" }, { upstream: "stable-b" }] } },
  );
  gateway.addKey({ apiKey: "k-compose", allowedPrefixes: ["*"] });
  const stableRes = await call(gateway, "k-compose");
  assert.equal(stableRes.headers["x-variant"], "stable");
  assert.ok(stableRes.headers["x-upstream-member"] !== undefined);
  gateway.setCanaryPercent("/api", 100);
  const canaryRes = await call(gateway, "k-compose");
  assert.equal(canaryRes.headers["x-variant"], "canary");
  assert.equal(canaryRes.headers["x-upstream-member"], undefined);
  assert.equal(canaryUp.calls.length, 1);
});

test("response cache partitions by variant across a ramp move", async () => {
  const clock = new FakeClock();
  const stable = makeStub();
  const canaryUp = makeStub();
  const gateway = makeGateway(
    clock,
    { stable, "api-v2": canaryUp },
    { upstream: "api-v2", percent: 0 },
    { cache: { ttlMs: 60_000 } },
  );
  gateway.addKey({ apiKey: "k-cache-001", allowedPrefixes: ["*"] });
  const miss = await call(gateway, "k-cache-001");
  assert.equal(miss.headers["x-cache"], "MISS");
  const hit = await call(gateway, "k-cache-001");
  assert.equal(hit.headers["x-cache"], "HIT");
  assert.equal(hit.headers["x-variant"], "stable");
  gateway.setCanaryPercent("/api", 100);
  const canaryMiss = await call(gateway, "k-cache-001");
  assert.equal(canaryMiss.headers["x-cache"], "MISS", "stable entry not served to canary");
  assert.equal(canaryMiss.headers["x-variant"], "canary");
  assert.equal(canaryUp.calls.length, 1);
});

test("malformed canary declarations fail closed at construction", () => {
  const clock = new FakeClock();
  const members = { stable: makeStub(), "api-v2": makeStub() };
  const bad: CanaryConfig[] = [
    { upstream: "api-v2", pool: { members: [{ upstream: "api-v2" }] }, percent: 10 },
    { percent: 10 },
    { upstream: "api-v2", percent: 101 },
    { upstream: "api-v2", percent: -0.1 },
    { upstream: "api-v2", percent: Number.NaN },
    { upstream: "ghost", percent: 10 },
    { upstream: "stable", percent: 10 },
    { pool: { members: [{ upstream: "ghost" }] }, percent: 10 },
    { upstream: "api-v2", percent: 10, salt: "" },
  ];
  for (const canary of bad) {
    assert.throws(
      () => makeGateway(clock, members, canary),
      GatewayConfigError,
      JSON.stringify(canary),
    );
  }
  assert.throws(
    () =>
      makeGateway(clock, members, {
        upstream: "api-v2",
        percent: 10,
        bogus: true,
      } as CanaryConfig),
    GatewayConfigError,
  );
});

test("OpenAPI documents the canary-exhaustion 503 only without fallback", () => {
  const clock = new FakeClock();
  const pool = { members: [{ upstream: "v2-a" }] };
  const members = { stable: makeStub(), "v2-a": makeStub() };
  const strict = makeGateway(clock, members, { pool, percent: 10 });
  const strictDoc = JSON.stringify(strict.openApiDocument());
  assert.ok(strictDoc.includes("CANARY_POOL_EXHAUSTED"));
  const lax = makeGateway(clock, members, {
    pool,
    percent: 10,
    fallbackToStable: true,
  });
  assert.ok(!JSON.stringify(lax.openApiDocument()).includes("CANARY_POOL_EXHAUSTED"));
});

test("resetCanary zeroes metering and keeps the running percent", async () => {
  const clock = new FakeClock();
  const gateway = makeGateway(clock, { stable: makeStub(), "api-v2": makeStub() }, {
    upstream: "api-v2",
    percent: 100,
  });
  gateway.addKey({ apiKey: "k-reset-001", allowedPrefixes: ["*"] });
  await call(gateway, "k-reset-001");
  assert.equal(gateway.resetCanary("/api"), true);
  assert.equal(gateway.resetCanary("/nope"), false);
  const state = gateway.canaryStates()[0]!;
  assert.equal(state.percent, 100);
  assert.equal(state.canary.requests, 0);
});
