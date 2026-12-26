import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  GatewayConfigError,
  isIdempotentMethod,
  retryDelayMs,
  DEFAULT_RESILIENCE,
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

/** Instant, recording sleep: timeouts fire immediately, backoff is exact. */
function makeSleep() {
  const delays: number[] = [];
  return {
    delays,
    sleep: (ms: number): Promise<void> => {
      delays.push(ms);
      return Promise.resolve();
    },
  };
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
      return { status, body: JSON.stringify({ upstreamPath: req.upstreamPath }) };
    },
  };
}

const KEY = "resilience-key-0001";

/**
 * Gateway with one resilience-enabled route. Defaults: breaker judges 4
 * samples at 50%, 30s cooldown, generous rate limit and abuse window so
 * only the breaker speaks.
 */
function makeGateway(
  clock: FakeClock,
  stub: Stub,
  resilience: GatewayOptions["resilience"] = {},
  overrides: Partial<GatewayOptions> = {},
) {
  const { sleep, delays } = makeSleep();
  const gateway = new ApiGateway({
    routes: [
      {
        prefix: "/api",
        upstream: "api",
        resilience: {
          failureRateThreshold: 0.5,
          minSamples: 4,
          windowMs: 60_000,
          cooldownMs: 30_000,
          ...resilience,
        },
      },
    ],
    upstreams: { api: stub.handler },
    adminKey: "test-admin-key",
    abuse: { windowMs: 600_000, burstLimit: 10_000, errorMinSamples: 10_000 },
    now: clock.now,
    sleep,
    random: () => 0,
    ...overrides,
  });
  const key = gateway.addKey({ apiKey: KEY, allowedPrefixes: ["*"] });
  const call = (method = "GET") =>
    gateway.handle({ method, path: "/api/x", headers: { "x-api-key": KEY } });
  return { gateway, key, call, delays };
}

function errorCode(res: GatewayResponse): string {
  return (JSON.parse(res.body as string) as { error: { code: string } }).error.code;
}

// ------------------------------------------------------------ circuit open

test("failure rate at the threshold opens the breaker; the tripping response still proxies", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { gateway, call } = makeGateway(clock, stub);
  stub.setSequence([500, 500, 200, 500]); // 3/4 = 0.75 >= 0.5 after sample 4
  assert.equal((await call()).status, 500);
  assert.equal((await call()).status, 500);
  assert.equal((await call()).status, 200);
  const tripping = await call();
  assert.equal(tripping.status, 500);
  assert.equal(tripping.headers["x-circuit-state"], "open");
  const snap = gateway.circuitStates()[0];
  assert.equal(snap?.state, "open");
  assert.equal(snap?.opens, 1);
  assert.equal(snap?.windowSamples, 0); // window cleared on open
});

test("below minSamples the breaker stays closed even at 100% failures", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { gateway, call } = makeGateway(clock, stub);
  stub.setStatus(500);
  for (let i = 0; i < 3; i += 1) assert.equal((await call()).status, 500);
  assert.equal(gateway.circuitStates()[0]?.state, "closed");
  assert.equal(stub.calls.length, 3);
});

test("open breaker fast-fails 503 CIRCUIT_OPEN without touching the upstream or burning tokens", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { gateway, key, call } = makeGateway(clock, stub);
  stub.setStatus(500);
  for (let i = 0; i < 4; i += 1) await call();
  assert.equal(stub.calls.length, 4);

  const rejected = await call();
  assert.equal(rejected.status, 503);
  assert.equal(errorCode(rejected), "CIRCUIT_OPEN");
  assert.equal(rejected.headers["retry-after"], "30");
  assert.equal(rejected.headers["x-circuit-state"], "open");
  assert.equal(stub.calls.length, 4, "upstream must not be called while open");

  const usage = gateway.usageFor(key.id);
  assert.equal(usage?.circuitOpenRejections, 1);
  assert.equal(usage?.proxied, 4, "fast-fails are not proxied");
  assert.equal(usage?.rateLimited, 0, "fast-fails do not consume rate tokens");
  assert.equal(gateway.circuitStates()[0]?.fastFailures, 1);
  const outcomes = gateway.usageLog().map((e) => e.outcome);
  assert.equal(outcomes[outcomes.length - 1], "circuit_open");
});

test("failure window slides: stale failures stop counting toward the rate", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { gateway, call } = makeGateway(clock, stub, { windowMs: 10_000 });
  stub.setStatus(500);
  for (let i = 0; i < 3; i += 1) await call();
  clock.advance(10_001); // first three samples leave the window
  await call(); // only one sample in window now: below minSamples
  const snap = gateway.circuitStates()[0];
  assert.equal(snap?.state, "closed");
  assert.equal(snap?.windowSamples, 1);
  assert.equal(snap?.windowFailures, 1);
});

test("4xx responses count as successes, not failures", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { gateway, call } = makeGateway(clock, stub);
  stub.setStatus(404);
  for (let i = 0; i < 6; i += 1) assert.equal((await call()).status, 404);
  const snap = gateway.circuitStates()[0];
  assert.equal(snap?.state, "closed");
  assert.equal(snap?.windowFailures, 0);
});

// ------------------------------------------------------------- half-open

async function openBreaker(call: () => Promise<GatewayResponse>): Promise<void> {
  for (let i = 0; i < 4; i += 1) await call();
}

test("after cooldown a successful probe closes the breaker", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { gateway, call } = makeGateway(clock, stub);
  stub.setStatus(500);
  await openBreaker(call);
  clock.advance(29_999);
  assert.equal((await call()).status, 503, "still cooling down");
  clock.advance(1); // exactly at cooldown expiry: probe admitted
  stub.setStatus(200);
  const probe = await call();
  assert.equal(probe.status, 200);
  assert.equal(probe.headers["x-circuit-state"], "closed");
  assert.equal(gateway.circuitStates()[0]?.probes, 1);
  assert.equal((await call()).status, 200);
  assert.equal(stub.calls.length, 6);
});

test("a failing probe re-opens the breaker with a fresh cooldown", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { gateway, call } = makeGateway(clock, stub);
  stub.setStatus(500);
  await openBreaker(call);
  clock.advance(30_000);
  assert.equal((await call()).status, 500, "probe reaches the upstream and fails");
  assert.equal(gateway.circuitStates()[0]?.state, "open");
  assert.equal(gateway.circuitStates()[0]?.opens, 2);
  const callsAfterProbe = stub.calls.length;
  assert.equal((await call()).status, 503);
  assert.equal(stub.calls.length, callsAfterProbe);
  clock.advance(30_000); // fresh cooldown from the failed probe
  stub.setStatus(200);
  assert.equal((await call()).status, 200);
  assert.equal(gateway.circuitStates()[0]?.state, "closed");
});

test("half-open probe gate: second request during an in-flight probe gets 503", async () => {
  const clock = new FakeClock();
  const { sleep } = makeSleep();
  let mode: "fail" | "block" = "fail";
  let releaseProbe: ((v: { status: number; body: string }) => void) | undefined;
  let calls = 0;
  const handler: UpstreamHandler = () => {
    calls += 1;
    if (mode === "fail") return { status: 500, body: "boom" };
    return new Promise((resolve) => {
      releaseProbe = resolve;
    });
  };
  const gateway = new ApiGateway({
    routes: [
      {
        prefix: "/api",
        upstream: "api",
        resilience: { failureRateThreshold: 0.5, minSamples: 4, cooldownMs: 30_000 },
      },
    ],
    upstreams: { api: handler },
    abuse: { windowMs: 600_000, burstLimit: 10_000, errorMinSamples: 10_000 },
    now: clock.now,
    sleep,
    random: () => 0,
  });
  gateway.addKey({ apiKey: KEY, allowedPrefixes: ["*"] });
  const call = () =>
    gateway.handle({ method: "GET", path: "/api/x", headers: { "x-api-key": KEY } });
  for (let i = 0; i < 4; i += 1) await call();
  assert.equal(gateway.circuitStates()[0]?.state, "open");

  clock.advance(30_000);
  mode = "block";
  const probePromise = call(); // admitted as the probe, hangs upstream
  const concurrent = await call();
  assert.equal(concurrent.status, 503);
  assert.equal(errorCode(concurrent), "CIRCUIT_OPEN");
  assert.equal(calls, 5, "only the probe reached the upstream");

  releaseProbe!({ status: 200, body: "ok" });
  assert.equal((await probePromise).status, 200);
  assert.equal(gateway.circuitStates()[0]?.state, "closed");
});

// ---------------------------------------------------------------- timeout

test("timeout aborts the attempt signal and returns 504 UPSTREAM_TIMEOUT", async () => {
  const clock = new FakeClock();
  const { sleep } = makeSleep();
  let seenSignal: AbortSignal | undefined;
  const handler: UpstreamHandler = (req) => {
    seenSignal = req.signal;
    return new Promise(() => undefined); // hangs forever
  };
  const gateway = new ApiGateway({
    routes: [
      {
        prefix: "/api",
        upstream: "api",
        resilience: { timeoutMs: 50, minSamples: 4 },
      },
    ],
    upstreams: { api: handler },
    abuse: { windowMs: 600_000, burstLimit: 10_000, errorMinSamples: 10_000 },
    now: clock.now,
    sleep,
    random: () => 0,
  });
  const key = gateway.addKey({ apiKey: KEY, allowedPrefixes: ["*"] });
  const res = await gateway.handle({
    method: "GET",
    path: "/api/x",
    headers: { "x-api-key": KEY },
  });
  assert.equal(res.status, 504);
  assert.equal(errorCode(res), "UPSTREAM_TIMEOUT");
  assert.equal(seenSignal?.aborted, true, "gateway must abort the attempt signal");
  const usage = gateway.usageFor(key.id);
  assert.equal(usage?.upstreamTimeouts, 1);
  assert.equal(usage?.upstreamErrors, 1);
  assert.equal(usage?.proxied, 1);
  assert.equal(gateway.circuitStates()[0]?.windowFailures, 1, "timeout counts as a failure");
});

test("a fast upstream beats the timeout race and is not aborted", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { call } = makeGateway(clock, stub, { timeoutMs: 50 });
  const res = await call();
  assert.equal(res.status, 200);
  assert.equal(stub.calls[0]?.signal.aborted, false);
});

// ------------------------------------------------------------------ retry

test("idempotent GET retries 5xx with exact exponential backoff, then succeeds", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { gateway, key, call, delays } = makeGateway(clock, stub, {
    maxRetries: 2,
    retryBaseDelayMs: 100,
    retryMaxDelayMs: 2_000,
  });
  stub.setSequence([500, 500, 200]);
  const res = await call();
  assert.equal(res.status, 200);
  assert.equal(res.headers["x-gateway-attempts"], "3");
  assert.equal(stub.calls.length, 3);
  assert.deepEqual(delays, [100, 200]);
  const usage = gateway.usageFor(key.id);
  assert.equal(usage?.upstreamRetries, 2);
  assert.equal(usage?.proxied, 1, "retries are one proxied request");
  assert.equal(usage?.upstreamErrors, 0, "final outcome was success");
  assert.equal(gateway.circuitStates()[0]?.windowSamples, 1, "breaker judges final outcome");
  assert.equal(gateway.circuitStates()[0]?.windowFailures, 0);
});

test("non-idempotent POST is never retried", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { call, delays } = makeGateway(clock, stub, { maxRetries: 3 });
  stub.setStatus(500);
  const res = await call("POST");
  assert.equal(res.status, 500);
  assert.equal(stub.calls.length, 1);
  assert.deepEqual(delays, []);
});

test("4xx responses are not retried", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { call } = makeGateway(clock, stub, { maxRetries: 3 });
  stub.setStatus(404);
  assert.equal((await call()).status, 404);
  assert.equal(stub.calls.length, 1);
});

test("retry cap: attempts stop at maxRetries and the final 5xx is returned", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { gateway, call, delays } = makeGateway(clock, stub, {
    maxRetries: 2,
    retryBaseDelayMs: 100,
    retryMaxDelayMs: 150,
  });
  stub.setStatus(503);
  const res = await call();
  assert.equal(res.status, 503);
  assert.equal(stub.calls.length, 3);
  assert.deepEqual(delays, [100, 150], "second delay capped at retryMaxDelayMs");
  assert.equal(gateway.circuitStates()[0]?.windowFailures, 1);
});

test("a timed-out idempotent attempt is retried and can recover", async () => {
  const clock = new FakeClock();
  const { sleep, delays } = makeSleep();
  let calls = 0;
  const handler: UpstreamHandler = () => {
    calls += 1;
    if (calls === 1) return new Promise(() => undefined); // hangs -> timeout
    return { status: 200, body: "recovered" };
  };
  const gateway = new ApiGateway({
    routes: [
      {
        prefix: "/api",
        upstream: "api",
        resilience: { timeoutMs: 50, maxRetries: 1, retryBaseDelayMs: 100 },
      },
    ],
    upstreams: { api: handler },
    abuse: { windowMs: 600_000, burstLimit: 10_000, errorMinSamples: 10_000 },
    now: clock.now,
    sleep,
    random: () => 0,
  });
  gateway.addKey({ apiKey: KEY, allowedPrefixes: ["*"] });
  const res = await gateway.handle({
    method: "GET",
    path: "/api/x",
    headers: { "x-api-key": KEY },
  });
  assert.equal(res.status, 200);
  assert.equal(calls, 2);
  // Per attempt: attempt 1 schedules its 50ms timeout (fires), backoff
  // sleeps 100ms, attempt 2 schedules its own 50ms timeout (upstream wins).
  assert.deepEqual(delays, [50, 100, 50]);
});

test("thrown upstream errors are retried for idempotent methods", async () => {
  const clock = new FakeClock();
  const { sleep } = makeSleep();
  let calls = 0;
  const handler: UpstreamHandler = () => {
    calls += 1;
    if (calls < 3) throw new Error("connection reset");
    return { status: 200, body: "ok" };
  };
  const gateway = new ApiGateway({
    routes: [
      { prefix: "/api", upstream: "api", resilience: { maxRetries: 5, retryBaseDelayMs: 10 } },
    ],
    upstreams: { api: handler },
    abuse: { windowMs: 600_000, burstLimit: 10_000, errorMinSamples: 10_000 },
    now: clock.now,
    sleep,
    random: () => 0,
  });
  gateway.addKey({ apiKey: KEY, allowedPrefixes: ["*"] });
  const res = await gateway.handle({
    method: "GET",
    path: "/api/x",
    headers: { "x-api-key": KEY },
  });
  assert.equal(res.status, 200);
  assert.equal(calls, 3);
});

// ------------------------------------------------------- admin + metering

test("admin /admin/circuits exposes breaker state; resetCircuit closes it", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { gateway, call } = makeGateway(clock, stub);
  stub.setStatus(500);
  await openBreaker(call);
  await call(); // fast-fail

  const res = await gateway.handle({
    method: "GET",
    path: "/admin/circuits",
    headers: { "x-admin-key": "test-admin-key" },
  });
  assert.equal(res.status, 200);
  const circuits = (
    JSON.parse(res.body as string) as {
      circuits: { route: string; state: string; fastFailures: number; opens: number }[];
    }
  ).circuits;
  assert.equal(circuits.length, 1);
  assert.equal(circuits[0]?.route, "/api");
  assert.equal(circuits[0]?.state, "open");
  assert.equal(circuits[0]?.fastFailures, 1);
  assert.equal(circuits[0]?.opens, 1);

  assert.equal(gateway.resetCircuit("/api"), true);
  assert.equal(gateway.resetCircuit("/nope"), false);
  stub.setStatus(200);
  assert.equal((await call()).status, 200);
});

test("routes without resilience keep legacy single-attempt behavior and no circuit headers", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const gateway = new ApiGateway({
    routes: [{ prefix: "/api", upstream: "api" }],
    upstreams: { api: stub.handler },
    abuse: { windowMs: 600_000, burstLimit: 10_000, errorMinSamples: 10_000 },
    now: clock.now,
  });
  gateway.addKey({ apiKey: KEY, allowedPrefixes: ["*"] });
  stub.setStatus(500);
  for (let i = 0; i < 6; i += 1) {
    const res = await gateway.handle({
      method: "GET",
      path: "/api/x",
      headers: { "x-api-key": KEY },
    });
    assert.equal(res.status, 500);
    assert.equal(res.headers["x-circuit-state"], undefined);
  }
  assert.equal(stub.calls.length, 6);
  assert.deepEqual(gateway.circuitStates(), []);
});

test("gateway-level resilience enables breakers on all routes; route fields override", async () => {
  const clock = new FakeClock();
  const stub = makeStub();
  const { sleep } = makeSleep();
  const gateway = new ApiGateway({
    routes: [
      { prefix: "/api", upstream: "api" },
      { prefix: "/billing", upstream: "api", resilience: { minSamples: 2 } },
    ],
    upstreams: { api: stub.handler },
    resilience: { failureRateThreshold: 0.5, minSamples: 4, cooldownMs: 30_000 },
    abuse: { windowMs: 600_000, burstLimit: 10_000, errorMinSamples: 10_000 },
    now: clock.now,
    sleep,
    random: () => 0,
  });
  gateway.addKey({ apiKey: KEY, allowedPrefixes: ["*"] });
  stub.setStatus(500);
  const callPath = (path: string) =>
    gateway.handle({ method: "GET", path, headers: { "x-api-key": KEY } });
  await callPath("/billing/x");
  await callPath("/billing/x"); // minSamples=2 override: opens already
  assert.equal((await callPath("/billing/x")).status, 503);
  assert.equal((await callPath("/api/x")).status, 500, "/api breaker still closed at 1 sample");
  const states = gateway.circuitStates();
  assert.equal(states.length, 2);
  assert.equal(states.find((s) => s.route === "/billing")?.state, "open");
  assert.equal(states.find((s) => s.route === "/api")?.state, "closed");
});

// -------------------------------------------------------------- validation

test("invalid resilience configuration fails closed", () => {
  const stub = makeStub();
  const base: GatewayOptions = {
    routes: [{ prefix: "/api", upstream: "api" }],
    upstreams: { api: stub.handler },
  };
  const bad: GatewayOptions["resilience"][] = [
    { failureRateThreshold: 0 },
    { failureRateThreshold: 1.5 },
    { minSamples: 0 },
    { minSamples: 1.5 },
    { windowMs: 0 },
    { cooldownMs: -1 },
    { timeoutMs: 0 },
    { maxRetries: -1 },
    { maxRetries: 0.5 },
    { retryBaseDelayMs: -5 },
    { retryBaseDelayMs: 500, retryMaxDelayMs: 100 },
  ];
  for (const resilience of bad) {
    assert.throws(
      () => new ApiGateway({ ...base, ...(resilience === undefined ? {} : { resilience }) }),
      GatewayConfigError,
    );
  }
  assert.throws(
    () =>
      new ApiGateway({
        ...base,
        routes: [{ prefix: "/api", upstream: "api", resilience: { timeoutMs: Number.NaN } }],
      }),
    GatewayConfigError,
  );
});

test("retryDelayMs: exponential growth, cap, and jitter bounds", () => {
  const cfg = { ...DEFAULT_RESILIENCE, retryBaseDelayMs: 100, retryMaxDelayMs: 250 };
  assert.equal(retryDelayMs(cfg, 0, () => 0), 100);
  assert.equal(retryDelayMs(cfg, 1, () => 0), 200);
  assert.equal(retryDelayMs(cfg, 2, () => 0), 250);
  assert.equal(retryDelayMs(cfg, 0, () => 0.999), 199);
  assert.equal(isIdempotentMethod("get"), true);
  assert.equal(isIdempotentMethod("DELETE"), true);
  assert.equal(isIdempotentMethod("POST"), false);
  assert.equal(isIdempotentMethod("PATCH"), false);
});
