import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  FairQueueScheduler,
  GatewayConfigError,
  resolveFairQueueConfig,
  type FairQueueAdmission,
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

const tick = (): Promise<void> =>
  new Promise((resolve) => setImmediate(resolve));

async function withTimeout<T>(promise: Promise<T>, ms = 2000): Promise<T> {
  return Promise.race([
    promise,
    new Promise<T>((_, reject) =>
      setTimeout(() => reject(new Error("timed out (slot leaked?)")), ms),
    ),
  ]);
}

function scheduler(config: Parameters<typeof resolveFairQueueConfig>[0]) {
  return new FairQueueScheduler(resolveFairQueueConfig(config));
}

async function admitted(
  promise: Promise<FairQueueAdmission>,
): Promise<Extract<FairQueueAdmission, { admitted: true }>> {
  const result = await withTimeout(promise);
  assert.equal(result.admitted, true);
  return result as Extract<FairQueueAdmission, { admitted: true }>;
}

test("fair-queue config fails closed on malformed declarations", () => {
  const bad: unknown[] = [
    { maxConcurrent: 0 },
    { maxConcurrent: 1.5 },
    { maxConcurrent: 2, perTenantMaxConcurrent: 3 },
    { maxConcurrent: 2, perTenantQueueLimit: -1 },
    { maxConcurrent: 2, defaultWeight: 0 },
    { maxConcurrent: 2, weights: { acme: -1 } },
    { maxConcurrent: 2, weights: { acme: Number.NaN } },
    { maxConcurrent: 2, weights: { "": 1 } },
    { maxConcurrent: 2, starvationThresholdMs: 0 },
    { maxConcurrent: 2, typoField: true },
  ];
  for (const config of bad) {
    assert.throws(
      () =>
        new ApiGateway({
          routes: [{ prefix: "/api", upstream: "api" }],
          upstreams: { api: () => ({ status: 200, body: "ok" }) },
          fairQueue: config as never,
        }),
      GatewayConfigError,
      JSON.stringify(config),
    );
  }
  const resolved = resolveFairQueueConfig({ maxConcurrent: 4 });
  assert.equal(resolved.perTenantMaxConcurrent, 4);
  assert.equal(resolved.perTenantQueueLimit, 100);
  assert.equal(resolved.defaultWeight, 1);
  assert.equal(resolved.starvationThresholdMs, 30_000);
});

test("weighted scheduling admits in weight ratio under contention (3:1)", async () => {
  const clock = new FakeClock();
  const queue = scheduler({ maxConcurrent: 1, weights: { acme: 3, beta: 1 } });
  const blocker = await admitted(queue.acquire("acme", clock.now));
  const order: string[] = [];
  const pending: Promise<void>[] = [];
  for (let i = 1; i <= 8; i += 1) {
    for (const tenant of ["acme", "beta"] as const) {
      const label = `${tenant}${i}`;
      pending.push(
        queue.acquire(tenant, clock.now).then((result) => {
          assert.equal(result.admitted, true);
          order.push(label);
          if (result.admitted) result.release();
        }),
      );
    }
  }
  blocker.release();
  await withTimeout(Promise.all(pending));
  // Finish tags: acme 2/3,1,4/3,5/3,2,... beta 1,2,3,... merged by
  // smallest finish tag (ties by arrival) gives exactly 6 acme : 2
  // beta in the first eight queued admissions.
  assert.deepEqual(order.slice(0, 8), [
    "acme1",
    "beta1",
    "acme2",
    "acme3",
    "acme4",
    "beta2",
    "acme5",
    "acme6",
  ]);
  const snap = queue.snapshot(clock.now());
  const acme = snap.tenants.find((t) => t.tenantId === "acme")!;
  const beta = snap.tenants.find((t) => t.tenantId === "beta")!;
  assert.equal(acme.expectedShare, 0.75);
  assert.equal(beta.expectedShare, 0.25);
});

test("a noisy neighbor's burst does not starve another tenant", async () => {
  const clock = new FakeClock();
  const queue = scheduler({ maxConcurrent: 1 });
  const blocker = await admitted(queue.acquire("acme", clock.now));
  const order: string[] = [];
  const pending: Promise<void>[] = [];
  const enqueue = (label: string, tenant: string) => {
    pending.push(
      queue.acquire(tenant, clock.now).then((result) => {
        order.push(label);
        if (result.admitted) result.release();
      }),
    );
  };
  for (let i = 1; i <= 5; i += 1) enqueue(`acme${i}`, "acme");
  enqueue("beta1", "beta");
  blocker.release();
  await withTimeout(Promise.all(pending));
  // Global FIFO would serve all five acme requests first; WFQ puts
  // beta (finish tag 1) ahead of acme's queued tags (2..6).
  assert.equal(order[0], "beta1");
  assert.deepEqual(order.slice(1), ["acme1", "acme2", "acme3", "acme4", "acme5"]);
});

test("global and per-tenant concurrency caps compose, work-conserving", async () => {
  const clock = new FakeClock();
  const queue = scheduler({ maxConcurrent: 3, perTenantMaxConcurrent: 1 });
  const flags = new Map<string, boolean>();
  const track = (label: string, tenant: string) => {
    const promise = queue.acquire(tenant, clock.now);
    void promise.then(() => flags.set(label, true));
    return promise;
  };
  const acme1 = await admitted(track("acme1", "acme"));
  const acme2Promise = track("acme2", "acme"); // capped per-tenant
  const beta1 = await admitted(track("beta1", "beta")); // free slot used
  const gamma1 = await admitted(track("gamma1", "gamma"));
  const delta1Promise = track("delta1", "delta"); // global cap reached
  await tick();
  assert.equal(flags.get("acme2"), undefined);
  assert.equal(flags.get("delta1"), undefined);
  const snap = queue.snapshot(clock.now());
  assert.equal(snap.inflight, 3);
  assert.equal(snap.queued, 2);

  // Freeing beta's slot admits delta (acme is still per-tenant capped).
  beta1.release();
  const delta1 = await admitted(delta1Promise);
  await tick();
  assert.equal(flags.get("acme2"), undefined);

  acme1.release();
  const acme2 = await admitted(acme2Promise);
  gamma1.release();
  delta1.release();
  acme2.release();
  assert.equal(queue.snapshot(clock.now()).inflight, 0);
});

test("queue overflow is a named rejection; queue limit 0 means no waiting", async () => {
  const clock = new FakeClock();
  const queue = scheduler({ maxConcurrent: 1, perTenantQueueLimit: 1 });
  const blocker = await admitted(queue.acquire("acme", clock.now));
  const queuedPromise = queue.acquire("acme", clock.now);
  const overflow = await queue.acquire("acme", clock.now);
  assert.deepEqual(overflow, {
    admitted: false,
    code: "TENANT_QUEUE_FULL",
    queued: 1,
    queueLimit: 1,
  });
  // Another tenant has its own queue and is unaffected.
  const betaPromise = queue.acquire("beta", clock.now);
  blocker.release();
  const beta = await admitted(betaPromise); // finish tag 1 beats acme's 2
  beta.release();
  const queued = await admitted(queuedPromise);
  queued.release();
  const acme = queue
    .snapshot(clock.now())
    .tenants.find((t) => t.tenantId === "acme")!;
  assert.equal(acme.rejected, 1);
  assert.equal(acme.admitted, 2);

  const noWait = scheduler({ maxConcurrent: 1, perTenantQueueLimit: 0 });
  const held = await admitted(noWait.acquire("acme", clock.now));
  const shed = await noWait.acquire("beta", clock.now);
  assert.equal(shed.admitted, false);
  held.release();
});

test("an idle tenant banks no credit for its absence", async () => {
  const clock = new FakeClock();
  const queue = scheduler({ maxConcurrent: 1 });
  let current = await admitted(queue.acquire("acme", clock.now));
  const queued: Promise<FairQueueAdmission>[] = [];
  for (let i = 0; i < 4; i += 1) queued.push(queue.acquire("acme", clock.now));
  // Drain the acme queue one by one; virtual time advances to 4.
  for (const promise of queued) {
    current.release();
    current = await admitted(promise);
  }
  // Beta returns after being idle: its tags start at virtual time,
  // so two beta requests do not both jump ahead of one acme request
  // queued between them.
  const order: string[] = [];
  const track = (label: string, tenant: string) =>
    queue.acquire(tenant, clock.now).then((result) => {
      order.push(label);
      if (result.admitted) result.release();
    });
  const pending = [track("beta1", "beta"), track("acme-next", "acme"), track("beta2", "beta")];
  current.release();
  await withTimeout(Promise.all(pending));
  assert.deepEqual(order, ["beta1", "acme-next", "beta2"]);
});

test("per-tenant FIFO is strict and release is idempotent", async () => {
  const clock = new FakeClock();
  const queue = scheduler({ maxConcurrent: 1 });
  const blocker = await admitted(queue.acquire("gamma", clock.now));
  const order: string[] = [];
  const track = (label: string, tenant: string) =>
    queue.acquire(tenant, clock.now).then((result) => {
      order.push(label);
      return result;
    });
  const a1 = track("acme1", "acme");
  const b1 = track("beta1", "beta");
  const a2 = track("acme2", "acme");
  blocker.release();
  blocker.release(); // must not admit a second request
  await tick();
  assert.equal(order.length, 1);
  assert.equal(queue.snapshot(clock.now()).inflight, 1);
  for (const promise of [a1, b1, a2]) {
    const result = await admitted(promise);
    result.release();
    await tick();
  }
  assert.ok(order.indexOf("acme1") < order.indexOf("acme2"));
});

test("starvation reporting and wait statistics use the caller clock", async () => {
  const clock = new FakeClock();
  const queue = scheduler({ maxConcurrent: 1, starvationThresholdMs: 5000 });
  const blocker = await admitted(queue.acquire("acme", clock.now));
  const betaPromise = queue.acquire("beta", clock.now);
  clock.advance(4999);
  let snap = queue.snapshot(clock.now());
  let beta = snap.tenants.find((t) => t.tenantId === "beta")!;
  assert.equal(beta.oldestQueuedWaitMs, 4999);
  assert.equal(beta.starving, false);
  assert.deepEqual(snap.starvingTenants, []);
  clock.advance(1); // exactly at the threshold counts as starving
  snap = queue.snapshot(clock.now());
  beta = snap.tenants.find((t) => t.tenantId === "beta")!;
  assert.equal(beta.starving, true);
  assert.deepEqual(snap.starvingTenants, ["beta"]);

  blocker.release();
  const betaAdmission = await admitted(betaPromise);
  assert.equal(betaAdmission.waitedMs, 5000);
  betaAdmission.release();
  snap = queue.snapshot(clock.now());
  beta = snap.tenants.find((t) => t.tenantId === "beta")!;
  assert.equal(beta.totalWaitMs, 5000);
  assert.equal(beta.maxWaitMs, 5000);
  assert.equal(beta.averageWaitMs, 5000);
  assert.equal(beta.throughputShare, 0.5);
  assert.equal(snap.queued, 0);
});

// ------------------------------------------------------------- gateway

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
    tenants: [{ id: "acme" }, { id: "beta" }, { id: "gamma" }],
    now: clock.now,
    ...overrides,
  });
  const keyFor = (tenantId: string) =>
    gateway.createKey({ allowedPrefixes: ["*"], tenantId }).apiKey;
  return { gateway, calls: () => calls, keyFor };
}

function errorCode(res: GatewayResponse): string {
  return (JSON.parse(res.body as string) as { error: { code: string } }).error
    .code;
}

const call = (gateway: ApiGateway, apiKey: string, path = "/api/x") =>
  gateway.handle({ method: "GET", path, headers: { "x-api-key": apiKey } });

/** Upstream that blocks until the test releases each request. */
function gatedUpstream() {
  const started: string[] = [];
  const gates: (() => void)[] = [];
  const handler: UpstreamHandler = (req) => {
    started.push(`${req.tenantId}${req.upstreamPath}`);
    return new Promise((resolve) => {
      gates.push(() => resolve({ status: 200, body: "ok" }));
    });
  };
  return {
    handler,
    started,
    releaseNext: () => gates.shift()?.(),
    pending: () => gates.length,
  };
}

test("gateway: noisy tenant queues behind fair scheduling, wait header reported", async () => {
  const clock = new FakeClock();
  const gated = gatedUpstream();
  const { gateway, keyFor } = makeGateway(
    clock,
    { fairQueue: { maxConcurrent: 1 } },
    gated.handler,
  );
  const acme = keyFor("acme");
  const beta = keyFor("beta");
  const responses = [
    call(gateway, acme, "/api/a0"),
    call(gateway, acme, "/api/a1"),
    call(gateway, acme, "/api/a2"),
    call(gateway, acme, "/api/a3"),
    call(gateway, beta, "/api/b1"),
  ];
  await tick();
  assert.deepEqual(gated.started, ["acme/a0"]);
  clock.advance(250);
  gated.releaseNext(); // a0 done -> beta admitted next, not acme/a1
  await tick();
  assert.deepEqual(gated.started, ["acme/a0", "beta/b1"]);
  while (gated.pending() > 0) {
    gated.releaseNext();
    await tick();
  }
  const settled = await withTimeout(Promise.all(responses));
  assert.ok(settled.every((res) => res.status === 200));
  assert.equal(settled[0]!.headers["x-queue-wait-ms"], "0");
  assert.equal(settled[4]!.headers["x-queue-wait-ms"], "250");
  assert.equal(settled[4]!.headers["x-queue-tenant"], "beta");
  const snap = gateway.fairQueueStats();
  assert.equal(snap.enabled, true);
  assert.equal(snap.inflight, 0);
  assert.equal(snap.queued, 0);
});

test("gateway: TENANT_QUEUE_FULL sheds by name and consumes no quota", async () => {
  const clock = new FakeClock();
  const gated = gatedUpstream();
  const { gateway, keyFor } = makeGateway(
    clock,
    {
      fairQueue: { maxConcurrent: 1, perTenantQueueLimit: 1 },
      tenants: [
        { id: "acme", quota: { limit: 10, windowMs: 60_000 } },
        { id: "beta" },
      ],
    },
    gated.handler,
  );
  const acme = keyFor("acme");
  const first = call(gateway, acme, "/api/a0");
  const second = call(gateway, acme, "/api/a1");
  await tick();
  const shed = await call(gateway, acme, "/api/a2");
  assert.equal(shed.status, 429);
  assert.equal(errorCode(shed), "TENANT_QUEUE_FULL");
  assert.equal(shed.headers["retry-after"], "1");
  const body = JSON.parse(shed.body as string) as {
    queue: { tenantId: string; queued: number; queueLimit: number };
  };
  assert.deepEqual(body.queue, { tenantId: "acme", queued: 1, queueLimit: 1 });

  gated.releaseNext();
  await tick();
  gated.releaseNext();
  await withTimeout(Promise.all([first, second]));
  // Only the two admitted requests count against quota.
  assert.equal(gateway.tenantUsageFor("acme")!.used, 2);
  const usage = gateway.allUsage().find((u) => u.tenantId === "acme")!;
  assert.equal(usage.queueFullRejections, 1);
  assert.ok(
    gateway.usageLog().some((entry) => entry.outcome === "tenant_queue_full"),
  );
});

test("gateway: quota rejection happens before queueing; dequeue re-check holds the hard limit", async () => {
  const clock = new FakeClock();
  const gated = gatedUpstream();
  const { gateway, keyFor } = makeGateway(
    clock,
    {
      fairQueue: { maxConcurrent: 1 },
      tenants: [
        { id: "acme", quota: { limit: 2, windowMs: 60_000 } },
        { id: "beta" },
      ],
    },
    gated.handler,
  );
  const acme = keyFor("acme");
  const beta = keyFor("beta");
  const blocker = call(gateway, beta, "/api/blocker");
  await tick();
  // Three acme requests queue while quota usage is still 0.
  const queued = [
    call(gateway, acme, "/api/a1"),
    call(gateway, acme, "/api/a2"),
    call(gateway, acme, "/api/a3"),
  ];
  await tick();
  assert.equal(gateway.fairQueueStats().queued, 3);
  gated.releaseNext(); // blocker
  await tick();
  gated.releaseNext(); // a1 (quota 1/2)
  await tick();
  gated.releaseNext(); // a2 (quota 2/2)
  const settled = await withTimeout(Promise.all([blocker, ...queued]));
  assert.deepEqual(
    settled.map((res) => res.status),
    [200, 200, 200, 429],
  );
  assert.equal(errorCode(settled[3]!), "QUOTA_EXCEEDED");
  assert.equal(gated.started.filter((s) => s.startsWith("acme")).length, 2);

  // Now over quota: rejected immediately, never queued, even while
  // the single slot is occupied.
  const blocker2 = call(gateway, beta, "/api/blocker2");
  await tick();
  const overQuota = await withTimeout(call(gateway, acme, "/api/a4"));
  assert.equal(overQuota.status, 429);
  assert.equal(errorCode(overQuota), "QUOTA_EXCEEDED");
  assert.equal(
    gateway.fairQueueStats().tenants.find((t) => t.tenantId === "acme")!.queued,
    0,
  );
  gated.releaseNext();
  await withTimeout(blocker2);
});

test("gateway: slot is released on upstream error and on rate-limit rejection", async () => {
  const clock = new FakeClock();
  let mode: "throw" | "ok" = "throw";
  const { gateway, keyFor } = makeGateway(
    clock,
    {
      fairQueue: { maxConcurrent: 1 },
      rateLimit: { capacity: 1, refillPerSecond: 1 },
    },
    () => {
      if (mode === "throw") throw new Error("boom");
      return { status: 200, body: "ok" };
    },
  );
  const acme = keyFor("acme");
  const failed = await call(gateway, acme);
  assert.equal(failed.status, 502);
  mode = "ok";
  clock.advance(1000); // refill the bucket
  const ok = await withTimeout(call(gateway, acme));
  assert.equal(ok.status, 200);
  // Bucket empty now: admitted to the slot, then rate-limited; the
  // slot must come back for the next caller after refill.
  const limited = await withTimeout(call(gateway, acme));
  assert.equal(limited.status, 429);
  assert.equal(errorCode(limited), "RATE_LIMITED");
  clock.advance(1000);
  const after = await withTimeout(call(gateway, acme));
  assert.equal(after.status, 200);
  assert.equal(gateway.fairQueueStats().inflight, 0);
});

test("gateway: disabled snapshot and admin endpoint", async () => {
  const clock = new FakeClock();
  const off = makeGateway(clock);
  assert.equal(off.gateway.fairQueueStats().enabled, false);
  assert.deepEqual(off.gateway.fairQueueStats().tenants, []);

  const on = makeGateway(clock, { fairQueue: { maxConcurrent: 2 } });
  const key = on.keyFor("acme");
  const res = await call(on.gateway, key);
  assert.equal(res.status, 200);
  assert.equal(res.headers["x-queue-tenant"], "acme");
  const admin = await on.gateway.handle({
    method: "GET",
    path: "/admin/fair-queue",
    headers: { "x-admin-key": "test-admin-key" },
  });
  assert.equal(admin.status, 200);
  const body = JSON.parse(admin.body as string) as {
    fairQueue: { enabled: boolean; maxConcurrent: number; tenants: unknown[] };
  };
  assert.equal(body.fairQueue.enabled, true);
  assert.equal(body.fairQueue.maxConcurrent, 2);
  assert.equal(body.fairQueue.tenants.length, 1);
  const unauthenticated = await on.gateway.handle({
    method: "GET",
    path: "/admin/fair-queue",
    headers: {},
  });
  assert.equal(unauthenticated.status, 401);
});
