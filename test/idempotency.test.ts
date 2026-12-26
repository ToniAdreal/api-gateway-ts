import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  GatewayConfigError,
  IdempotencyStore,
  requestFingerprint,
  type GatewayRequest,
  type UpstreamHandler,
} from "../src/gateway.js";

function makeGateway(opts: {
  upstream?: UpstreamHandler;
  now?: () => number;
  rateLimit?: { capacity: number; refillPerSecond: number };
  ttlMs?: number;
  maxEntries?: number;
  schema?: boolean;
}) {
  let calls = 0;
  const counting: UpstreamHandler =
    opts.upstream ??
    ((req) => {
      calls += 1;
      return {
        status: 201,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ charge: calls, echo: req.body }),
      };
    });
  const gateway = new ApiGateway({
    routes: [
      {
        prefix: "/payments",
        upstream: "pay",
        methods: ["POST"],
        idempotency: {
          ...(opts.ttlMs !== undefined ? { ttlMs: opts.ttlMs } : {}),
          ...(opts.maxEntries !== undefined ? { maxEntries: opts.maxEntries } : {}),
        },
        ...(opts.rateLimit !== undefined ? { rateLimit: opts.rateLimit } : {}),
        ...(opts.schema === true
          ? {
              requestSchema: {
                type: "object" as const,
                required: ["amount"],
                properties: { amount: { type: "number" as const, minimum: 0 } },
              },
            }
          : {}),
      },
      { prefix: "/plain", upstream: "pay", methods: ["POST"] },
    ],
    upstreams: { pay: counting },
    adminKey: "admin-secret",
    ...(opts.now !== undefined ? { now: opts.now } : {}),
  });
  const key = gateway.createKey({ allowedPrefixes: ["*"] });
  const post = (path: string, body: string, idemKey?: string): ReturnType<ApiGateway["handle"]> =>
    gateway.handle({
      method: "POST",
      path,
      headers: {
        "x-api-key": key.apiKey,
        ...(idemKey !== undefined ? { "idempotency-key": idemKey } : {}),
      },
      body,
    } satisfies GatewayRequest);
  return { gateway, key, post, calls: () => calls };
}

test("first execution stores the response; the retry replays it without an upstream call", async () => {
  const { post, calls } = makeGateway({});
  const first = await post("/payments/charge", '{"amount":10}', "key-1");
  assert.equal(first.status, 201);
  assert.equal(first.headers["idempotent-replay"], "false");
  const retry = await post("/payments/charge", '{"amount":10}', "key-1");
  assert.equal(retry.status, 201);
  assert.equal(retry.headers["idempotent-replay"], "true");
  assert.equal(retry.body, first.body);
  assert.equal(calls(), 1);
});

test("a replay consumes no rate-limit token", async () => {
  const { post, calls } = makeGateway({ rateLimit: { capacity: 1, refillPerSecond: 0.001 } });
  assert.equal((await post("/payments/charge", "{}", "k")).status, 201);
  // Bucket is now empty, but the replay is answered from the store.
  assert.equal((await post("/payments/charge", "{}", "k")).status, 201);
  // A genuinely new execution is rate limited.
  assert.equal((await post("/payments/charge", "{}", "other")).status, 429);
  assert.equal(calls(), 1);
});

test("same key with a different body is rejected as key reuse", async () => {
  const { post, calls, gateway, key } = makeGateway({});
  await post("/payments/charge", '{"amount":10}', "k");
  const conflict = await post("/payments/charge", '{"amount":99}', "k");
  assert.equal(conflict.status, 422);
  assert.equal(JSON.parse(conflict.body as string).error.code, "IDEMPOTENCY_KEY_REUSED");
  assert.equal(calls(), 1);
  assert.equal(gateway.usageFor(key.id)?.idempotencyConflicts, 1);
  // The original operation still replays afterwards.
  assert.equal((await post("/payments/charge", '{"amount":10}', "k")).status, 201);
  assert.equal(calls(), 1);
});

test("same key on a different path under the route is a different operation", async () => {
  const { post, calls } = makeGateway({});
  await post("/payments/charge", "{}", "k");
  const conflict = await post("/payments/refund", "{}", "k");
  assert.equal(conflict.status, 422);
  assert.equal(JSON.parse(conflict.body as string).error.code, "IDEMPOTENCY_KEY_REUSED");
  assert.equal(calls(), 1);
});

test("a duplicate arriving mid-execution gets 409, then replays after completion", async () => {
  let release!: (v: { status: number; body: string }) => void;
  let calls = 0;
  const slow: UpstreamHandler = () => {
    calls += 1;
    return new Promise((resolve) => {
      release = resolve;
    });
  };
  const { post } = makeGateway({ upstream: slow });
  const firstPromise = post("/payments/charge", "{}", "k");
  // Let the first attempt reach the upstream and claim the key.
  await new Promise((r) => setImmediate(r));
  const concurrent = await post("/payments/charge", "{}", "k");
  assert.equal(concurrent.status, 409);
  assert.equal(JSON.parse(concurrent.body as string).error.code, "IDEMPOTENCY_IN_PROGRESS");
  assert.equal(concurrent.headers["retry-after"], "1");
  release({ status: 200, body: "done" });
  const first = await firstPromise;
  assert.equal(first.status, 200);
  const retry = await post("/payments/charge", "{}", "k");
  assert.equal(retry.status, 200);
  assert.equal(retry.headers["idempotent-replay"], "true");
  assert.equal(retry.body, "done");
  assert.equal(calls, 1);
});

test("the key becomes reusable at the exact TTL expiry instant", async () => {
  let nowMs = 1_000_000;
  const { post, calls, gateway } = makeGateway({ now: () => nowMs, ttlMs: 5_000 });
  await post("/payments/charge", "{}", "k");
  nowMs += 4_999;
  assert.equal((await post("/payments/charge", "{}", "k")).headers["idempotent-replay"], "true");
  assert.equal(calls(), 1);
  nowMs += 1; // exactly expiresAt
  const reused = await post("/payments/charge", "{}", "k");
  assert.equal(reused.headers["idempotent-replay"], "false");
  assert.equal(calls(), 2);
  assert.equal(gateway.idempotencyStats().expirations, 1);
});

test("routes without idempotency and requests without the header are never deduped", async () => {
  const { post, calls } = makeGateway({});
  await post("/plain/charge", "{}", "k");
  await post("/plain/charge", "{}", "k");
  await post("/payments/charge", "{}");
  await post("/payments/charge", "{}");
  assert.equal(calls(), 4);
});

test("an upstream 5xx releases the key so the retry re-executes", async () => {
  let attempt = 0;
  const flaky: UpstreamHandler = () => {
    attempt += 1;
    return attempt === 1 ? { status: 500, body: "boom" } : { status: 200, body: "ok" };
  };
  const { post } = makeGateway({ upstream: flaky });
  assert.equal((await post("/payments/charge", "{}", "k")).status, 500);
  const retry = await post("/payments/charge", "{}", "k");
  assert.equal(retry.status, 200);
  assert.equal(retry.headers["idempotent-replay"], "false");
  assert.equal((await post("/payments/charge", "{}", "k")).headers["idempotent-replay"], "true");
  assert.equal(attempt, 2);
});

test("an upstream throw (502) releases the key", async () => {
  let attempt = 0;
  const throwing: UpstreamHandler = () => {
    attempt += 1;
    if (attempt === 1) throw new Error("down");
    return { status: 200, body: "ok" };
  };
  const { post } = makeGateway({ upstream: throwing });
  assert.equal((await post("/payments/charge", "{}", "k")).status, 502);
  assert.equal((await post("/payments/charge", "{}", "k")).status, 200);
  assert.equal(attempt, 2);
});

test("a schema rejection releases the key for a corrected retry", async () => {
  const { post, calls } = makeGateway({ schema: true });
  const bad = await post("/payments/charge", '{"amount":-1}', "k");
  assert.equal(bad.status, 422);
  assert.equal(JSON.parse(bad.body as string).error.code, "SCHEMA_VIOLATION");
  // Same key, fixed body: not a conflict, because nothing executed.
  const fixed = await post("/payments/charge", '{"amount":5}', "k");
  assert.equal(fixed.status, 201);
  assert.equal(calls(), 1);
});

test("a rate-limited first attempt releases the key", async () => {
  let nowMs = 0;
  const { post, calls } = makeGateway({
    now: () => nowMs,
    rateLimit: { capacity: 1, refillPerSecond: 1 },
  });
  await post("/payments/charge", "{}"); // spends the only token, no key
  assert.equal((await post("/payments/charge", "{}", "k")).status, 429);
  nowMs += 1000; // one token refills
  const retry = await post("/payments/charge", "{}", "k");
  assert.equal(retry.status, 201);
  assert.equal(retry.headers["idempotent-replay"], "false");
  assert.equal(calls(), 2);
});

test("the same idempotency key under a different API key executes independently", async () => {
  const { gateway, post, calls } = makeGateway({});
  const other = gateway.createKey({ allowedPrefixes: ["*"] });
  await post("/payments/charge", "{}", "shared");
  const otherRes = await gateway.handle({
    method: "POST",
    path: "/payments/charge",
    headers: { "x-api-key": other.apiKey, "idempotency-key": "shared" },
    body: "{}",
  });
  assert.equal(otherRes.headers["idempotent-replay"], "false");
  assert.equal(calls(), 2);
});

test("the store is bounded: the oldest completed entry is evicted first", async () => {
  const { post, calls, gateway } = makeGateway({ maxEntries: 2 });
  await post("/payments/charge", "{}", "a");
  await post("/payments/charge", "{}", "b");
  await post("/payments/charge", "{}", "c"); // evicts a
  assert.equal(gateway.idempotencyStats().evictions, 1);
  assert.equal(gateway.idempotencyStats().entries, 2);
  // b and c still replay; a re-executes.
  assert.equal((await post("/payments/charge", "{}", "b")).headers["idempotent-replay"], "true");
  assert.equal((await post("/payments/charge", "{}", "a")).headers["idempotent-replay"], "false");
  assert.equal(calls(), 4);
});

test("stats and the admin surface report dedupe activity", async () => {
  const { gateway, post, key } = makeGateway({});
  await post("/payments/charge", "{}", "k");
  await post("/payments/charge", "{}", "k"); // replay
  await post("/payments/charge", '{"x":1}', "k"); // conflict
  const stats = gateway.idempotencyStats();
  assert.equal(stats.stored, 1);
  assert.equal(stats.replays, 1);
  assert.equal(stats.conflicts, 1);
  assert.equal(stats.entries, 1);
  assert.equal(gateway.usageFor(key.id)?.idempotentReplays, 1);
  const admin = await gateway.handle({
    method: "GET",
    path: "/admin/idempotency",
    headers: { "x-admin-key": "admin-secret" },
  });
  assert.equal(admin.status, 200);
  assert.equal(JSON.parse(admin.body as string).idempotency.replays, 1);
  const outcomes = gateway.usageLog().map((e) => e.outcome);
  assert.ok(outcomes.includes("idempotent_replay"));
  assert.ok(outcomes.includes("idempotency_conflict"));
});

test("malformed idempotency keys are rejected before execution", async () => {
  const { post, calls } = makeGateway({});
  const tooLong = await post("/payments/charge", "{}", "x".repeat(256));
  assert.equal(tooLong.status, 400);
  assert.equal(JSON.parse(tooLong.body as string).error.code, "INVALID_IDEMPOTENCY_KEY");
  assert.equal(calls(), 0);
});

test("invalid idempotency configuration fails at construction", () => {
  assert.throws(
    () =>
      new ApiGateway({
        routes: [{ prefix: "/p", upstream: "u", idempotency: { ttlMs: 0 } }],
        upstreams: { u: () => ({ status: 200 }) },
      }),
    GatewayConfigError,
  );
  assert.throws(
    () =>
      new ApiGateway({
        routes: [{ prefix: "/p", upstream: "u", idempotency: { maxEntries: 0 } }],
        upstreams: { u: () => ({ status: 200 }) },
      }),
    GatewayConfigError,
  );
});

test("the generated OpenAPI declares the header and dedupe responses only where enabled", async () => {
  const { gateway } = makeGateway({});
  const doc = gateway.openApiDocument() as {
    paths: Record<string, Record<string, Record<string, unknown>>>;
  };
  const payments = doc.paths["/payments"]!["post"]!;
  const params = payments["parameters"] as { name: string; in: string }[];
  assert.ok(params.some((p) => p.name === "Idempotency-Key" && p.in === "header"));
  const responses = payments["responses"] as Record<string, unknown>;
  assert.ok("409" in responses);
  assert.ok("422" in responses);
  const plain = doc.paths["/plain"]!["post"]!;
  assert.equal(plain["parameters"], undefined);
  assert.ok(!("409" in (plain["responses"] as Record<string, unknown>)));
});

test("stored responses are isolated from caller mutation", async () => {
  const { post } = makeGateway({});
  const first = await post("/payments/charge", "{}", "k");
  first.headers["content-type"] = "text/plain";
  const retry = await post("/payments/charge", "{}", "k");
  assert.equal(retry.headers["content-type"], "application/json");
});

test("store unit: fingerprint covers method, path, and body", () => {
  const base = requestFingerprint("POST", "/payments/charge", "{}");
  assert.notEqual(base, requestFingerprint("PUT", "/payments/charge", "{}"));
  assert.notEqual(base, requestFingerprint("POST", "/payments/refund", "{}"));
  assert.notEqual(base, requestFingerprint("POST", "/payments/charge", '{"x":1}'));
  const store = new IdempotencyStore({ ttlMs: 1000, maxEntries: 10 });
  assert.equal(store.begin("s", base, 0).kind, "miss");
  assert.equal(store.begin("s", base, 0).kind, "in-progress");
  store.complete("s", base, { status: 200, headers: {}, body: "ok" }, 10);
  const replay = store.begin("s", base, 20);
  assert.equal(replay.kind, "replay");
  store.release("s", base); // release after completion is a no-op
  assert.equal(store.begin("s", base, 30).kind, "replay");
});
