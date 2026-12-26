import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  GatewayConfigError,
  formatTraceparent,
  parseTraceparent,
  resolveTraceContext,
  resolveTracingPolicy,
  type GatewayOptions,
  type UpstreamHandler,
  type UpstreamRequest,
} from "../src/gateway.js";

const TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT_ID = "00f067aa0ba902b7";
const VALID = `00-${TRACE_ID}-${PARENT_ID}-01`;
const TP_SHAPE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-(00|01)$/;

function makeGateway(overrides: Partial<GatewayOptions> = {}) {
  const seen: UpstreamRequest[] = [];
  const handler: UpstreamHandler = (req) => {
    seen.push(req);
    return {
      status: 200,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ok: true }),
    };
  };
  const gateway = new ApiGateway({
    routes: [{ prefix: "/api", upstream: "api", methods: ["GET", "POST"] }],
    upstreams: { api: handler },
    adminKey: "test-admin-key",
    abuse: { windowMs: 10_000, burstLimit: 1000, banDurationMs: 30_000 },
    rateLimit: { capacity: 1000, refillPerSecond: 1000 },
    ...overrides,
  });
  gateway.addKey({
    apiKey: "test-key-123456",
    allowedPrefixes: ["*"],
    id: "key_a",
  });
  const call = (headers: Record<string, string> = {}, path = "/api/items") =>
    gateway.handle({
      method: "GET",
      path,
      headers: { "x-api-key": "test-key-123456", ...headers },
    });
  return { gateway, seen, call };
}

test("parseTraceparent accepts the W3C example and future versions", () => {
  const parsed = parseTraceparent(VALID);
  assert.equal(parsed?.traceId, TRACE_ID);
  assert.equal(parsed?.parentId, PARENT_ID);
  assert.equal(parsed?.sampled, true);
  assert.equal(parseTraceparent(`00-${TRACE_ID}-${PARENT_ID}-00`)?.sampled, false);
  // Future version with an extra field: ignored, not rejected.
  assert.equal(
    parseTraceparent(`01-${TRACE_ID}-${PARENT_ID}-01-extra`)?.traceId,
    TRACE_ID,
  );
});

test("parseTraceparent rejects malformed headers", () => {
  const bad = [
    "",
    "garbage",
    `ff-${TRACE_ID}-${PARENT_ID}-01`, // forbidden version
    `00-${TRACE_ID}-${PARENT_ID}-01-extra`, // v00 forbids extra fields
    `00-${"0".repeat(32)}-${PARENT_ID}-01`, // all-zero trace id
    `00-${TRACE_ID}-${"0".repeat(16)}-01`, // all-zero parent id
    `00-${TRACE_ID.toUpperCase()}-${PARENT_ID}-01`, // uppercase hex
    `00-${TRACE_ID.slice(1)}-${PARENT_ID}-01`, // short trace id
    `00-${TRACE_ID}-${PARENT_ID}-1`, // short flags
    `00-${TRACE_ID}-${PARENT_ID}-zz`, // non-hex flags
    `0-${TRACE_ID}-${PARENT_ID}-01`, // short version
  ];
  for (const value of bad) {
    assert.equal(parseTraceparent(value), undefined, value);
  }
  assert.equal(parseTraceparent(undefined), undefined);
});

test("resolveTraceContext: propagate, generate, downgrade", () => {
  const policy = resolveTracingPolicy(undefined);
  const propagated = resolveTraceContext(VALID, policy);
  assert.equal(propagated.source, "propagated");
  assert.equal(propagated.traceId, TRACE_ID);
  assert.equal(propagated.parentSpanId, PARENT_ID);
  assert.notEqual(propagated.spanId, PARENT_ID);
  assert.match(formatTraceparent(propagated), TP_SHAPE);

  const generated = resolveTraceContext(undefined, policy);
  assert.equal(generated.source, "generated");
  assert.match(generated.traceId, /^[0-9a-f]{32}$/);
  assert.equal(generated.sampled, true);

  const downgraded = resolveTraceContext("not-a-traceparent", policy);
  assert.equal(downgraded.source, "invalid-downgraded");
  assert.match(downgraded.traceId, /^[0-9a-f]{32}$/);
});

test("valid header propagates: same trace id, child span id upstream", async () => {
  const { gateway, seen, call } = makeGateway();
  const res = await call({ traceparent: VALID, tracestate: "vendor=value" });
  assert.equal(res.status, 200);
  const forwarded = seen[0]!.headers["traceparent"]!;
  const match = TP_SHAPE.exec(forwarded)!;
  assert.equal(match[1], TRACE_ID);
  assert.notEqual(match[2], PARENT_ID); // child span, not a replay
  assert.equal(match[3], "01");
  assert.equal(seen[0]!.headers["tracestate"], "vendor=value");
  assert.equal(seen[0]!.traceId, TRACE_ID);
  assert.equal(seen[0]!.spanId, match[2]);
  assert.equal(seen[0]!.traceSampled, true);
  // Response echoes the same child context for caller correlation.
  assert.equal(res.headers["traceparent"], forwarded);
  assert.equal(gateway.usageLog().at(-1)?.traceId, TRACE_ID);
  assert.deepEqual(gateway.tracingStats(), {
    enabled: true,
    propagated: 1,
    generated: 0,
    invalidDowngraded: 0,
  });
});

test("sampled flag is preserved, including unsampled", async () => {
  const { seen, call } = makeGateway();
  await call({ traceparent: `00-${TRACE_ID}-${PARENT_ID}-00` });
  assert.ok(seen[0]!.headers["traceparent"]!.endsWith("-00"));
  assert.equal(seen[0]!.traceSampled, false);
});

test("no header: gateway starts a trace and records it everywhere", async () => {
  const { gateway, seen, call } = makeGateway();
  const res = await call();
  const match = TP_SHAPE.exec(seen[0]!.headers["traceparent"]!)!;
  assert.equal(res.headers["traceparent"], seen[0]!.headers["traceparent"]);
  assert.equal(gateway.usageLog().at(-1)?.traceId, match[1]);
  assert.equal(gateway.tracingStats().generated, 1);
});

test("malformed header downgrades to a fresh trace, never rejects", async () => {
  const { gateway, seen, call } = makeGateway();
  const res = await call({ traceparent: "00-xyz-abc-01" });
  assert.equal(res.status, 200);
  assert.match(seen[0]!.headers["traceparent"]!, TP_SHAPE);
  assert.equal(gateway.tracingStats().invalidDowngraded, 1);
  assert.equal(gateway.tracingStats().propagated, 0);
});

test("gateway error bodies carry the trace id", async () => {
  const { gateway, call } = makeGateway();
  const res = await call({ traceparent: VALID }, "/nope");
  assert.equal(res.status, 404);
  const body = JSON.parse(res.body as string) as { error: { code: string; traceId: string } };
  assert.equal(body.error.code, "NO_ROUTE");
  assert.equal(body.error.traceId, TRACE_ID);
  assert.match(res.headers["traceparent"]!, TP_SHAPE);
  assert.equal(gateway.usageLog().at(-1)?.traceId, TRACE_ID);

  // Unauthenticated errors are traced too.
  const anon = await gateway.handle({
    method: "GET",
    path: "/api/items",
    headers: { traceparent: VALID },
  });
  assert.equal(anon.status, 401);
  assert.equal(
    (JSON.parse(anon.body as string) as { error: { traceId: string } }).error.traceId,
    TRACE_ID,
  );
});

test("includeTraceIdInErrors: false keeps error bodies clean", async () => {
  const { call } = makeGateway({ tracing: { includeTraceIdInErrors: false } });
  const res = await call({ traceparent: VALID }, "/nope");
  const body = JSON.parse(res.body as string) as { error: Record<string, unknown> };
  assert.equal(body.error["traceId"], undefined);
  assert.match(res.headers["traceparent"]!, TP_SHAPE);
});

test("defaultSampled: false starts unsampled traces", async () => {
  const { seen, call } = makeGateway({ tracing: { defaultSampled: false } });
  await call();
  assert.ok(seen[0]!.headers["traceparent"]!.endsWith("-00"));
});

test("tracing disabled restores pre-tracing behavior exactly", async () => {
  const { gateway, seen, call } = makeGateway({ tracing: { enabled: false } });
  const res = await call({ traceparent: VALID });
  assert.equal(res.status, 200);
  assert.equal(res.headers["traceparent"], undefined);
  // The caller's header is forwarded untouched, no fields are added.
  assert.equal(seen[0]!.headers["traceparent"], VALID);
  assert.equal(seen[0]!.traceId, undefined);
  assert.equal(gateway.usageLog().at(-1)?.traceId, undefined);
  const err = await call({}, "/nope");
  assert.equal(
    (JSON.parse(err.body as string) as { error: Record<string, unknown> }).error["traceId"],
    undefined,
  );
  assert.deepEqual(gateway.tracingStats(), {
    enabled: false,
    propagated: 0,
    generated: 0,
    invalidDowngraded: 0,
  });
});

test("concurrent requests keep separate trace contexts", async () => {
  const { gateway, call } = makeGateway();
  const other = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  await Promise.all([
    call({ traceparent: VALID }),
    call({ traceparent: `00-${other}-${PARENT_ID}-01` }),
    call(),
  ]);
  const ids = gateway.usageLog().map((e) => e.traceId);
  assert.ok(ids.includes(TRACE_ID));
  assert.ok(ids.includes(other));
  assert.equal(new Set(ids).size, 3);
});

test("admin /admin/tracing exposes the counters", async () => {
  const { gateway, call } = makeGateway();
  await call({ traceparent: VALID });
  await call({ traceparent: "junk" });
  const res = await gateway.handle({
    method: "GET",
    path: "/admin/tracing",
    headers: { "x-admin-key": "test-admin-key" },
  });
  assert.equal(res.status, 200);
  assert.deepEqual(JSON.parse(res.body as string), {
    // The admin call itself carries no header, so it counts as generated.
    tracing: { enabled: true, propagated: 1, generated: 1, invalidDowngraded: 1 },
  });
});

test("invalid tracing config fails closed at construction", () => {
  assert.throws(
    () => makeGateway({ tracing: { enabled: "yes" as never } }),
    GatewayConfigError,
  );
  assert.throws(
    () => makeGateway({ tracing: { sampleRate: 0.5 } as never }),
    /unknown tracing option "sampleRate"/,
  );
});
