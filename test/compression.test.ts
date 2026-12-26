import assert from "node:assert/strict";
import { request } from "node:http";
import { test } from "node:test";
import { gunzipSync } from "node:zlib";
import {
  ApiGateway,
  GatewayConfigError,
  negotiateEncoding,
  parseAcceptEncoding,
  resolveCompressionPolicy,
  weakenEtag,
  type CompressionConfig,
  type GatewayOptions,
  type RouteConfig,
  type UpstreamHandler,
  type UpstreamResponse,
} from "../src/gateway.js";
import { startGatewayServer } from "../src/server.js";

const BIG_BODY = JSON.stringify({
  rows: Array.from({ length: 60 }, (_, i) => ({ id: i, name: `row-${i}`, ok: true })),
});

function makeGateway(
  compression: CompressionConfig | null = { minBytes: 256 },
  respond?: (call: number) => UpstreamResponse,
  overrides: Partial<GatewayOptions> = {},
  routeExtra: Partial<RouteConfig> = {},
) {
  let calls = 0;
  const seenAcceptEncoding: Array<string | undefined> = [];
  const handler: UpstreamHandler = (req) => {
    calls += 1;
    seenAcceptEncoding.push(req.headers["accept-encoding"]);
    if (respond) return respond(calls);
    return {
      status: 200,
      headers: { "content-type": "application/json" },
      body: BIG_BODY,
    };
  };
  const gateway = new ApiGateway({
    routes: [
      {
        prefix: "/api",
        upstream: "api",
        methods: ["GET", "POST", "HEAD"],
        ...(compression ? { compression } : {}),
        ...routeExtra,
      },
      { prefix: "/plain", upstream: "api" },
    ],
    upstreams: { api: handler },
    adminKey: "test-admin-key",
    abuse: { windowMs: 10_000, burstLimit: 1000, banDurationMs: 30_000 },
    rateLimit: { capacity: 1000, refillPerSecond: 1000 },
    ...overrides,
  });
  const key = gateway.addKey({
    apiKey: "compression-test-key-0001",
    allowedPrefixes: ["*"],
    id: "key_a",
  });
  const call = (
    headers: Record<string, string> = {},
    path = "/api/items",
    method = "GET",
    body?: string,
  ) =>
    gateway.handle({
      method,
      path,
      headers: { "x-api-key": key.apiKey, ...headers },
      ...(body !== undefined ? { body } : {}),
    });
  return {
    gateway,
    key,
    call,
    upstreamCalls: () => calls,
    seenAcceptEncoding,
  };
}

test("negotiateEncoding: q-values, wildcard, alias, and identity refusal", () => {
  const cases: Array<[string | undefined, string]> = [
    [undefined, "identity"], // never compress unprompted
    ["", "identity"],
    ["gzip", "gzip"],
    ["gzip, deflate, br", "gzip"], // browser-typical
    ["br", "identity"], // brotli not offered; identity still acceptable
    ["gzip;q=0", "identity"],
    ["gzip;q=0.5", "identity"], // identity implicitly preferred at q=1
    ["gzip;q=0.5, identity;q=0.5", "gzip"], // tie goes to gzip
    ["gzip;q=0.5, identity;q=0.4", "gzip"],
    ["*", "gzip"],
    ["*;q=0.5, identity;q=0.4", "gzip"],
    ["x-gzip", "gzip"],
    ["gzip;q=0, x-gzip;q=1", "identity"], // explicit gzip beats alias
    ["identity;q=0, gzip", "gzip"],
    ["identity;q=0", "not-acceptable"],
    ["identity;q=0, br", "not-acceptable"],
    ["*;q=0", "not-acceptable"],
    ["*;q=0, identity;q=1", "identity"],
    ["*;q=0, gzip;q=1", "gzip"],
    ["gzip;q=0, *;q=0", "not-acceptable"],
    ["GZIP ; Q=0.8, identity;q=0.8", "gzip"], // case/space tolerant
  ];
  for (const [header, expected] of cases) {
    assert.equal(
      negotiateEncoding(header).encoding,
      expected,
      `Accept-Encoding: ${String(header)}`,
    );
  }
});

test("parseAcceptEncoding drops malformed entries instead of guessing", () => {
  assert.equal(parseAcceptEncoding(undefined), undefined);
  const parsed = parseAcceptEncoding(
    "gzip;q=2, br;q=0.1234, deflate;foo=bar, identity;q=0.25, gzip;q=0.5",
  )!;
  assert.equal(parsed.has("br"), false);
  assert.equal(parsed.has("deflate"), false);
  assert.equal(parsed.get("identity"), 0.25);
  // First valid occurrence wins; the malformed gzip entry was dropped,
  // so the later valid one is the first that counts.
  assert.equal(parsed.get("gzip"), 0.5);
  assert.equal(negotiateEncoding("%%%").encoding, "identity");
});

test("gzip happy path: wire bytes gunzip to the body, headers rewritten, upstream asked for identity", async () => {
  const { gateway, call, seenAcceptEncoding } = makeGateway();
  const res = await call({ "accept-encoding": "gzip" });
  assert.equal(res.status, 200);
  assert.equal(res.headers["content-encoding"], "gzip");
  assert.equal(res.headers["vary"], "Accept-Encoding");
  assert.ok(Buffer.isBuffer(res.body));
  assert.equal(res.headers["content-length"], String((res.body as Buffer).length));
  assert.equal(gunzipSync(res.body as Buffer).toString("utf8"), BIG_BODY);
  assert.ok((res.body as Buffer).length < Buffer.byteLength(BIG_BODY));
  assert.deepEqual(seenAcceptEncoding, ["identity"]);
  const stats = gateway.compressionStats();
  assert.equal(stats.length, 1);
  assert.equal(stats[0]!.route, "/api");
  assert.equal(stats[0]!.compressed, 1);
  assert.equal(stats[0]!.bytesIn, Buffer.byteLength(BIG_BODY));
  assert.equal(stats[0]!.bytesOut, (res.body as Buffer).length);
});

test("no Accept-Encoding stays identity but still varies on it", async () => {
  const { gateway, call } = makeGateway();
  const res = await call();
  assert.equal(res.body, BIG_BODY);
  assert.equal(res.headers["content-encoding"], undefined);
  assert.equal(res.headers["vary"], "Accept-Encoding");
  assert.equal(gateway.compressionStats()[0]!.identity, 1);
  // A route without compression is untouched: no Vary injected.
  const plain = await call({ "accept-encoding": "gzip" }, "/plain/items");
  assert.equal(plain.body, BIG_BODY);
  assert.equal(plain.headers["vary"], undefined);
});

test("406 when neither gzip nor identity is acceptable: upstream untouched, after auth", async () => {
  const { gateway, call, upstreamCalls } = makeGateway();
  const res = await call({ "accept-encoding": "identity;q=0, br" }, "/api/items", "POST", "{}");
  assert.equal(res.status, 406);
  assert.equal(JSON.parse(res.body as string).error.code, "ENCODING_NOT_ACCEPTABLE");
  assert.equal(res.headers["vary"], "Accept-Encoding");
  assert.equal(upstreamCalls(), 0);
  assert.equal(gateway.compressionStats()[0]!.notAcceptable, 1);
  assert.equal(gateway.usageLog().at(-1)!.outcome, "encoding_not_acceptable");
  // Unauthenticated callers get 401, never a route-table-revealing 406.
  const unauth = await gateway.handle({
    method: "GET",
    path: "/api/items",
    headers: { "accept-encoding": "identity;q=0, br" },
  });
  assert.equal(unauth.status, 401);
});

test("too-small and non-allowlisted types stay identity, counted by name", async () => {
  const small = makeGateway({ minBytes: 1024 }, () => ({
    status: 200,
    headers: { "content-type": "application/json" },
    body: '{"ok":true}',
  }));
  const smallRes = await small.call({ "accept-encoding": "gzip" });
  assert.equal(smallRes.body, '{"ok":true}');
  assert.equal(smallRes.headers["vary"], "Accept-Encoding");
  assert.equal(small.gateway.compressionStats()[0]!.skips["too-small"], 1);

  const image = makeGateway({ minBytes: 1 }, () => ({
    status: 200,
    headers: { "content-type": "image/png" },
    body: "x".repeat(500),
  }));
  const imageRes = await image.call({ "accept-encoding": "gzip" });
  assert.equal(imageRes.headers["content-encoding"], undefined);
  assert.equal(image.gateway.compressionStats()[0]!.skips["content-type"], 1);
});

test("identity refused: size/type optimizations yield and the body is gzipped anyway", async () => {
  const { call } = makeGateway({ minBytes: 100_000 }, () => ({
    status: 200,
    headers: { "content-type": "image/png" },
    body: "tiny",
  }));
  const res = await call({ "accept-encoding": "gzip, identity;q=0" });
  assert.equal(res.headers["content-encoding"], "gzip");
  assert.equal(gunzipSync(res.body as Buffer).toString("utf8"), "tiny");
});

test("hard exclusions stay identity: no-transform, already-encoded, set-cookie, partial, HEAD, 204", async () => {
  const variants: Array<[string, UpstreamResponse, string, string]> = [
    [
      "no-transform",
      { status: 200, headers: { "content-type": "application/json", "cache-control": "no-transform" }, body: BIG_BODY },
      "GET",
      "no-transform",
    ],
    [
      "already-encoded",
      { status: 200, headers: { "content-type": "application/json", "content-encoding": "br" }, body: BIG_BODY },
      "GET",
      "already-encoded",
    ],
    [
      "set-cookie",
      { status: 200, headers: { "content-type": "application/json", "set-cookie": "sid=abc" }, body: BIG_BODY },
      "GET",
      "set-cookie",
    ],
    [
      "partial-content",
      { status: 206, headers: { "content-type": "application/json", "content-range": "bytes 0-9/100" }, body: BIG_BODY },
      "GET",
      "partial-content",
    ],
    [
      "head",
      { status: 200, headers: { "content-type": "application/json" }, body: BIG_BODY },
      "HEAD",
      "head",
    ],
    [
      "no-body-status",
      { status: 204, headers: { "content-type": "application/json" }, body: "" },
      "GET",
      "no-body-status",
    ],
  ];
  for (const [label, response, method, reason] of variants) {
    const { gateway, call } = makeGateway({ minBytes: 1 }, () => response);
    const res = await call({ "accept-encoding": "gzip" }, "/api/items", method);
    assert.equal(res.headers["content-encoding"], response.headers?.["content-encoding"], label);
    const skips = gateway.compressionStats()[0]!.skips;
    assert.equal(skips[reason as keyof typeof skips], 1, label);
  }
  // The named override compresses Set-Cookie responses.
  const override = makeGateway(
    { minBytes: 1, compressSetCookieResponses: true },
    () => ({
      status: 200,
      headers: { "content-type": "application/json", "set-cookie": "sid=abc" },
      body: BIG_BODY,
    }),
  );
  const res = await override.call({ "accept-encoding": "gzip" });
  assert.equal(res.headers["content-encoding"], "gzip");
  assert.equal(res.headers["set-cookie"], "sid=abc");
});

test("identity refused plus a hard exclusion answers 406, not the refused body", async () => {
  const { gateway, call } = makeGateway({ minBytes: 1 }, () => ({
    status: 200,
    headers: { "content-type": "application/json", "cache-control": "no-transform" },
    body: BIG_BODY,
  }));
  const res = await call({ "accept-encoding": "gzip, identity;q=0" });
  assert.equal(res.status, 406);
  assert.equal(gateway.compressionStats()[0]!.notAcceptable, 1);
});

test("transform weakens ETag, merges Vary, strips stale digest/range headers", async () => {
  const { call } = makeGateway({ minBytes: 1 }, () => ({
    status: 200,
    headers: {
      "content-type": "application/json; charset=utf-8",
      etag: '"abc123"',
      vary: "Accept-Language",
      "content-length": "9999",
      "content-md5": "deadbeef",
      "accept-ranges": "bytes",
    },
    body: BIG_BODY,
  }));
  const res = await call({ "accept-encoding": "gzip" });
  assert.equal(res.headers["etag"], 'W/"abc123"');
  assert.equal(res.headers["vary"], "Accept-Language, Accept-Encoding");
  assert.equal(res.headers["content-length"], String((res.body as Buffer).length));
  assert.equal(res.headers["content-md5"], undefined);
  assert.equal(res.headers["accept-ranges"], undefined);
  assert.equal(weakenEtag('W/"x"'), 'W/"x"');
  assert.equal(weakenEtag("not-an-etag"), undefined);
});

test("cache keeps the identity body: gzip miss, identity hit, gzip hit, weak-etag 304", async () => {
  const { gateway, call, upstreamCalls } = makeGateway(
    { minBytes: 1 },
    undefined,
    {},
    { cache: { ttlMs: 60_000 } },
  );
  const miss = await call({ "accept-encoding": "gzip" });
  assert.equal(miss.headers["x-cache"], "MISS");
  assert.equal(miss.headers["content-encoding"], "gzip");
  assert.match(miss.headers["etag"]!, /^W\/"[0-9a-f]{64}"$/);
  const identityHit = await call();
  assert.equal(identityHit.headers["x-cache"], "HIT");
  assert.equal(identityHit.body, BIG_BODY);
  assert.match(identityHit.headers["etag"]!, /^"[0-9a-f]{64}"$/);
  const gzipHit = await call({ "accept-encoding": "gzip" });
  assert.equal(gzipHit.headers["x-cache"], "HIT");
  assert.equal(gunzipSync(gzipHit.body as Buffer).toString("utf8"), BIG_BODY);
  assert.equal(upstreamCalls(), 1);
  const conditional = await call({
    "accept-encoding": "gzip",
    "if-none-match": miss.headers["etag"]!,
  });
  assert.equal(conditional.status, 304);
  assert.equal(conditional.body, "");
  const stats = gateway.compressionStats()[0]!;
  assert.equal(stats.compressed, 2);
  assert.equal(stats.identity, 1);
  assert.equal(stats.skips["no-body-status"], 1);
});

test("idempotency replay is compressed per request from the stored identity body", async () => {
  const { call, upstreamCalls } = makeGateway(
    { minBytes: 1 },
    undefined,
    {},
    { idempotency: { ttlMs: 60_000 } },
  );
  const first = await call({ "idempotency-key": "order-1" }, "/api/orders", "POST", "{}");
  assert.equal(first.body, BIG_BODY);
  const replay = await call(
    { "idempotency-key": "order-1", "accept-encoding": "gzip" },
    "/api/orders",
    "POST",
    "{}",
  );
  assert.equal(replay.headers["idempotent-replay"], "true");
  assert.equal(replay.headers["content-encoding"], "gzip");
  assert.equal(gunzipSync(replay.body as Buffer).toString("utf8"), BIG_BODY);
  assert.equal(upstreamCalls(), 1);
});

test("gateway-wide default, route override, and route opt-out", async () => {
  const gateway = new ApiGateway({
    routes: [
      { prefix: "/default", upstream: "api" },
      { prefix: "/strict", upstream: "api", compression: { minBytes: 100_000 } },
      { prefix: "/off", upstream: "api", compression: { enabled: false } },
    ],
    upstreams: {
      api: () => ({
        status: 200,
        headers: { "content-type": "application/json" },
        body: BIG_BODY,
      }),
    },
    compression: { minBytes: 1 },
    abuse: { windowMs: 10_000, burstLimit: 1000, banDurationMs: 30_000 },
    rateLimit: { capacity: 1000, refillPerSecond: 1000 },
  });
  const key = gateway.addKey({ apiKey: "compression-test-key-0002", allowedPrefixes: ["*"] });
  const get = (path: string) =>
    gateway.handle({
      method: "GET",
      path,
      headers: { "x-api-key": key.apiKey, "accept-encoding": "gzip" },
    });
  assert.equal((await get("/default/x")).headers["content-encoding"], "gzip");
  assert.equal((await get("/strict/x")).headers["content-encoding"], undefined);
  const off = await get("/off/x");
  assert.equal(off.headers["content-encoding"], undefined);
  assert.equal(off.headers["vary"], undefined);
  assert.deepEqual(
    gateway.compressionStats().map((s) => s.route),
    ["/default", "/strict"],
  );
});

test("CORS preflight is uncounted; actual response varies on Origin and Accept-Encoding", async () => {
  const { gateway, call } = makeGateway({ minBytes: 1 }, undefined, {}, {
    cors: { allowedOrigins: ["https://app.example.com"] },
  });
  const preflight = await gateway.handle({
    method: "OPTIONS",
    path: "/api/items",
    headers: {
      origin: "https://app.example.com",
      "access-control-request-method": "GET",
      "accept-encoding": "gzip",
    },
  });
  assert.equal(preflight.status, 204);
  const actual = await call({
    origin: "https://app.example.com",
    "accept-encoding": "gzip",
  });
  assert.equal(actual.headers["content-encoding"], "gzip");
  assert.match(actual.headers["vary"]!, /Origin/);
  assert.match(actual.headers["vary"]!, /Accept-Encoding/);
  const stats = gateway.compressionStats()[0]!;
  assert.equal(stats.compressed, 1);
  assert.equal(stats.skips["no-body-status"], 0);
});

test("admin /admin/compression exposes the counters", async () => {
  const { gateway, call } = makeGateway();
  await call({ "accept-encoding": "gzip" });
  await call();
  const res = await gateway.handle({
    method: "GET",
    path: "/admin/compression",
    headers: { "x-admin-key": "test-admin-key" },
  });
  assert.equal(res.status, 200);
  const parsed = JSON.parse(res.body as string) as {
    compression: Array<{ route: string; compressed: number; identity: number }>;
  };
  assert.equal(parsed.compression[0]!.route, "/api");
  assert.equal(parsed.compression[0]!.compressed, 1);
  assert.equal(parsed.compression[0]!.identity, 1);
});

test("invalid compression config fails closed at construction", () => {
  const bad: CompressionConfig[] = [
    { minBytes: -1 },
    { minBytes: 1.5 },
    { level: 10 },
    { level: -1 },
    { contentTypes: [] },
    { contentTypes: ["json"] },
    { contentTypes: ["application/"] },
    { enabled: false, minBytes: 10 },
    { compressSetCookieResponses: "yes" as unknown as boolean },
    { typo: true } as CompressionConfig,
  ];
  for (const compression of bad) {
    assert.throws(
      () => makeGateway(compression),
      GatewayConfigError,
      JSON.stringify(compression),
    );
  }
  assert.throws(
    () =>
      new ApiGateway({
        routes: [{ prefix: "/api", upstream: "api" }],
        upstreams: { api: () => ({ status: 200, body: "x" }) },
        compression: { level: 99 },
      }),
    GatewayConfigError,
  );
  // Resolution: route fields win, contentTypes replace, opt-out wins.
  const resolved = resolveCompressionPolicy(
    { minBytes: 10, level: 9 },
    { minBytes: 20 },
    "route /api compression",
  )!;
  assert.equal(resolved.minBytes, 20);
  assert.equal(resolved.level, 9);
  assert.equal(resolveCompressionPolicy({ minBytes: 1 }, { enabled: false }, "x"), undefined);
  assert.equal(resolveCompressionPolicy(undefined, undefined, "x"), undefined);
});

test("real HTTP server sends gzip wire bytes a raw client can gunzip", async () => {
  const { gateway, key } = makeGateway({ minBytes: 1 });
  const { port, close } = await startGatewayServer(gateway, 0);
  try {
    const wire = await new Promise<{ headers: Record<string, string | string[] | undefined>; body: Buffer }>(
      (resolve, reject) => {
        const req = request(
          {
            host: "127.0.0.1",
            port,
            path: "/api/items",
            headers: { "x-api-key": key.apiKey, "accept-encoding": "gzip" },
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on("data", (chunk: Buffer) => chunks.push(chunk));
            res.on("end", () =>
              resolve({ headers: res.headers, body: Buffer.concat(chunks) }),
            );
          },
        );
        req.on("error", reject);
        req.end();
      },
    );
    assert.equal(wire.headers["content-encoding"], "gzip");
    assert.equal(wire.headers["content-length"], String(wire.body.length));
    assert.equal(gunzipSync(wire.body).toString("utf8"), BIG_BODY);
  } finally {
    await close();
  }
});
