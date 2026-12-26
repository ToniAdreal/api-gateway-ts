import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  GatewayConfigError,
  ifNoneMatchMatches,
  resolveCachePolicy,
  strongEtag,
  type CacheConfig,
  type GatewayOptions,
  type UpstreamHandler,
  type UpstreamResponse,
} from "../src/gateway.js";

function makeGateway(
  cache: CacheConfig | null = { ttlMs: 60_000 },
  overrides: Partial<GatewayOptions> = {},
  respond?: (call: number) => UpstreamResponse,
) {
  let nowMs = 1_700_000_000_000;
  let calls = 0;
  const handler: UpstreamHandler = () => {
    calls += 1;
    if (respond) return respond(calls);
    return {
      status: 200,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ call: calls }),
    };
  };
  const gateway = new ApiGateway({
    routes: [
      {
        prefix: "/api",
        upstream: "api",
        methods: ["GET", "POST"],
        ...(cache ? { cache } : {}),
      },
      { prefix: "/plain", upstream: "api" },
    ],
    upstreams: { api: handler },
    adminKey: "test-admin-key",
    now: () => nowMs,
    abuse: { windowMs: 10_000, burstLimit: 1000, banDurationMs: 30_000 },
    rateLimit: { capacity: 1000, refillPerSecond: 1000 },
    ...overrides,
  });
  const key = gateway.addKey({
    apiKey: "cache-test-key-1",
    allowedPrefixes: ["*"],
    id: "key_a",
  });
  const call = (
    headers: Record<string, string> = {},
    path = "/api/items",
    method = "GET",
  ) =>
    gateway.handle({
      method,
      path,
      headers: { "x-api-key": key.apiKey, ...headers },
    });
  return {
    gateway,
    key,
    call,
    upstreamCalls: () => calls,
    advance: (ms: number) => {
      nowMs += ms;
    },
  };
}

test("second GET is a cache hit: upstream untouched, strong ETag, Age, counters", async () => {
  const { gateway, key, call, upstreamCalls, advance } = makeGateway();
  const first = await call();
  assert.equal(first.status, 200);
  assert.equal(first.headers["x-cache"], "MISS");
  assert.equal(first.headers["etag"], strongEtag(first.body as string));
  assert.match(first.headers["etag"]!, /^"[0-9a-f]{64}"$/);
  assert.equal(first.headers["cache-control"], "public, max-age=60");
  advance(5_000);
  const second = await call();
  assert.equal(second.status, 200);
  assert.equal(second.body, first.body);
  assert.equal(second.headers["x-cache"], "HIT");
  assert.equal(second.headers["etag"], first.headers["etag"]);
  assert.equal(second.headers["age"], "5");
  assert.equal(upstreamCalls(), 1);
  const stats = gateway.cacheStats();
  assert.equal(stats.length, 1);
  assert.equal(stats[0]!.route, "/api");
  assert.equal(stats[0]!.hits, 1);
  assert.equal(stats[0]!.misses, 1);
  assert.equal(stats[0]!.stores, 1);
  assert.equal(stats[0]!.entries, 1);
  const usage = gateway.usageFor(key.id)!;
  assert.equal(usage.cacheHits, 1);
  assert.equal(usage.cacheMisses, 1);
  assert.equal(usage.proxied, 1);
  assert.deepEqual(
    gateway.usageLog().map((e) => e.outcome),
    ["proxied", "cache_hit"],
  );
});

test("If-None-Match on a hit answers 304 with empty body; weak and * forms match", async () => {
  const { gateway, key, call, upstreamCalls } = makeGateway();
  const first = await call();
  const etag = first.headers["etag"]!;
  const exact = await call({ "if-none-match": etag });
  assert.equal(exact.status, 304);
  assert.equal(exact.body, "");
  assert.equal(exact.headers["etag"], etag);
  assert.equal(exact.headers["x-cache"], "HIT");
  const weak = await call({ "if-none-match": `W/${etag}` });
  assert.equal(weak.status, 304);
  const star = await call({ "if-none-match": "*" });
  assert.equal(star.status, 304);
  const list = await call({ "if-none-match": `"deadbeef", ${etag}` });
  assert.equal(list.status, 304);
  const stale = await call({ "if-none-match": `"deadbeef"` });
  assert.equal(stale.status, 200);
  assert.equal(stale.body, first.body);
  assert.equal(upstreamCalls(), 1);
  assert.equal(gateway.cacheStats()[0]!.notModified, 4);
  assert.equal(gateway.usageFor(key.id)!.cacheNotModified, 4);
});

test("If-None-Match on a miss is judged against the fresh upstream validator", async () => {
  const { call, upstreamCalls } = makeGateway();
  const etag = strongEtag(JSON.stringify({ call: 1 }));
  const res = await call({ "if-none-match": etag });
  assert.equal(res.status, 304);
  assert.equal(res.body, "");
  assert.equal(res.headers["x-cache"], "MISS");
  assert.equal(upstreamCalls(), 1);
  const next = await call();
  assert.equal(next.headers["x-cache"], "HIT");
  assert.equal(upstreamCalls(), 1);
});

test("content change after TTL expiry yields a new ETag; exact TTL instant is expired", async () => {
  const { gateway, call, upstreamCalls, advance } = makeGateway({ ttlMs: 10_000 });
  const first = await call();
  advance(9_999);
  const stillFresh = await call();
  assert.equal(stillFresh.headers["x-cache"], "HIT");
  assert.equal(upstreamCalls(), 1);
  advance(1);
  const expired = await call();
  assert.equal(expired.headers["x-cache"], "MISS");
  assert.notEqual(expired.body, first.body);
  assert.notEqual(expired.headers["etag"], first.headers["etag"]);
  assert.equal(upstreamCalls(), 2);
  assert.equal(gateway.cacheStats()[0]!.expirations, 1);
});

test("private responses are never stored by default: Authorization, Cookie, Set-Cookie", async () => {
  const { gateway, call, upstreamCalls } = makeGateway(
    { ttlMs: 60_000 },
    {},
    (n) => ({
      status: 200,
      headers:
        n === 3
          ? { "content-type": "application/json", "set-cookie": "session=abc" }
          : { "content-type": "application/json" },
      body: JSON.stringify({ call: n }),
    }),
  );
  const authed = await call({ authorization: "Bearer some-token" });
  assert.equal(authed.headers["x-cache"], "BYPASS");
  const cookied = await call({ cookie: "session=xyz" });
  assert.equal(cookied.headers["x-cache"], "BYPASS");
  const setting = await call();
  assert.equal(setting.headers["x-cache"], "BYPASS");
  const plain = await call();
  assert.equal(plain.headers["x-cache"], "MISS");
  const hit = await call();
  assert.equal(hit.headers["x-cache"], "HIT");
  assert.equal(hit.body, plain.body);
  assert.equal(upstreamCalls(), 4);
  const stats = gateway.cacheStats()[0]!;
  assert.equal(stats.privateSkips, 3);
  assert.equal(stats.stores, 1);
});

test("cachePrivateResponses is the named override; upstream no-store still wins", async () => {
  const { gateway, call, upstreamCalls } = makeGateway(
    { ttlMs: 60_000, cachePrivateResponses: true },
    {},
    (n) => ({
      status: 200,
      headers:
        n === 2
          ? { "cache-control": "no-store" }
          : { "content-type": "application/json" },
      body: JSON.stringify({ call: n }),
    }),
  );
  const first = await call({ authorization: "Bearer some-token" });
  assert.equal(first.headers["x-cache"], "MISS");
  const second = await call();
  assert.equal(second.headers["x-cache"], "HIT");
  assert.equal(second.body, first.body);
  const noStore = await call({}, "/api/other");
  assert.equal(noStore.headers["x-cache"], "BYPASS");
  assert.equal(noStore.headers["cache-control"], "no-store");
  const again = await call({}, "/api/other");
  assert.equal(again.headers["x-cache"], "MISS");
  assert.equal(upstreamCalls(), 3);
  assert.equal(gateway.cacheStats()[0]!.noStoreSkips, 1);
});

test("upstream Cache-Control private/no-cache and undeclared Vary keep responses out", async () => {
  const responses: UpstreamResponse[] = [
    { status: 200, headers: { "cache-control": "private, max-age=60" }, body: "a" },
    { status: 200, headers: { "cache-control": "no-cache" }, body: "b" },
    { status: 200, headers: { vary: "Accept-Encoding" }, body: "c" },
    { status: 200, headers: { vary: "*" }, body: "d" },
  ];
  const { gateway, call } = makeGateway({ ttlMs: 60_000 }, {}, (n) =>
    responses[n - 1]!,
  );
  for (const path of ["/api/a", "/api/b", "/api/c", "/api/d"]) {
    const res = await call({}, path);
    assert.equal(res.headers["x-cache"], "BYPASS", path);
  }
  const stats = gateway.cacheStats()[0]!;
  assert.equal(stats.noStoreSkips, 2);
  assert.equal(stats.varySkips, 2);
  assert.equal(stats.stores, 0);
  assert.equal(stats.entries, 0);
});

test("varyHeaders partition the cache key and ride the Vary response header", async () => {
  const { call, upstreamCalls } = makeGateway({
    ttlMs: 60_000,
    varyHeaders: ["Accept-Language"],
  });
  const en = await call({ "accept-language": "en" });
  assert.equal(en.headers["x-cache"], "MISS");
  assert.equal(en.headers["vary"], "accept-language");
  const fr = await call({ "accept-language": "fr" });
  assert.equal(fr.headers["x-cache"], "MISS");
  assert.notEqual(fr.body, en.body);
  const enAgain = await call({ "accept-language": "en" });
  assert.equal(enAgain.headers["x-cache"], "HIT");
  assert.equal(enAgain.body, en.body);
  const none = await call();
  assert.equal(none.headers["x-cache"], "MISS");
  assert.equal(upstreamCalls(), 3);
});

test("query string is part of the cache key", async () => {
  const { call, upstreamCalls } = makeGateway();
  await call({}, "/api/items?page=1");
  const page2 = await call({}, "/api/items?page=2");
  assert.equal(page2.headers["x-cache"], "MISS");
  const page1Again = await call({}, "/api/items?page=1");
  assert.equal(page1Again.headers["x-cache"], "HIT");
  assert.equal(upstreamCalls(), 2);
});

test("only GET is cached; POST and non-cache routes are untouched", async () => {
  const { gateway, call, upstreamCalls } = makeGateway();
  const post = await call({}, "/api/items", "POST");
  assert.equal(post.headers["x-cache"], undefined);
  assert.equal(post.headers["etag"], undefined);
  const plain = await call({}, "/plain/items");
  assert.equal(plain.headers["x-cache"], undefined);
  assert.equal(upstreamCalls(), 2);
  const stats = gateway.cacheStats()[0]!;
  assert.equal(stats.hits + stats.misses + stats.stores, 0);
});

test("non-cacheable statuses are not stored; cacheableStatuses widens the set", async () => {
  const { call, upstreamCalls } = makeGateway({ ttlMs: 60_000 }, {}, () => ({
    status: 201,
    headers: {},
    body: "created",
  }));
  const first = await call();
  assert.equal(first.status, 201);
  assert.equal(first.headers["x-cache"], undefined);
  await call();
  assert.equal(upstreamCalls(), 2);
  const widened = makeGateway(
    { ttlMs: 60_000, cacheableStatuses: [200, 201] },
    {},
    () => ({ status: 201, headers: {}, body: "created" }),
  );
  await widened.call();
  const hit = await widened.call();
  assert.equal(hit.headers["x-cache"], "HIT");
  assert.equal(hit.status, 201);
  assert.equal(widened.upstreamCalls(), 1);
});

test("upstream ETag is kept verbatim and drives conditional requests", async () => {
  const { call, upstreamCalls } = makeGateway({ ttlMs: 60_000 }, {}, () => ({
    status: 200,
    headers: { etag: 'W/"upstream-v1"' },
    body: "payload",
  }));
  const first = await call();
  assert.equal(first.headers["etag"], 'W/"upstream-v1"');
  const conditional = await call({ "if-none-match": '"upstream-v1"' });
  assert.equal(conditional.status, 304);
  assert.equal(upstreamCalls(), 1);
});

test("cache hit consumes no rate-limit token and no quota", async () => {
  const { gateway, key } = makeGateway(
    { ttlMs: 60_000 },
    {
      rateLimit: { capacity: 1, refillPerSecond: 0.001 },
      tenants: [{ id: "acme", quota: { limit: 1, windowMs: 3_600_000 } }],
    },
  );
  const acmeKey = gateway.addKey({
    apiKey: "cache-test-key-2",
    allowedPrefixes: ["*"],
    id: "key_b",
    tenantId: "acme",
  });
  const asAcme = (path = "/api/items") =>
    gateway.handle({
      method: "GET",
      path,
      headers: { "x-api-key": acmeKey.apiKey },
    });
  const first = await asAcme();
  assert.equal(first.status, 200);
  const hit = await asAcme();
  assert.equal(hit.status, 200);
  assert.equal(hit.headers["x-cache"], "HIT");
  const miss = await asAcme("/api/other");
  assert.equal(miss.status, 429);
  assert.equal(gateway.usageFor(key.id)!.totalRequests, 0);
});

test("unauthenticated and forbidden callers never receive a cached body", async () => {
  const { gateway, call } = makeGateway();
  await call();
  const anon = await gateway.handle({ method: "GET", path: "/api/items" });
  assert.equal(anon.status, 401);
  const limited = gateway.addKey({
    apiKey: "cache-test-key-3",
    allowedPrefixes: ["/plain"],
    id: "key_c",
  });
  const forbidden = await gateway.handle({
    method: "GET",
    path: "/api/items",
    headers: { "x-api-key": limited.apiKey },
  });
  assert.equal(forbidden.status, 403);
  assert.equal(gateway.cacheStats()[0]!.hits, 0);
});

test("bounded store evicts least-recently-used entries", async () => {
  const { gateway, call, upstreamCalls } = makeGateway({
    ttlMs: 60_000,
    maxEntries: 2,
  });
  await call({}, "/api/a");
  await call({}, "/api/b");
  await call({}, "/api/a");
  await call({}, "/api/c");
  const bAgain = await call({}, "/api/b");
  assert.equal(bAgain.headers["x-cache"], "MISS");
  const cAgain = await call({}, "/api/c");
  assert.equal(cAgain.headers["x-cache"], "HIT");
  assert.equal(upstreamCalls(), 4);
  assert.ok(gateway.cacheStats()[0]!.evictions >= 1);
});

test("admin surface exposes cache stats; routes without cache report none", async () => {
  const { gateway, call } = makeGateway();
  await call();
  await call();
  const res = await gateway.handle({
    method: "GET",
    path: "/admin/cache",
    headers: { "x-admin-key": "test-admin-key" },
  });
  assert.equal(res.status, 200);
  const parsed = JSON.parse(res.body as string) as { cache: { route: string; hits: number }[] };
  assert.equal(parsed.cache.length, 1);
  assert.equal(parsed.cache[0]!.route, "/api");
  assert.equal(parsed.cache[0]!.hits, 1);
  const plain = makeGateway(null);
  assert.deepEqual(plain.gateway.cacheStats(), []);
  const noCache = await plain.call();
  assert.equal(noCache.headers["x-cache"], undefined);
});

test("malformed cache declarations fail closed at construction", () => {
  const bad: [string, CacheConfig][] = [
    ["zero ttl", { ttlMs: 0 }],
    ["negative ttl", { ttlMs: -5 }],
    ["NaN ttl", { ttlMs: Number.NaN }],
    ["zero maxEntries", { ttlMs: 1000, maxEntries: 0 }],
    ["fractional maxEntries", { ttlMs: 1000, maxEntries: 1.5 }],
    ["credential vary", { ttlMs: 1000, varyHeaders: ["authorization"] }],
    ["api-key vary", { ttlMs: 1000, varyHeaders: ["X-Api-Key"] }],
    ["invalid vary name", { ttlMs: 1000, varyHeaders: ["bad header"] }],
    ["empty vary name", { ttlMs: 1000, varyHeaders: [""] }],
    ["empty statuses", { ttlMs: 1000, cacheableStatuses: [] }],
    ["5xx status", { ttlMs: 1000, cacheableStatuses: [500] }],
    ["typo key", { ttlMs: 1000, ttl: 5 } as CacheConfig],
  ];
  for (const [label, cache] of bad) {
    assert.throws(() => makeGateway(cache), GatewayConfigError, label);
  }
  const resolved = resolveCachePolicy({ ttlMs: 5000 }, "route /x cache");
  assert.equal(resolved.maxEntries, 512);
  assert.deepEqual(resolved.varyHeaders, []);
  assert.equal(resolved.cachePrivateResponses, false);
  assert.deepEqual(resolved.cacheableStatuses, [200]);
});

test("ifNoneMatchMatches: list, weak, star, and malformed values", () => {
  assert.equal(ifNoneMatchMatches(undefined, '"a"'), false);
  assert.equal(ifNoneMatchMatches('"a"', '"a"'), true);
  assert.equal(ifNoneMatchMatches('W/"a"', '"a"'), true);
  assert.equal(ifNoneMatchMatches('"b", "a"', '"a"'), true);
  assert.equal(ifNoneMatchMatches("*", '"a"'), true);
  assert.equal(ifNoneMatchMatches('"b"', '"a"'), false);
  assert.equal(ifNoneMatchMatches("garbage", '"a"'), false);
  assert.equal(ifNoneMatchMatches("", '"a"'), false);
});
