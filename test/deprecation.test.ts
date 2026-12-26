import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  GatewayConfigError,
  deprecationHeaders,
  generateOpenApi,
  resolveRouteVersion,
  routeVersionState,
  type GatewayOptions,
  type RouteVersionConfig,
  type UpstreamHandler,
} from "../src/gateway.js";

// Fixed lifecycle instants: deprecated 2026-06-01, sunset 2027-01-01.
const DEPRECATED_AT = Date.parse("2026-06-01T00:00:00Z");
const SUNSET_AT = Date.parse("2027-01-01T00:00:00Z");

class FakeClock {
  t = DEPRECATED_AT - 86_400_000; // one day before deprecation
  now = (): number => this.t;
}

function makeGateway(
  clock: FakeClock,
  version: RouteVersionConfig | undefined = {
    version: "v1",
    deprecatedAt: "2026-06-01T00:00:00Z",
    sunsetAt: "2027-01-01T00:00:00Z",
    successor: "/api/v2",
  },
  overrides: Partial<GatewayOptions> = {},
) {
  let calls = 0;
  const handler: UpstreamHandler = () => {
    calls += 1;
    return { status: 200, body: "ok" };
  };
  const gateway = new ApiGateway({
    routes: [
      { prefix: "/api/v1", upstream: "api", ...(version ? { version } : {}) },
      { prefix: "/api/v2", upstream: "api" },
    ],
    upstreams: { api: handler },
    adminKey: "test-admin-key",
    abuse: { windowMs: 10_000, burstLimit: 1000, banDurationMs: 30_000 },
    rateLimit: { capacity: 1000, refillPerSecond: 1000 },
    now: clock.now,
    ...overrides,
  });
  const key = gateway.addKey({
    apiKey: "test-key-12345678",
    allowedPrefixes: ["*"],
    id: "key_a",
  });
  const keyB = gateway.addKey({
    apiKey: "test-key-87654321",
    allowedPrefixes: ["*"],
    id: "key_b",
  });
  const call = (path: string, apiKey = key.apiKey, headers = {}) =>
    gateway.handle({
      method: "GET",
      path,
      headers: { "x-api-key": apiKey, ...headers },
    });
  return { gateway, key, keyB, call, upstreamCalls: () => calls };
}

test("before deprecatedAt the route is current: proxied, no lifecycle headers, no count", async () => {
  const clock = new FakeClock();
  const { gateway, key, call } = makeGateway(clock);
  const res = await call("/api/v1/orders");
  assert.equal(res.status, 200);
  assert.equal(res.headers["deprecation"], undefined);
  assert.equal(res.headers["sunset"], undefined);
  assert.equal(res.headers["link"], undefined);
  assert.equal(gateway.usageFor(key.id)?.deprecatedCalls, 0);
  assert.deepEqual(gateway.versionStates(), [
    {
      route: "/api/v1",
      version: "v1",
      state: "current",
      deprecatedAt: "2026-06-01T00:00:00.000Z",
      sunsetAt: "2027-01-01T00:00:00.000Z",
      successor: "/api/v2",
    },
  ]);
});

test("deprecated window: proxied with RFC 9745/8594 headers and successor link, counted per key", async () => {
  const clock = new FakeClock();
  clock.t = DEPRECATED_AT; // the deprecation instant itself is deprecated
  const { gateway, key, keyB, call, upstreamCalls } = makeGateway(clock);
  const res = await call("/api/v1/orders");
  assert.equal(res.status, 200);
  assert.equal(res.headers["deprecation"], `@${DEPRECATED_AT / 1000}`);
  assert.equal(res.headers["sunset"], new Date(SUNSET_AT).toUTCString());
  assert.equal(res.headers["link"], '</api/v2>; rel="successor-version"');
  await call("/api/v1/orders");
  await call("/api/v1/orders", keyB.apiKey);
  // Counts recompute exactly: two calls for key_a, one for key_b.
  assert.equal(gateway.usageFor(key.id)?.deprecatedCalls, 2);
  assert.equal(gateway.usageFor(keyB.id)?.deprecatedCalls, 1);
  assert.equal(gateway.usageFor(key.id)?.sunsetRejections, 0);
  assert.equal(upstreamCalls(), 3);
  assert.equal(gateway.versionStates()[0]?.state, "deprecated");
});

test("unversioned successor route carries no lifecycle headers during the window", async () => {
  const clock = new FakeClock();
  clock.t = DEPRECATED_AT + 1000;
  const { gateway, key, call } = makeGateway(clock);
  const res = await call("/api/v2/orders");
  assert.equal(res.status, 200);
  assert.equal(res.headers["deprecation"], undefined);
  assert.equal(res.headers["sunset"], undefined);
  assert.equal(res.headers["link"], undefined);
  assert.equal(gateway.usageFor(key.id)?.deprecatedCalls, 0);
});

test("at the exact sunset instant: 410 VERSION_SUNSET naming the successor, upstream untouched", async () => {
  const clock = new FakeClock();
  clock.t = SUNSET_AT - 1;
  const { gateway, key, call, upstreamCalls } = makeGateway(clock);
  assert.equal((await call("/api/v1/orders")).status, 200);
  clock.t = SUNSET_AT; // boundary belongs to sunset
  const res = await call("/api/v1/orders");
  assert.equal(res.status, 410);
  const body = JSON.parse(res.body as string) as {
    error: { code: string; version: string; sunsetAt: string; successor: string };
  };
  assert.equal(body.error.code, "VERSION_SUNSET");
  assert.equal(body.error.version, "v1");
  assert.equal(body.error.sunsetAt, "2027-01-01T00:00:00.000Z");
  assert.equal(body.error.successor, "/api/v2");
  assert.equal(res.headers["deprecation"], `@${DEPRECATED_AT / 1000}`);
  assert.equal(res.headers["sunset"], new Date(SUNSET_AT).toUTCString());
  assert.equal(res.headers["link"], '</api/v2>; rel="successor-version"');
  assert.equal(upstreamCalls(), 1); // only the pre-sunset call
  assert.equal(gateway.usageFor(key.id)?.sunsetRejections, 1);
  assert.equal(gateway.versionStates()[0]?.state, "sunset");
  const log = gateway.usageLog();
  assert.equal(log[log.length - 1]?.outcome, "version_sunset");
  assert.equal(log[log.length - 1]?.status, 410);
});

test("sunset rejection consumes no rate-limit token and no quota", async () => {
  const clock = new FakeClock();
  clock.t = SUNSET_AT;
  const { gateway, call } = makeGateway(
    clock,
    {
      version: "v1",
      deprecatedAt: DEPRECATED_AT,
      sunsetAt: SUNSET_AT,
      successor: "/api/v2",
    },
    {
      routes: [
        {
          prefix: "/api/v1",
          upstream: "api",
          rateLimit: { capacity: 1, refillPerSecond: 0.001 },
          version: {
            version: "v1",
            deprecatedAt: DEPRECATED_AT,
            sunsetAt: SUNSET_AT,
            successor: "/api/v2",
          },
        },
        { prefix: "/api/v2", upstream: "api" },
      ],
      tenants: [{ id: "default", quota: { limit: 1, windowMs: 60_000 } }],
    },
  );
  // Three sunset rejections: never 429, quota untouched.
  for (let i = 0; i < 3; i += 1) {
    assert.equal((await call("/api/v1/orders")).status, 410);
  }
  assert.equal(gateway.tenantUsageFor("default")?.used, 0);
});

test("a stored idempotent response is not replayed after sunset", async () => {
  const clock = new FakeClock();
  clock.t = DEPRECATED_AT;
  const { call, upstreamCalls } = makeGateway(
    clock,
    {
      version: "v1",
      deprecatedAt: DEPRECATED_AT,
      sunsetAt: SUNSET_AT,
      successor: "/api/v2",
    },
    {
      routes: [
        {
          prefix: "/api/v1",
          upstream: "api",
          idempotency: { ttlMs: SUNSET_AT - DEPRECATED_AT + 86_400_000 },
          version: {
            version: "v1",
            deprecatedAt: DEPRECATED_AT,
            sunsetAt: SUNSET_AT,
            successor: "/api/v2",
          },
        },
        { prefix: "/api/v2", upstream: "api" },
      ],
    },
  );
  const first = await call("/api/v1/orders", undefined, {
    "idempotency-key": "order-1",
  });
  assert.equal(first.status, 200);
  clock.t = SUNSET_AT;
  const after = await call("/api/v1/orders", undefined, {
    "idempotency-key": "order-1",
  });
  assert.equal(after.status, 410);
  assert.equal(upstreamCalls(), 1);
});

test("unauthenticated callers learn nothing: sunset route without a key is 401, not 410", async () => {
  const clock = new FakeClock();
  clock.t = SUNSET_AT;
  const { gateway } = makeGateway(clock);
  const res = await gateway.handle({ method: "GET", path: "/api/v1/orders" });
  assert.equal(res.status, 401);
  assert.equal(res.headers["deprecation"], undefined);
});

test("deprecated headers ride gateway rejections after authorization (rate limit)", async () => {
  const clock = new FakeClock();
  clock.t = DEPRECATED_AT;
  const { call } = makeGateway(
    clock,
    {
      version: "v1",
      deprecatedAt: DEPRECATED_AT,
      sunsetAt: SUNSET_AT,
      successor: "/api/v2",
    },
    {
      routes: [
        {
          prefix: "/api/v1",
          upstream: "api",
          rateLimit: { capacity: 1, refillPerSecond: 0.001 },
          version: {
            version: "v1",
            deprecatedAt: DEPRECATED_AT,
            sunsetAt: SUNSET_AT,
            successor: "/api/v2",
          },
        },
        { prefix: "/api/v2", upstream: "api" },
      ],
    },
  );
  assert.equal((await call("/api/v1/orders")).status, 200);
  const limited = await call("/api/v1/orders");
  assert.equal(limited.status, 429);
  assert.equal(limited.headers["deprecation"], `@${DEPRECATED_AT / 1000}`);
  assert.equal(limited.headers["link"], '</api/v2>; rel="successor-version"');
});

test("sunset-only declaration: current with no headers until removal, then 410 without successor", async () => {
  const clock = new FakeClock();
  clock.t = SUNSET_AT - 1000;
  const { call } = makeGateway(clock, { version: "v1", sunsetAt: SUNSET_AT });
  const before = await call("/api/v1/orders");
  assert.equal(before.status, 200);
  assert.equal(before.headers["deprecation"], undefined);
  clock.t = SUNSET_AT;
  const after = await call("/api/v1/orders");
  assert.equal(after.status, 410);
  const body = JSON.parse(after.body as string) as { error: Record<string, unknown> };
  assert.equal(body.error["code"], "VERSION_SUNSET");
  assert.equal("successor" in body.error, false);
  assert.equal(after.headers["link"], undefined);
  assert.equal(after.headers["sunset"], new Date(SUNSET_AT).toUTCString());
});

test("deprecated-only declaration never sunsets and sends no Sunset header", async () => {
  const clock = new FakeClock();
  clock.t = SUNSET_AT + 86_400_000;
  const { call } = makeGateway(clock, {
    version: "v1",
    deprecatedAt: DEPRECATED_AT,
    successor: "https://api.example.com/v2",
  });
  const res = await call("/api/v1/orders");
  assert.equal(res.status, 200);
  assert.equal(res.headers["deprecation"], `@${DEPRECATED_AT / 1000}`);
  assert.equal(res.headers["sunset"], undefined);
  assert.equal(
    res.headers["link"],
    '<https://api.example.com/v2>; rel="successor-version"',
  );
});

test("malformed lifecycle declarations fail closed at construction", () => {
  const bad: [string, RouteVersionConfig][] = [
    ["empty version", { version: "", deprecatedAt: DEPRECATED_AT }],
    ["no instants", { version: "v1" }],
    ["unparseable date", { version: "v1", deprecatedAt: "next June" }],
    ["negative epoch", { version: "v1", sunsetAt: -1 }],
    [
      "sunset before deprecation",
      { version: "v1", deprecatedAt: SUNSET_AT, sunsetAt: DEPRECATED_AT },
    ],
    [
      "relative successor",
      { version: "v1", deprecatedAt: DEPRECATED_AT, successor: "api/v2" },
    ],
    [
      "http successor",
      {
        version: "v1",
        deprecatedAt: DEPRECATED_AT,
        successor: "http://api.example.com/v2",
      },
    ],
    [
      "misspelled key",
      { version: "v1", sunset: SUNSET_AT } as unknown as RouteVersionConfig,
    ],
  ];
  for (const [name, version] of bad) {
    assert.throws(
      () => makeGateway(new FakeClock(), version),
      GatewayConfigError,
      name,
    );
    assert.throws(() => resolveRouteVersion(version), /version/, name);
  }
  // Equal instants are legal: deprecated and removed at the same moment.
  const resolved = resolveRouteVersion({
    version: "v1",
    deprecatedAt: SUNSET_AT,
    sunsetAt: SUNSET_AT,
  });
  assert.equal(routeVersionState(resolved, SUNSET_AT - 1), "current");
  assert.equal(routeVersionState(resolved, SUNSET_AT), "sunset");
});

test("deprecationHeaders omits fields the declaration omits", () => {
  assert.deepEqual(
    deprecationHeaders(resolveRouteVersion({ version: "v1", deprecatedAt: DEPRECATED_AT })),
    { deprecation: `@${DEPRECATED_AT / 1000}` },
  );
});

test("OpenAPI marks deprecated operations, sunset extensions, and the 410 response", () => {
  const doc = generateOpenApi(
    [
      {
        prefix: "/api/v1",
        methods: ["GET"],
        version: {
          version: "v1",
          deprecatedAt: "2026-06-01T00:00:00Z",
          sunsetAt: "2027-01-01T00:00:00Z",
          successor: "/api/v2",
        },
      },
      { prefix: "/api/v2", methods: ["GET"] },
    ],
    { title: "T", version: "1" },
  ) as {
    paths: Record<string, Record<string, Record<string, unknown>>>;
  };
  const v1 = doc.paths["/api/v1"]!["get"]!;
  assert.equal(v1["deprecated"], true);
  assert.equal(v1["x-api-version"], "v1");
  assert.equal(v1["x-deprecated-at"], "2026-06-01T00:00:00.000Z");
  assert.equal(v1["x-sunset"], "2027-01-01T00:00:00.000Z");
  assert.equal(v1["x-successor-version"], "/api/v2");
  const responses = v1["responses"] as Record<string, { description: string }>;
  assert.match(responses["410"]!.description, /VERSION_SUNSET/);
  assert.match(responses["410"]!.description, /\/api\/v2/);
  const v2 = doc.paths["/api/v2"]!["get"]!;
  assert.equal(v2["deprecated"], undefined);
  assert.equal(v2["x-sunset"], undefined);
  assert.equal((v2["responses"] as Record<string, unknown>)["410"], undefined);
  // Malformed lifecycle in a standalone spec also fails closed.
  assert.throws(
    () =>
      generateOpenApi(
        [{ prefix: "/api/v1", version: { version: "v1" } }],
        { title: "T", version: "1" },
      ),
    /deprecatedAt and\/or sunsetAt/,
  );
});

test("gateway openApiDocument carries the same lifecycle marking as enforcement", () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const doc = gateway.openApiDocument() as {
    paths: Record<string, Record<string, Record<string, unknown>>>;
  };
  const op = doc.paths["/api/v1"]!["get"]!;
  assert.equal(op["deprecated"], true);
  assert.equal(op["x-sunset"], "2027-01-01T00:00:00.000Z");
});

test("admin /admin/versions reports lifecycle state per versioned route", async () => {
  const clock = new FakeClock();
  clock.t = DEPRECATED_AT;
  const { gateway } = makeGateway(clock);
  const res = await gateway.handle({
    method: "GET",
    path: "/admin/versions",
    headers: { "x-admin-key": "test-admin-key" },
  });
  assert.equal(res.status, 200);
  const body = JSON.parse(res.body as string) as { versions: { route: string; state: string }[] };
  assert.deepEqual(
    body.versions.map((v) => [v.route, v.state]),
    [["/api/v1", "deprecated"]],
  );
  const denied = await gateway.handle({ method: "GET", path: "/admin/versions" });
  assert.equal(denied.status, 401);
});
