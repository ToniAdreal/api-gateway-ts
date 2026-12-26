import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  GatewayConfigError,
  matchCorsOrigin,
  resolveCorsPolicy,
  type CorsConfig,
  type GatewayOptions,
  type UpstreamHandler,
} from "../src/gateway.js";

const APP = "https://app.example.com";

function makeGateway(
  cors: CorsConfig | undefined = {
    allowedOrigins: [APP, "https://*.example.org"],
    allowedMethods: ["GET", "POST"],
    allowedHeaders: ["content-type", "x-api-key"],
    allowCredentials: true,
    maxAgeSeconds: 900,
  },
  overrides: Partial<GatewayOptions> = {},
) {
  let calls = 0;
  const handler: UpstreamHandler = () => {
    calls += 1;
    return {
      status: 200,
      headers: {
        "content-type": "application/json",
        // A misconfigured upstream trying to widen CORS itself; the
        // gateway policy must win.
        "access-control-allow-origin": "https://evil.example",
        vary: "Accept-Encoding",
      },
      body: "ok",
    };
  };
  const gateway = new ApiGateway({
    routes: [
      {
        prefix: "/api",
        upstream: "api",
        methods: ["GET", "POST"],
        ...(cors ? { cors } : {}),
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
    apiKey: "test-key-123456",
    allowedPrefixes: ["*"],
    id: "key_a",
  });
  const preflight = (headers: Record<string, string>, path = "/api/items") =>
    gateway.handle({ method: "OPTIONS", path, headers });
  const goodPreflight = {
    origin: APP,
    "access-control-request-method": "POST",
    "access-control-request-headers": "content-type, x-api-key",
  };
  const call = (headers: Record<string, string> = {}, path = "/api/items") =>
    gateway.handle({
      method: "GET",
      path,
      headers: { "x-api-key": key.apiKey, ...headers },
    });
  return { gateway, key, preflight, goodPreflight, call, upstreamCalls: () => calls };
}

test("compliant preflight short-circuits: 204, full header set, upstream untouched, no key needed", async () => {
  const { gateway, preflight, goodPreflight, upstreamCalls } = makeGateway();
  const res = await preflight(goodPreflight);
  assert.equal(res.status, 204);
  assert.equal(res.body, "");
  assert.equal(res.headers["access-control-allow-origin"], APP);
  assert.equal(res.headers["access-control-allow-methods"], "GET, POST");
  assert.equal(
    res.headers["access-control-allow-headers"],
    "content-type, x-api-key",
  );
  assert.equal(res.headers["access-control-allow-credentials"], "true");
  assert.equal(res.headers["access-control-max-age"], "900");
  assert.equal(
    res.headers["vary"],
    "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
  );
  assert.equal(upstreamCalls(), 0);
  assert.deepEqual(gateway.corsStats(), [
    {
      route: "/api",
      allowedOrigins: [APP, "https://*.example.org"],
      allowCredentials: true,
      preflights: 1,
      preflightRejections: 0,
      originAllowed: 0,
      originRejected: 0,
    },
  ]);
  assert.equal(gateway.usageLog().at(-1)?.outcome, "cors_preflight");
  assert.equal(gateway.usageLog().at(-1)?.keyId, null);
});

test("preflight consumes no rate-limit token", async () => {
  const tight = makeGateway(
    { allowedOrigins: [APP], allowedMethods: ["GET", "POST"] },
    { rateLimit: { capacity: 1, refillPerSecond: 0.001 } },
  );
  for (let i = 0; i < 5; i += 1) {
    assert.equal((await tight.preflight(tight.goodPreflight)).status, 204);
  }
  const res = await tight.call({ origin: APP });
  assert.equal(res.status, 200);
  assert.equal(res.headers["x-ratelimit-remaining"], "0");
});

test("disallowed origin preflight is a named 403 and counted", async () => {
  const { gateway, preflight, goodPreflight, upstreamCalls } = makeGateway();
  const res = await preflight({ ...goodPreflight, origin: "https://evil.example" });
  assert.equal(res.status, 403);
  assert.match(res.body as string, /CORS_ORIGIN_NOT_ALLOWED/);
  assert.equal(res.headers["access-control-allow-origin"], undefined);
  assert.equal(upstreamCalls(), 0);
  assert.equal(gateway.corsStats()[0]?.preflightRejections, 1);
  assert.equal(gateway.usageLog().at(-1)?.outcome, "cors_preflight_rejected");
});

test("preflight method and header legs reject by name; safelisted headers always pass", async () => {
  const { preflight, goodPreflight } = makeGateway();
  const badMethod = await preflight({
    ...goodPreflight,
    "access-control-request-method": "DELETE",
  });
  assert.equal(badMethod.status, 403);
  assert.match(badMethod.body as string, /CORS_METHOD_NOT_ALLOWED/);
  const badHeader = await preflight({
    ...goodPreflight,
    "access-control-request-headers": "x-api-key, x-secret-probe",
  });
  assert.equal(badHeader.status, 403);
  assert.match(badHeader.body as string, /CORS_HEADERS_NOT_ALLOWED/);
  assert.match(badHeader.body as string, /x-secret-probe/);
  const safelisted = await preflight({
    ...goodPreflight,
    "access-control-request-headers": "accept, accept-language, content-language",
  });
  assert.equal(safelisted.status, 204);
});

test("credentials with a wildcard origin fail closed at construction", () => {
  assert.throws(
    () =>
      makeGateway({ allowedOrigins: ["*"], allowCredentials: true }),
    (err: unknown) =>
      err instanceof GatewayConfigError && /allowCredentials/.test(err.message),
  );
});

test("malformed origin patterns fail closed at construction", () => {
  for (const bad of [
    "https://app.example.com/", // trailing slash never matches a browser Origin
    "https://app.example.com/path",
    "app.example.com", // no scheme
    "ftp://app.example.com",
    "https://*.*.example.com",
    "null",
    "",
  ]) {
    assert.throws(
      () => makeGateway({ allowedOrigins: [bad] }),
      GatewayConfigError,
      bad,
    );
  }
  assert.throws(
    () => makeGateway({ allowedOrigins: [] }),
    GatewayConfigError,
  );
  assert.throws(
    () =>
      makeGateway({
        allowedOrigins: [APP],
        // @ts-expect-error deliberate typo'd key
        allowCredentails: true,
      }),
    /unknown key/,
  );
});

test("subdomain wildcard matches exactly one label, scheme and port pinned", () => {
  const policy = resolveCorsPolicy({
    allowedOrigins: ["https://*.example.org", "http://localhost:5173"],
  });
  assert.equal(
    matchCorsOrigin(policy, "https://app.example.org"),
    "https://app.example.org",
  );
  for (const no of [
    "https://example.org", // bare parent
    "https://a.b.example.org", // two labels
    "https://evilexample.org",
    "https://app.example.org.evil.com",
    "http://app.example.org", // scheme differs
    "https://app.example.org:8443", // non-default port differs
    "null",
    "https://app.example.org, https://evil.example",
  ]) {
    assert.equal(matchCorsOrigin(policy, no), undefined, no);
  }
  assert.equal(
    matchCorsOrigin(policy, "http://localhost:5173"),
    "http://localhost:5173",
  );
  // Default port spelled out normalizes to the bare origin.
  assert.equal(
    matchCorsOrigin(policy, "https://app.example.org:443"),
    "https://app.example.org",
  );
});

test("wildcard policy answers * without credentials; exact policy reflects", async () => {
  const wild = makeGateway({ allowedOrigins: ["*"] });
  const pre = await wild.preflight({
    origin: "https://anything.example",
    "access-control-request-method": "GET",
  });
  assert.equal(pre.status, 204);
  assert.equal(pre.headers["access-control-allow-origin"], "*");
  assert.equal(pre.headers["access-control-allow-credentials"], undefined);
  const actual = await wild.call({ origin: "https://anything.example" });
  assert.equal(actual.headers["access-control-allow-origin"], "*");
});

test("actual response from an allowed origin carries ACAO, credentials, exposed headers, merged Vary; upstream ACAO is stripped", async () => {
  const { gateway, call } = makeGateway();
  const res = await call({ origin: APP });
  assert.equal(res.status, 200);
  assert.equal(res.headers["access-control-allow-origin"], APP);
  assert.equal(res.headers["access-control-allow-credentials"], "true");
  assert.match(
    res.headers["access-control-expose-headers"] ?? "",
    /x-ratelimit-remaining/,
  );
  assert.equal(res.headers["vary"], "Accept-Encoding, Origin");
  assert.equal(gateway.corsStats()[0]?.originAllowed, 1);
});

test("actual request from a disallowed origin still processes but gets no ACAO", async () => {
  const { gateway, call, upstreamCalls } = makeGateway();
  const res = await call({ origin: "https://evil.example" });
  assert.equal(res.status, 200);
  assert.equal(upstreamCalls(), 1);
  assert.equal(res.headers["access-control-allow-origin"], undefined);
  assert.equal(res.headers["access-control-allow-credentials"], undefined);
  assert.equal(res.headers["vary"], "Accept-Encoding, Origin");
  assert.equal(gateway.corsStats()[0]?.originRejected, 1);
});

test("gateway error responses on a CORS route are readable cross-origin", async () => {
  const { gateway } = makeGateway();
  const res = await gateway.handle({
    method: "GET",
    path: "/api/items",
    headers: { origin: APP }, // no API key
  });
  assert.equal(res.status, 401);
  assert.equal(res.headers["access-control-allow-origin"], APP);
  assert.equal(res.headers["vary"], "Origin");
});

test("no Origin header: no ACAO, but Vary: Origin still marks cache variance", async () => {
  const { call } = makeGateway();
  const res = await call();
  assert.equal(res.status, 200);
  assert.equal(res.headers["access-control-allow-origin"], undefined);
  assert.equal(res.headers["vary"], "Accept-Encoding, Origin");
});

test("routes without CORS and admin traffic get no CORS decoration; OPTIONS there is a normal request", async () => {
  const { gateway, key } = makeGateway();
  const plain = await gateway.handle({
    method: "GET",
    path: "/plain/items",
    headers: { "x-api-key": key.apiKey, origin: APP },
  });
  assert.equal(plain.status, 200);
  // The upstream's own header survives on a non-CORS route (the
  // gateway only owns the surface where a policy is declared).
  assert.equal(
    plain.headers["access-control-allow-origin"],
    "https://evil.example",
  );
  const admin = await gateway.handle({
    method: "GET",
    path: "/admin/cors",
    headers: { "x-admin-key": "test-admin-key", origin: APP },
  });
  assert.equal(admin.status, 200);
  assert.equal(admin.headers["access-control-allow-origin"], undefined);
  const parsed = JSON.parse(admin.body as string) as { cors: unknown[] };
  assert.equal(parsed.cors.length, 1);
  const options = await gateway.handle({
    method: "OPTIONS",
    path: "/plain/items",
    headers: {
      "x-api-key": key.apiKey,
      origin: APP,
      "access-control-request-method": "GET",
    },
  });
  assert.equal(options.status, 200); // proxied as a normal request
});

test("allowedMethods defaults to the route methods and may not exceed them", async () => {
  const { preflight } = makeGateway({ allowedOrigins: [APP] });
  const ok = await preflight({
    origin: APP,
    "access-control-request-method": "POST",
  });
  assert.equal(ok.status, 204);
  assert.equal(ok.headers["access-control-allow-methods"], "GET, POST");
  assert.throws(
    () =>
      makeGateway({
        allowedOrigins: [APP],
        allowedMethods: ["GET", "DELETE"],
      }),
    /exceed the route's methods/,
  );
});

test("default allowed headers cover the gateway's own credential headers", async () => {
  const { preflight } = makeGateway({ allowedOrigins: [APP] });
  const res = await preflight({
    origin: APP,
    "access-control-request-method": "GET",
    "access-control-request-headers": "x-api-key, authorization, idempotency-key",
  });
  assert.equal(res.status, 204);
  assert.equal(
    res.headers["access-control-allow-headers"],
    "content-type, x-api-key, authorization, idempotency-key",
  );
  assert.equal(res.headers["access-control-max-age"], "600");
});

test("policy is deep-cloned: mutating the declaration afterwards changes nothing", async () => {
  const cors: CorsConfig = { allowedOrigins: [APP] };
  const { preflight } = makeGateway(cors);
  cors.allowedOrigins.push("https://evil.example");
  const res = await preflight({
    origin: "https://evil.example",
    "access-control-request-method": "GET",
  });
  assert.equal(res.status, 403);
});

test("maxAgeSeconds bounds are enforced", () => {
  for (const bad of [-1, 86_401, 1.5]) {
    assert.throws(
      () => makeGateway({ allowedOrigins: [APP], maxAgeSeconds: bad }),
      GatewayConfigError,
    );
  }
});
