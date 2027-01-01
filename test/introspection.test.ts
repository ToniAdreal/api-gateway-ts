import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { test } from "node:test";
import {
  ApiGateway,
  GatewayConfigError,
  IntrospectionConfigError,
  IntrospectionError,
  TokenIntrospector,
  type GatewayResponse,
  type OAuthIntrospectionConfig,
  type UpstreamRequest,
} from "../src/gateway.js";

const NOW_MS = 1_700_000_000_000;
const NOW_SEC = NOW_MS / 1000;
const ISSUER = "https://issuer.example";
const AUDIENCE = "api-gateway";
const SECRET = "test-hs256-secret-one-material-0123456789";

class FakeClock {
  t = NOW_MS;
  now = (): number => this.t;
  advance(ms: number): void {
    this.t += ms;
  }
}

function activeBody(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    active: true,
    sub: "alice",
    client_id: "web-app",
    scope: "profile:read orders:write",
    iss: ISSUER,
    aud: AUDIENCE,
    exp: NOW_SEC + 3600,
    token_type: "Bearer",
    ...overrides,
  };
}

function codeOf(res: GatewayResponse): string {
  return (JSON.parse(res.body as string) as { error: { code: string } }).error.code;
}

async function assertIntrospectionCode(
  fn: () => Promise<unknown>,
  code: string,
  httpStatus: number,
): Promise<void> {
  await assert.rejects(fn, (err: unknown) => {
    assert.ok(
      err instanceof IntrospectionError,
      `expected IntrospectionError, got ${String(err)}`,
    );
    assert.equal(err.code, code);
    assert.equal(err.httpStatus, httpStatus);
    return true;
  });
}

test("active answer establishes identity; second request rides the cache", async () => {
  let calls = 0;
  const introspector = new TokenIntrospector({
    introspect: () => {
      calls += 1;
      return activeBody({ tenant_id: "acme" });
    },
  });
  const first = await introspector.authenticate("opaque-1", NOW_MS);
  assert.equal(first.subject, "alice");
  assert.equal(first.clientId, "web-app");
  assert.equal(first.tenantId, "acme");
  assert.deepEqual(first.scopes, ["profile:read", "orders:write"]);
  assert.equal(first.fromCache, false);
  const second = await introspector.authenticate("opaque-1", NOW_MS + 1000);
  assert.equal(second.fromCache, true);
  assert.equal(calls, 1);
  const stats = introspector.stats();
  assert.equal(stats.authenticated, 2);
  assert.equal(stats.cacheHits, 1);
  assert.equal(stats.cacheMisses, 1);
  assert.equal(stats.cacheSize, 1);
  // The raw token is never stored or reported.
  assert.ok(!JSON.stringify(stats).includes("opaque-1"));
});

test("inactive answers are named TOKEN_INACTIVE and never cached", async () => {
  let calls = 0;
  let active = false;
  const introspector = new TokenIntrospector({
    introspect: () => {
      calls += 1;
      return active ? activeBody() : { active: false };
    },
  });
  await assertIntrospectionCode(
    () => introspector.authenticate("revoked-1", NOW_MS),
    "TOKEN_INACTIVE",
    401,
  );
  await assertIntrospectionCode(
    () => introspector.authenticate("revoked-1", NOW_MS),
    "TOKEN_INACTIVE",
    401,
  );
  assert.equal(calls, 2, "negative answers must re-introspect every time");
  assert.equal(introspector.stats().cacheSize, 0);
  active = true;
  const identity = await introspector.authenticate("revoked-1", NOW_MS);
  assert.equal(identity.subject, "alice");
});

test("cache lifetime is bounded by token exp, equality re-introspects", async () => {
  let calls = 0;
  const introspector = new TokenIntrospector({
    cacheTtlMs: 60_000,
    introspect: () => {
      calls += 1;
      // First answer expires in 10s; the re-introspection sees a
      // refreshed token with a later exp.
      return activeBody({ exp: NOW_SEC + (calls === 1 ? 10 : 3600) });
    },
  });
  await introspector.authenticate("short-lived", NOW_MS);
  const hit = await introspector.authenticate("short-lived", NOW_MS + 9_999);
  assert.equal(hit.fromCache, true);
  assert.equal(calls, 1);
  const atExp = await introspector.authenticate("short-lived", NOW_MS + 10_000);
  assert.equal(atExp.fromCache, false, "cache must not outlive exp");
  assert.equal(calls, 2);
});

test("cache TTL equality re-introspects; TTL 0 disables caching", async () => {
  let calls = 0;
  const introspector = new TokenIntrospector({
    cacheTtlMs: 5_000,
    introspect: () => {
      calls += 1;
      return activeBody();
    },
  });
  await introspector.authenticate("ttl-token", NOW_MS);
  assert.equal(
    (await introspector.authenticate("ttl-token", NOW_MS + 4_999)).fromCache,
    true,
  );
  assert.equal(
    (await introspector.authenticate("ttl-token", NOW_MS + 5_000)).fromCache,
    false,
  );
  assert.equal(calls, 2);

  let uncachedCalls = 0;
  const uncached = new TokenIntrospector({
    cacheTtlMs: 0,
    introspect: () => {
      uncachedCalls += 1;
      return activeBody();
    },
  });
  await uncached.authenticate("ttl-token", NOW_MS);
  await uncached.authenticate("ttl-token", NOW_MS);
  assert.equal(uncachedCalls, 2);
  assert.equal(uncached.stats().cacheSize, 0);
});

test("malformed endpoint answers fail closed as 503, never as a guess", async () => {
  const bodies: unknown[] = [
    "not-an-object",
    null,
    [],
    {},
    { active: "true" },
    activeBody({ scope: 42 }),
    activeBody({ exp: "soon" }),
    activeBody({ sub: 7 }),
    activeBody({ aud: [AUDIENCE, 9] }),
  ];
  for (const body of bodies) {
    const introspector = new TokenIntrospector({ introspect: () => body });
    await assertIntrospectionCode(
      () => introspector.authenticate("tok", NOW_MS),
      "INTROSPECTION_MALFORMED",
      503,
    );
  }
});

test("unreachable endpoint is 503 INTROSPECTION_UNAVAILABLE and not cached", async () => {
  let calls = 0;
  const introspector = new TokenIntrospector({
    introspect: () => {
      calls += 1;
      if (calls === 1) throw new Error("ECONNREFUSED");
      return activeBody();
    },
  });
  await assertIntrospectionCode(
    () => introspector.authenticate("tok", NOW_MS),
    "INTROSPECTION_UNAVAILABLE",
    503,
  );
  const identity = await introspector.authenticate("tok", NOW_MS);
  assert.equal(identity.subject, "alice");
  assert.equal(calls, 2);
});

test("active answers are cross-checked: exp, nbf, iss, aud, subject", async () => {
  const judge = (body: Record<string, unknown>, extra: Partial<OAuthIntrospectionConfig> = {}) =>
    new TokenIntrospector({
      issuer: ISSUER,
      audience: AUDIENCE,
      introspect: () => body,
      ...extra,
    }).authenticate("tok", NOW_MS);

  await assertIntrospectionCode(
    () => judge(activeBody({ exp: NOW_SEC })),
    "TOKEN_EXPIRED",
    401,
  );
  await assertIntrospectionCode(
    () => judge(activeBody({ nbf: NOW_SEC + 60 })),
    "TOKEN_NOT_YET_VALID",
    401,
  );
  await assertIntrospectionCode(
    () => judge(activeBody({ iss: "https://evil.example" })),
    "TOKEN_ISSUER_MISMATCH",
    401,
  );
  await assertIntrospectionCode(
    () => judge(activeBody({ aud: "other-api" })),
    "TOKEN_AUDIENCE_MISMATCH",
    401,
  );
  const noSubject = activeBody();
  delete noSubject["sub"];
  delete noSubject["client_id"];
  await assertIntrospectionCode(() => judge(noSubject), "OAUTH_MISSING_SUBJECT", 401);

  // Client-credentials tokens carry no sub: client_id is the principal.
  const clientOnly = activeBody();
  delete clientOnly["sub"];
  const identity = await judge(clientOnly);
  assert.equal(identity.subject, "web-app");
  // Audience may be an array intersecting the allowlist.
  const arrayAud = await judge(activeBody({ aud: ["other", AUDIENCE] }));
  assert.equal(arrayAud.subject, "alice");
});

test("cache is LRU-bounded and invalidate() forces re-introspection", async () => {
  const seen: string[] = [];
  const introspector = new TokenIntrospector({
    maxCacheEntries: 2,
    introspect: (token) => {
      seen.push(token);
      return activeBody({ sub: token });
    },
  });
  await introspector.authenticate("a", NOW_MS);
  await introspector.authenticate("b", NOW_MS);
  await introspector.authenticate("a", NOW_MS); // touch a, b is now oldest
  await introspector.authenticate("c", NOW_MS); // evicts b
  assert.equal(introspector.stats().cacheEvictions, 1);
  await introspector.authenticate("a", NOW_MS); // still cached
  await introspector.authenticate("b", NOW_MS); // was evicted: re-introspects
  assert.deepEqual(seen, ["a", "b", "c", "b"]);

  assert.equal(introspector.invalidate("a"), true);
  assert.equal(introspector.invalidate("a"), false);
  await introspector.authenticate("a", NOW_MS);
  assert.deepEqual(seen, ["a", "b", "c", "b", "a"]);
});

test("concurrent requests with one token share a single introspection", async () => {
  let calls = 0;
  let release!: (body: unknown) => void;
  const gate = new Promise<unknown>((resolve) => {
    release = resolve;
  });
  const introspector = new TokenIntrospector({
    introspect: () => {
      calls += 1;
      return gate;
    },
  });
  const pending = [
    introspector.authenticate("same", NOW_MS),
    introspector.authenticate("same", NOW_MS),
    introspector.authenticate("same", NOW_MS),
  ];
  release(activeBody());
  const identities = await Promise.all(pending);
  assert.equal(calls, 1);
  assert.ok(identities.every((i) => i.subject === "alice"));
  assert.equal(introspector.stats().coalesced, 2);
  assert.equal(introspector.stats().authenticated, 3);
});

test("invalid introspection config fails at construction", () => {
  const bad: unknown[] = [
    {},
    { introspect: "https://issuer.example/introspect" },
    { introspect: () => ({}), cacheTtlMs: -1 },
    { introspect: () => ({}), maxCacheEntries: 0 },
    { introspect: () => ({}), issuer: [] },
    { introspect: () => ({}), tenantClaim: "" },
  ];
  for (const config of bad) {
    assert.throws(
      () => new TokenIntrospector(config as OAuthIntrospectionConfig),
      IntrospectionConfigError,
    );
  }
});

// ------------------------------------------------------------- gateway

interface Harness {
  gateway: ApiGateway;
  clock: FakeClock;
  seen: UpstreamRequest[];
  introspected: string[];
  bodies: Map<string, unknown>;
}

function makeGateway(
  overrides: Partial<OAuthIntrospectionConfig> = {},
  withJwt = true,
): Harness {
  const clock = new FakeClock();
  const seen: UpstreamRequest[] = [];
  const introspected: string[] = [];
  const bodies = new Map<string, unknown>([
    ["opaque-alice", activeBody({ tenant_id: "acme" })],
    ["opaque-reader", activeBody({ sub: "bob", scope: "profile:read" })],
    ["opaque-ghost-tenant", activeBody({ sub: "carol", tenant_id: "nope" })],
    ["opaque-revoked", { active: false }],
  ]);
  const gateway = new ApiGateway({
    routes: [
      { prefix: "/api", upstream: "api" },
      {
        prefix: "/me",
        upstream: "api",
        auth: "oauth",
        requiredScopes: ["profile:read"],
      },
      { prefix: "/both", upstream: "api", auth: "either" },
    ],
    upstreams: {
      api: (req) => {
        seen.push(req);
        return { status: 200, body: JSON.stringify({ ok: true }) };
      },
    },
    tenants: [{ id: "acme" }],
    ...(withJwt ? { jwt: { secrets: SECRET } } : {}),
    oauthIntrospection: {
      issuer: ISSUER,
      audience: AUDIENCE,
      introspect: (token) => {
        introspected.push(token);
        const body = bodies.get(token);
        if (body === undefined) throw new Error("endpoint down");
        return body;
      },
      ...overrides,
    },
    adminKey: "admin-secret",
    now: clock.now,
  });
  return { gateway, clock, seen, introspected, bodies };
}

const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

test("oauth route: active token proxies, meters as oauth:<sub>, reaches upstream", async () => {
  const { gateway, seen } = makeGateway();
  const res = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer("opaque-alice"),
  });
  assert.equal(res.status, 200);
  assert.equal(seen[0]!.authType, "oauth");
  assert.equal(seen[0]!.keyId, "oauth:alice");
  assert.equal(seen[0]!.subject, "alice");
  assert.equal(seen[0]!.clientId, "web-app");
  assert.deepEqual(seen[0]!.scopes, ["profile:read", "orders:write"]);
  assert.equal(seen[0]!.tenantId, "acme");
  const usage = gateway.usageFor("oauth:alice")!;
  assert.equal(usage.authType, "oauth");
  assert.equal(usage.totalRequests, 1);
  assert.equal(usage.proxied, 1);
});

test("oauth route: missing, inactive, and unavailable are named", async () => {
  const { gateway } = makeGateway();
  const missing = await gateway.handle({ method: "GET", path: "/me/profile" });
  assert.equal(missing.status, 401);
  assert.equal(codeOf(missing), "OAUTH_MISSING_TOKEN");

  const revoked = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer("opaque-revoked"),
  });
  assert.equal(revoked.status, 401);
  assert.equal(codeOf(revoked), "TOKEN_INACTIVE");
  assert.match(revoked.headers["www-authenticate"]!, /error="invalid_token"/);

  const down = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer("opaque-unknown"),
  });
  assert.equal(down.status, 503);
  assert.equal(codeOf(down), "INTROSPECTION_UNAVAILABLE");
});

test("oauth scope gate and unknown tenant fail closed", async () => {
  const { gateway } = makeGateway();
  const reader = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer("opaque-reader"),
  });
  assert.equal(reader.status, 200, "profile:read covers the route");

  const ghost = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer("opaque-ghost-tenant"),
  });
  assert.equal(ghost.status, 403);
  assert.equal(codeOf(ghost), "OAUTH_UNKNOWN_TENANT");
});

test("insufficient introspected scope is 403 naming the missing scope", async () => {
  const { gateway, bodies } = makeGateway();
  bodies.set("opaque-writer", activeBody({ sub: "dave", scope: "orders:write" }));
  const res = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer("opaque-writer"),
  });
  assert.equal(res.status, 403);
  assert.equal(codeOf(res), "INSUFFICIENT_SCOPE");
  assert.match(res.body as string, /profile:read/);
});

test("either route: API key wins, opaque token introspects, JWT never falls back", async () => {
  const { gateway, seen, introspected } = makeGateway();
  const key = gateway.createKey({ allowedPrefixes: ["/both"], label: "k" });

  const byKey = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: { "x-api-key": key.apiKey, ...bearer("opaque-alice") },
  });
  assert.equal(byKey.status, 200);
  assert.equal(seen.at(-1)!.authType, "api-key");

  const byOpaque = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: bearer("opaque-alice"),
  });
  assert.equal(byOpaque.status, 200);
  assert.equal(seen.at(-1)!.authType, "oauth");

  // A JWT-shaped token that fails local verification is judged by the
  // JWT track alone: the introspection endpoint is never asked.
  const b64 = (v: string) => Buffer.from(v).toString("base64url");
  const signingInput = `${b64(JSON.stringify({ alg: "HS256", typ: "JWT" }))}.${b64(
    JSON.stringify({ sub: "mallory", exp: NOW_SEC + 3600 }),
  )}`;
  const badSig = createHmac("sha256", "wrong-secret-material-0123456789abcd")
    .update(signingInput)
    .digest("base64url");
  const before = introspected.length;
  const byBadJwt = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: bearer(`${signingInput}.${badSig}`),
  });
  assert.equal(byBadJwt.status, 401);
  assert.equal(codeOf(byBadJwt), "JWT_BAD_SIGNATURE");
  assert.equal(introspected.length, before, "no introspection fallback for JWTs");
});

test("opaque tokens are not introspected from routes that do not accept them", async () => {
  const { gateway, introspected } = makeGateway();
  const key = gateway.createKey({ allowedPrefixes: ["/api"], label: "k" });
  const res = await gateway.handle({
    method: "GET",
    path: "/api/x",
    headers: { "x-api-key": key.apiKey, ...bearer("opaque-alice") },
  });
  assert.equal(res.status, 200);
  assert.deepEqual(introspected, []);
});

test("either route works with introspection as the only bearer track", async () => {
  const { gateway, seen } = makeGateway({}, false);
  const res = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: bearer("opaque-alice"),
  });
  assert.equal(res.status, 200);
  assert.equal(seen[0]!.authType, "oauth");
  const doc = gateway.openApiDocument() as {
    components: { securitySchemes: Record<string, unknown> };
    paths: Record<string, Record<string, { security: unknown }>>;
  };
  assert.ok(doc.components.securitySchemes["OAuthBearerAuth"]);
  assert.equal(doc.components.securitySchemes["BearerAuth"], undefined);
  assert.deepEqual(doc.paths["/both"]!["get"]!.security, [
    { ApiKeyAuth: [] },
    { OAuthBearerAuth: [] },
  ]);
});

test("revocation: cache bound, then invalidateOAuthToken forces re-check", async () => {
  const { gateway, bodies, introspected } = makeGateway();
  const first = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer("opaque-alice"),
  });
  assert.equal(first.status, 200);
  // Issuer revokes; within the cache bound the answer still rides.
  bodies.set("opaque-alice", { active: false });
  const cached = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer("opaque-alice"),
  });
  assert.equal(cached.status, 200);
  assert.equal(introspected.length, 1);
  // Revocation webhook hook: drop the cached answer, next call fails.
  assert.equal(gateway.invalidateOAuthToken("opaque-alice"), true);
  const after = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer("opaque-alice"),
  });
  assert.equal(after.status, 401);
  assert.equal(codeOf(after), "TOKEN_INACTIVE");
});

test("admin stats endpoint reports introspection counters", async () => {
  const { gateway } = makeGateway();
  await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer("opaque-alice"),
  });
  await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer("opaque-revoked"),
  });
  const res = await gateway.handle({
    method: "GET",
    path: "/admin/oauth-introspection",
    headers: { "x-admin-key": "admin-secret" },
  });
  assert.equal(res.status, 200);
  const stats = (
    JSON.parse(res.body as string) as {
      oauthIntrospection: { authenticated: number; rejections: Record<string, number> };
    }
  ).oauthIntrospection;
  assert.equal(stats.authenticated, 1);
  assert.equal(stats.rejections["TOKEN_INACTIVE"], 1);
});

test("construction wiring fails closed both ways", () => {
  const upstreams = { api: () => ({ status: 200, body: "{}" }) };
  assert.throws(
    () =>
      new ApiGateway({
        routes: [{ prefix: "/me", upstream: "api", auth: "oauth" }],
        upstreams,
      }),
    GatewayConfigError,
  );
  assert.throws(
    () =>
      new ApiGateway({
        routes: [{ prefix: "/api", upstream: "api" }],
        upstreams,
        oauthIntrospection: { introspect: () => ({ active: false }) },
      }),
    GatewayConfigError,
  );
  assert.throws(
    () =>
      new ApiGateway({
        routes: [{ prefix: "/both", upstream: "api", auth: "either" }],
        upstreams,
      }),
    GatewayConfigError,
  );
});

test("certificate beside an introspected token is AUTH_METHOD_MIXED", async () => {
  const clock = new FakeClock();
  const fingerprint = createHash("sha256").update("cert-a").digest("hex");
  const gateway = new ApiGateway({
    routes: [{ prefix: "/both", upstream: "api", auth: "either" }],
    upstreams: { api: () => ({ status: 200, body: "{}" }) },
    tenants: [{ id: "acme" }],
    oauthIntrospection: { introspect: () => activeBody() },
    mtls: {
      bindings: [
        { fingerprint256: fingerprint, principalId: "partner-a", tenantId: "acme" },
      ],
    },
    now: clock.now,
  });
  const res = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: bearer("opaque-alice"),
    clientCertificate: {
      subject: "CN=partner-a",
      subjectAltNames: ["partner-a.example"],
      fingerprint256: fingerprint,
      issuer: "CN=Partner CA",
      notBefore: NOW_MS - 1000,
      notAfter: NOW_MS + 86_400_000,
    },
  });
  assert.equal(res.status, 401);
  assert.equal(codeOf(res), "AUTH_METHOD_MIXED");
});

test("openapi declares OAuthBearerAuth and the introspection 503", () => {
  const { gateway } = makeGateway();
  const doc = gateway.openApiDocument() as {
    components: { securitySchemes: Record<string, { scheme?: string }> };
    paths: Record<
      string,
      Record<string, { security: unknown; responses: Record<string, { description: string }> }>
    >;
  };
  assert.equal(doc.components.securitySchemes["OAuthBearerAuth"]!.scheme, "bearer");
  assert.deepEqual(doc.paths["/me"]!["get"]!.security, [
    { OAuthBearerAuth: ["profile:read"] },
  ]);
  assert.match(
    doc.paths["/me"]!["get"]!.responses["503"]!.description,
    /INTROSPECTION_UNAVAILABLE/,
  );
  assert.deepEqual(doc.paths["/both"]!["get"]!.security, [
    { ApiKeyAuth: [] },
    { BearerAuth: [] },
    { OAuthBearerAuth: [] },
  ]);
});
