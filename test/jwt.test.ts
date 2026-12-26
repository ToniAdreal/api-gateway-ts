import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { test } from "node:test";
import {
  ApiGateway,
  GatewayConfigError,
  JwtConfigError,
  JwtVerificationError,
  resolveJwtConfig,
  verifyJwt,
  type GatewayOptions,
  type GatewayResponse,
  type Jwk,
  type UpstreamRequest,
} from "../src/gateway.js";

const NOW_MS = 1_700_000_000_000;
const NOW_SEC = NOW_MS / 1000;
const SECRET_1 = "test-hs256-secret-one-material-0123456789";
const SECRET_2 = "test-hs256-secret-two-material-9876543210";
const ISSUER = "https://issuer.example";
const AUDIENCE = "api-gateway";

class FakeClock {
  t = NOW_MS;
  now = (): number => this.t;
  advance(ms: number): void {
    this.t += ms;
  }
}

const b64url = (value: string | Buffer): string =>
  Buffer.from(value).toString("base64url");

function hs256Token(
  claims: Record<string, unknown>,
  secret: string = SECRET_1,
  header: Record<string, unknown> = {},
): string {
  const signingInput = `${b64url(JSON.stringify({ alg: "HS256", typ: "JWT", ...header }))}.${b64url(JSON.stringify(claims))}`;
  const signature = createHmac("sha256", secret).update(signingInput).digest();
  return `${signingInput}.${b64url(signature)}`;
}

const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const rsaJwk: Jwk = {
  ...(rsa.publicKey.export({ format: "jwk" }) as Jwk),
  kid: "rsa-1",
  use: "sig",
  alg: "RS256",
};

function rs256Token(
  claims: Record<string, unknown>,
  header: Record<string, unknown> = {},
): string {
  const signingInput = `${b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "rsa-1", ...header }))}.${b64url(JSON.stringify(claims))}`;
  const signature = cryptoSign("RSA-SHA256", Buffer.from(signingInput), rsa.privateKey);
  return `${signingInput}.${b64url(signature)}`;
}

function baseClaims(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    sub: "alice",
    iss: ISSUER,
    aud: AUDIENCE,
    exp: NOW_SEC + 3600,
    scope: "profile:read orders:write",
    ...overrides,
  };
}

function assertJwtCode(fn: () => unknown, code: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof JwtVerificationError, `expected JwtVerificationError, got ${String(err)}`);
    assert.equal(err.code, code);
    return true;
  });
}

function errorCode(res: GatewayResponse): string {
  return (JSON.parse(res.body as string) as { error: { code: string } }).error.code;
}

// ------------------------------------------------------------ verifyJwt

test("HS256 verification selects the secret by kid and extracts identity", () => {
  const resolved = resolveJwtConfig({
    secrets: { "hs-1": SECRET_1, "hs-2": SECRET_2 },
    issuer: ISSUER,
    audience: AUDIENCE,
  });
  const identity = verifyJwt(
    hs256Token(baseClaims({ tenant_id: "acme" }), SECRET_2, { kid: "hs-2" }),
    resolved,
    NOW_MS,
  );
  assert.equal(identity.subject, "alice");
  assert.equal(identity.tenantId, "acme");
  assert.deepEqual(identity.scopes, ["profile:read", "orders:write"]);
  assert.equal(identity.kid, "hs-2");
  assert.equal(identity.algorithm, "HS256");

  // Signed with secret two but naming kid hs-1: selection is by kid,
  // so this is a signature failure, not a fallback to the other key.
  assertJwtCode(
    () => verifyJwt(hs256Token(baseClaims(), SECRET_2, { kid: "hs-1" }), resolved, NOW_MS),
    "JWT_BAD_SIGNATURE",
  );
});

test("kid-less tokens use the default secret or the sole key of their kind", () => {
  const withDefault = resolveJwtConfig({ secrets: SECRET_1 });
  assert.equal(verifyJwt(hs256Token(baseClaims()), withDefault, NOW_MS).subject, "alice");

  const soleKidKey = resolveJwtConfig({ secrets: { "hs-1": SECRET_1 } });
  assert.equal(verifyJwt(hs256Token(baseClaims()), soleKidKey, NOW_MS).subject, "alice");

  // Two kid-addressed secrets and no kid on the token: ambiguous.
  const ambiguous = resolveJwtConfig({ secrets: { "hs-1": SECRET_1, "hs-2": SECRET_2 } });
  assertJwtCode(
    () => verifyJwt(hs256Token(baseClaims()), ambiguous, NOW_MS),
    "JWT_UNKNOWN_KID",
  );
  assertJwtCode(
    () => verifyJwt(hs256Token(baseClaims(), SECRET_1, { kid: "nope" }), ambiguous, NOW_MS),
    "JWT_UNKNOWN_KID",
  );
});

test("RS256 and HS256 verify side by side from one injected JWKS document", () => {
  const resolved = resolveJwtConfig({
    jwks: {
      keys: [
        rsaJwk,
        { kty: "oct", kid: "oct-1", use: "sig", alg: "HS256", k: b64url(SECRET_1) },
      ],
    },
    issuer: ISSUER,
    audience: AUDIENCE,
  });
  const rsIdentity = verifyJwt(rs256Token(baseClaims()), resolved, NOW_MS);
  assert.equal(rsIdentity.algorithm, "RS256");
  assert.equal(rsIdentity.subject, "alice");
  const hsIdentity = verifyJwt(
    hs256Token(baseClaims(), SECRET_1, { kid: "oct-1" }),
    resolved,
    NOW_MS,
  );
  assert.equal(hsIdentity.algorithm, "HS256");
});

test("alg none and other algorithms are rejected by name", () => {
  const resolved = resolveJwtConfig({ secrets: SECRET_1 });
  const noneToken = `${b64url(JSON.stringify({ alg: "none", typ: "JWT" }))}.${b64url(JSON.stringify(baseClaims()))}.`;
  assertJwtCode(() => verifyJwt(noneToken, resolved, NOW_MS), "JWT_ALG_NOT_ALLOWED");
  const hs384 = hs256Token(baseClaims(), SECRET_1, { alg: "HS384" });
  assertJwtCode(() => verifyJwt(hs384, resolved, NOW_MS), "JWT_ALG_NOT_ALLOWED");
});

test("algorithm confusion: a kid's key kind is fixed at configuration time", () => {
  const resolved = resolveJwtConfig({
    jwks: {
      keys: [
        rsaJwk,
        { kty: "oct", kid: "oct-1", k: b64url(SECRET_1) },
      ],
    },
  });
  // Classic RS256->HS256 confusion: HMAC-sign with the RSA public key
  // bytes and name the RSA kid. Refused before any HMAC check.
  const publicKeyBytes = rsa.publicKey.export({ format: "pem", type: "spki" }) as string;
  const confused = hs256Token(baseClaims(), publicKeyBytes, { kid: "rsa-1" });
  assertJwtCode(() => verifyJwt(confused, resolved, NOW_MS), "JWT_ALG_NOT_ALLOWED");
  // And the mirror image: an RS256 token naming the oct kid.
  const mirror = rs256Token(baseClaims(), { kid: "oct-1" });
  assertJwtCode(() => verifyJwt(mirror, resolved, NOW_MS), "JWT_ALG_NOT_ALLOWED");
});

test("exp and nbf boundaries honor the injectable clock and tolerance", () => {
  const strict = resolveJwtConfig({ secrets: SECRET_1 });
  // At the exact exp instant the token is already expired (RFC 7519:
  // current time must be before exp).
  assertJwtCode(
    () => verifyJwt(hs256Token(baseClaims({ exp: NOW_SEC })), strict, NOW_MS),
    "JWT_EXPIRED",
  );
  assert.equal(
    verifyJwt(hs256Token(baseClaims({ exp: NOW_SEC + 1 })), strict, NOW_MS).subject,
    "alice",
  );
  assertJwtCode(
    () => verifyJwt(hs256Token(baseClaims({ nbf: NOW_SEC + 1 })), strict, NOW_MS),
    "JWT_NOT_YET_VALID",
  );
  assert.equal(
    verifyJwt(hs256Token(baseClaims({ nbf: NOW_SEC })), strict, NOW_MS).subject,
    "alice",
  );

  const tolerant = resolveJwtConfig({ secrets: SECRET_1, clockToleranceSec: 60 });
  assert.equal(
    verifyJwt(hs256Token(baseClaims({ exp: NOW_SEC - 59 })), tolerant, NOW_MS).subject,
    "alice",
  );
  assertJwtCode(
    () => verifyJwt(hs256Token(baseClaims({ exp: NOW_SEC - 60 })), tolerant, NOW_MS),
    "JWT_EXPIRED",
  );
  assert.equal(
    verifyJwt(hs256Token(baseClaims({ nbf: NOW_SEC + 60 })), tolerant, NOW_MS).subject,
    "alice",
  );
  assertJwtCode(
    () => verifyJwt(hs256Token(baseClaims({ nbf: NOW_SEC + 61 })), tolerant, NOW_MS),
    "JWT_NOT_YET_VALID",
  );
});

test("issuer and audience allowlists are enforced after signature verification", () => {
  const resolved = resolveJwtConfig({
    secrets: SECRET_1,
    issuer: [ISSUER, "https://other-issuer.example"],
    audience: AUDIENCE,
  });
  assert.equal(verifyJwt(hs256Token(baseClaims()), resolved, NOW_MS).subject, "alice");
  assert.equal(
    verifyJwt(
      hs256Token(baseClaims({ iss: "https://other-issuer.example", aud: ["other", AUDIENCE] })),
      resolved,
      NOW_MS,
    ).subject,
    "alice",
  );
  assertJwtCode(
    () => verifyJwt(hs256Token(baseClaims({ iss: "https://evil.example" })), resolved, NOW_MS),
    "JWT_ISSUER_MISMATCH",
  );
  const { iss: _iss, ...noIssuer } = baseClaims();
  assertJwtCode(() => verifyJwt(hs256Token(noIssuer), resolved, NOW_MS), "JWT_ISSUER_MISMATCH");
  assertJwtCode(
    () => verifyJwt(hs256Token(baseClaims({ aud: "someone-else" })), resolved, NOW_MS),
    "JWT_AUDIENCE_MISMATCH",
  );
  assertJwtCode(
    () => verifyJwt(hs256Token(baseClaims({ aud: ["a", "b"] })), resolved, NOW_MS),
    "JWT_AUDIENCE_MISMATCH",
  );
  const { aud: _aud, ...noAudience } = baseClaims();
  assertJwtCode(
    () => verifyJwt(hs256Token(noAudience), resolved, NOW_MS),
    "JWT_AUDIENCE_MISMATCH",
  );
});

test("malformed tokens and bad signatures get named codes", () => {
  const resolved = resolveJwtConfig({ secrets: SECRET_1 });
  assertJwtCode(() => verifyJwt("only.two", resolved, NOW_MS), "JWT_MALFORMED");
  assertJwtCode(() => verifyJwt("", resolved, NOW_MS), "JWT_MALFORMED");
  const good = hs256Token(baseClaims());
  const [head, payload, signature] = good.split(".");
  // The payload is never parsed before the signature check, so a
  // garbled payload segment is a signature failure first.
  assertJwtCode(
    () => verifyJwt(`${head}.not+base64url!.${signature}`, resolved, NOW_MS),
    "JWT_BAD_SIGNATURE",
  );
  // A correctly signed but non-JSON payload is malformed.
  const notJsonInput = `${head}.${b64url("not json")}`;
  const notJsonSig = createHmac("sha256", SECRET_1).update(notJsonInput).digest();
  assertJwtCode(
    () => verifyJwt(`${notJsonInput}.${b64url(notJsonSig)}`, resolved, NOW_MS),
    "JWT_MALFORMED",
  );
  // Tampered payload under the original signature.
  const tampered = `${head}.${b64url(JSON.stringify(baseClaims({ sub: "mallory" })))}.${signature}`;
  assertJwtCode(() => verifyJwt(tampered, resolved, NOW_MS), "JWT_BAD_SIGNATURE");
  assertJwtCode(
    () => verifyJwt(hs256Token(baseClaims(), SECRET_2), resolved, NOW_MS),
    "JWT_BAD_SIGNATURE",
  );
  // Missing exp is malformed by default; requireExp: false opts out.
  const { exp: _exp, ...noExp } = baseClaims();
  assertJwtCode(() => verifyJwt(hs256Token(noExp), resolved, NOW_MS), "JWT_MALFORMED");
  const lax = resolveJwtConfig({ secrets: SECRET_1, requireExp: false });
  assert.equal(verifyJwt(hs256Token(noExp), lax, NOW_MS).subject, "alice");
  assertJwtCode(
    () => verifyJwt(hs256Token(baseClaims({ exp: "tomorrow" })), resolved, NOW_MS),
    "JWT_MALFORMED",
  );
  void payload;
});

test("scope and tenant claims parse from configurable claim names", () => {
  const resolved = resolveJwtConfig({
    secrets: SECRET_1,
    scopeClaim: "scp",
    tenantClaim: "tid",
  });
  const identity = verifyJwt(
    hs256Token(baseClaims({ scp: ["read", "write"], tid: "globex", scope: "ignored" })),
    resolved,
    NOW_MS,
  );
  assert.deepEqual(identity.scopes, ["read", "write"]);
  assert.equal(identity.tenantId, "globex");
  // No scope claim at all: empty scopes, not an error.
  const { scope: _scope, ...noScope } = baseClaims();
  const plain = resolveJwtConfig({ secrets: SECRET_1 });
  assert.deepEqual(verifyJwt(hs256Token(noScope), plain, NOW_MS).scopes, []);
});

test("invalid JWT configuration fails closed at construction", () => {
  assert.throws(() => resolveJwtConfig({}), JwtConfigError);
  assert.throws(() => resolveJwtConfig({ secrets: "short" }), JwtConfigError);
  assert.throws(
    () =>
      resolveJwtConfig({
        secrets: { "hs-1": SECRET_1 },
        jwks: { keys: [{ kty: "oct", kid: "hs-1", k: b64url(SECRET_2) }] },
      }),
    JwtConfigError,
  );
  assert.throws(
    () => resolveJwtConfig({ jwks: { keys: [{ kty: "EC", kid: "ec-1" }] } }),
    JwtConfigError,
  );
  assert.throws(
    () =>
      resolveJwtConfig({
        jwks: { keys: [{ kty: "oct", kid: "o", use: "enc", k: b64url(SECRET_1) }] },
      }),
    JwtConfigError,
  );
  assert.throws(
    () =>
      resolveJwtConfig({
        jwks: { keys: [{ kty: "oct", kid: "o", alg: "RS256", k: b64url(SECRET_1) }] },
      }),
    JwtConfigError,
  );
  const weak = generateKeyPairSync("rsa", { modulusLength: 1024 });
  assert.throws(
    () =>
      resolveJwtConfig({
        jwks: {
          keys: [
            { ...(weak.publicKey.export({ format: "jwk" }) as Jwk), kid: "weak" },
          ],
        },
      }),
    JwtConfigError,
  );
  assert.throws(
    () =>
      resolveJwtConfig({
        jwks: {
          keys: [
            { kty: "oct", k: b64url(SECRET_1) },
            { kty: "oct", k: b64url(SECRET_2) },
          ],
        },
      }),
    JwtConfigError,
  );
  assert.throws(
    () => resolveJwtConfig({ secrets: SECRET_1, clockToleranceSec: -1 }),
    JwtConfigError,
  );
});

// ------------------------------------------------------------- gateway

function makeGateway(clock: FakeClock, overrides: Partial<GatewayOptions> = {}) {
  const seen: UpstreamRequest[] = [];
  const gateway = new ApiGateway({
    routes: [
      { prefix: "/api", upstream: "api" },
      { prefix: "/me", upstream: "api", auth: "jwt", requiredScopes: ["profile:read"] },
      { prefix: "/both", upstream: "api", auth: "either", requiredScopes: ["profile:read"] },
    ],
    upstreams: {
      api: (req) => {
        seen.push(req);
        return { status: 200, body: "ok" };
      },
    },
    adminKey: "test-admin-key",
    abuse: { windowMs: 10_000, burstLimit: 1000, banDurationMs: 30_000 },
    rateLimit: { capacity: 1000, refillPerSecond: 1000 },
    tenants: [{ id: "acme", quota: { limit: 10, windowMs: 60_000 } }],
    jwt: {
      secrets: { "hs-1": SECRET_1 },
      issuer: ISSUER,
      audience: AUDIENCE,
    },
    now: clock.now,
    ...overrides,
  });
  return { gateway, seen };
}

const bearer = (token: string) => ({ authorization: `Bearer ${token}` });
const aliceToken = (overrides: Record<string, unknown> = {}) =>
  hs256Token(baseClaims(overrides), SECRET_1, { kid: "hs-1" });

test("jwt route: missing token 401s, valid token proxies with identity and metering", async () => {
  const clock = new FakeClock();
  const { gateway, seen } = makeGateway(clock);

  const missing = await gateway.handle({ method: "GET", path: "/me/profile" });
  assert.equal(missing.status, 401);
  assert.equal(errorCode(missing), "JWT_MISSING_TOKEN");
  assert.match(missing.headers["www-authenticate"] ?? "", /^Bearer /);

  const expired = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer(aliceToken({ exp: NOW_SEC - 10 })),
  });
  assert.equal(expired.status, 401);
  assert.equal(errorCode(expired), "JWT_EXPIRED");
  assert.match(expired.headers["www-authenticate"] ?? "", /error="invalid_token"/);
  const rejected = gateway.usageLog().at(-1);
  assert.equal(rejected?.outcome, "jwt_rejected");
  assert.equal(rejected?.keyId, null, "unverified tokens are never attributed");

  const ok = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer(aliceToken()),
  });
  assert.equal(ok.status, 200);
  assert.equal(seen.at(-1)?.authType, "jwt");
  assert.equal(seen.at(-1)?.subject, "alice");
  assert.equal(seen.at(-1)?.keyId, "jwt:alice");
  assert.deepEqual(seen.at(-1)?.scopes, ["profile:read", "orders:write"]);

  const usage = gateway.usageFor("jwt:alice");
  assert.equal(usage?.authType, "jwt");
  assert.equal(usage?.totalRequests, 1);
  assert.equal(usage?.proxied, 1);
  const entry = gateway.usageLog().at(-1);
  assert.equal(entry?.authType, "jwt");
  assert.equal(entry?.keyId, "jwt:alice");
  assert.equal(entry?.outcome, "proxied");
});

test("requiredScopes gate: insufficient scope is a named 403 with the missing list", async () => {
  const clock = new FakeClock();
  const { gateway, seen } = makeGateway(clock);
  const res = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer(aliceToken({ scope: "orders:write" })),
  });
  assert.equal(res.status, 403);
  assert.equal(errorCode(res), "INSUFFICIENT_SCOPE");
  const body = JSON.parse(res.body as string) as {
    error: { requiredScopes: string[]; missingScopes: string[] };
  };
  assert.deepEqual(body.error.requiredScopes, ["profile:read"]);
  assert.deepEqual(body.error.missingScopes, ["profile:read"]);
  assert.match(res.headers["www-authenticate"] ?? "", /error="insufficient_scope"/);
  assert.equal(seen.length, 0, "upstream never called");
  assert.equal(gateway.usageFor("jwt:alice")?.scopeRejections, 1);
  assert.equal(gateway.usageLog().at(-1)?.outcome, "insufficient_scope");
});

test("either route accepts whichever credential verifies; API key identity wins ties", async () => {
  const clock = new FakeClock();
  const { gateway, seen } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: "either-key-0001", allowedPrefixes: ["/both"] });

  const byKey = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: { "x-api-key": key.apiKey },
  });
  assert.equal(byKey.status, 200, "API-key callers are not scope-gated");
  assert.equal(seen.at(-1)?.authType, "api-key");

  const byJwt = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: bearer(aliceToken()),
  });
  assert.equal(byJwt.status, 200);
  assert.equal(seen.at(-1)?.authType, "jwt");

  const neither = await gateway.handle({ method: "GET", path: "/both/x" });
  assert.equal(neither.status, 401);
  assert.equal(errorCode(neither), "UNAUTHORIZED");

  const badJwtGoodKey = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: { "x-api-key": key.apiKey, ...bearer("garbage.token.here") },
  });
  assert.equal(badJwtGoodKey.status, 200, "invalid other-kind credential does not poison");
  assert.equal(seen.at(-1)?.authType, "api-key");

  const goodJwtBadKey = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: { "x-api-key": "wrong-key-000000", ...bearer(aliceToken()) },
  });
  assert.equal(goodJwtBadKey.status, 200);
  assert.equal(seen.at(-1)?.authType, "jwt");

  const bothBad = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: { "x-api-key": "wrong-key-000000", ...bearer(aliceToken({ exp: NOW_SEC - 1 })) },
  });
  assert.equal(bothBad.status, 401);
  assert.equal(errorCode(bothBad), "JWT_EXPIRED", "presented bearer failure is named");

  const bothGood = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: { "x-api-key": key.apiKey, ...bearer(aliceToken()) },
  });
  assert.equal(bothGood.status, 200);
  assert.equal(seen.at(-1)?.keyId, key.id, "API-key identity wins when both verify");

  // JWT callers on an either route are still scope-gated.
  const scopedOut = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: bearer(aliceToken({ scope: "orders:write" })),
  });
  assert.equal(scopedOut.status, 403);
  assert.equal(errorCode(scopedOut), "INSUFFICIENT_SCOPE");
});

test("valid credential of the wrong kind is rejected and attributed", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: "wrong-kind-0001", allowedPrefixes: ["*"] });

  const jwtOnApiKeyRoute = await gateway.handle({
    method: "GET",
    path: "/api/x",
    headers: bearer(aliceToken()),
  });
  assert.equal(jwtOnApiKeyRoute.status, 401);
  assert.equal(errorCode(jwtOnApiKeyRoute), "UNAUTHORIZED");
  assert.equal(gateway.usageFor("jwt:alice")?.totalRequests, 1);
  assert.equal(gateway.usageLog().at(-1)?.keyId, "jwt:alice");

  const keyOnJwtRoute = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: { "x-api-key": key.apiKey },
  });
  assert.equal(keyOnJwtRoute.status, 401);
  assert.equal(errorCode(keyOnJwtRoute), "JWT_MISSING_TOKEN");
  assert.equal(gateway.usageFor(key.id)?.totalRequests, 1);
  assert.equal(gateway.usageLog().at(-1)?.keyId, key.id);
});

test("tenant claim binds quota attribution; unknown tenants fail closed", async () => {
  const clock = new FakeClock();
  const { gateway, seen } = makeGateway(clock);

  const acme = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer(aliceToken({ tenant_id: "acme" })),
  });
  assert.equal(acme.status, 200);
  assert.equal(seen.at(-1)?.tenantId, "acme");
  assert.equal(acme.headers["x-quota-tenant"], "acme");
  assert.equal(acme.headers["x-quota-remaining"], "9");
  const tenantUsage = gateway.tenantUsageFor("acme");
  assert.deepEqual(
    tenantUsage?.keys.filter((k) => k.used > 0),
    [{ keyId: "jwt:alice", used: 1 }],
  );

  const unknown = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer(aliceToken({ tenant_id: "nope" })),
  });
  assert.equal(unknown.status, 403);
  assert.equal(errorCode(unknown), "JWT_UNKNOWN_TENANT");
  assert.equal(gateway.usageLog().at(-1)?.outcome, "jwt_unknown_tenant");

  const noTenant = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer(aliceToken()),
  });
  assert.equal(noTenant.status, 200);
  assert.equal(seen.at(-1)?.tenantId, "default");
  assert.equal(noTenant.headers["x-quota-tenant"], undefined);
});

test("subject-less tokens are rejected: no stable principal to meter", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const { sub: _sub, ...noSub } = baseClaims();
  const res = await gateway.handle({
    method: "GET",
    path: "/me/profile",
    headers: bearer(hs256Token(noSub, SECRET_1, { kid: "hs-1" })),
  });
  assert.equal(res.status, 401);
  assert.equal(errorCode(res), "JWT_MISSING_SUBJECT");
});

test("JWT wiring mistakes are construction errors, never silent", () => {
  const base: GatewayOptions = {
    routes: [{ prefix: "/me", upstream: "api", auth: "jwt" }],
    upstreams: { api: () => ({ status: 200 }) },
  };
  assert.throws(() => new ApiGateway(base), GatewayConfigError);
  assert.throws(
    () =>
      new ApiGateway({
        routes: [{ prefix: "/api", upstream: "api" }],
        upstreams: base.upstreams,
        jwt: { secrets: SECRET_1 },
      }),
    GatewayConfigError,
  );
  assert.throws(
    () =>
      new ApiGateway({
        routes: [{ prefix: "/api", upstream: "api", requiredScopes: ["read"] }],
        upstreams: base.upstreams,
        jwt: { secrets: SECRET_1 },
      }),
    GatewayConfigError,
  );
  assert.throws(
    () =>
      new ApiGateway({
        routes: [
          { prefix: "/me", upstream: "api", auth: "oauth" as never },
        ],
        upstreams: base.upstreams,
        jwt: { secrets: SECRET_1 },
      }),
    GatewayConfigError,
  );
  assert.throws(
    () => new ApiGateway({ ...base, jwt: { secrets: "short" } }),
    GatewayConfigError,
  );
});

test("OpenAPI declares BearerAuth and per-route security from the same table", () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const doc = gateway.openApiDocument() as {
    paths: Record<string, Record<string, { security: unknown }>>;
    components: { securitySchemes: Record<string, Record<string, string>> };
  };
  assert.equal(doc.components.securitySchemes["BearerAuth"]?.["scheme"], "bearer");
  assert.equal(doc.components.securitySchemes["BearerAuth"]?.["bearerFormat"], "JWT");
  assert.deepEqual(doc.paths["/me"]!["get"]!.security, [
    { BearerAuth: ["profile:read"] },
  ]);
  assert.deepEqual(doc.paths["/both"]!["get"]!.security, [
    { ApiKeyAuth: [] },
    { BearerAuth: ["profile:read"] },
  ]);
  assert.deepEqual(doc.paths["/api"]!["get"]!.security, [{ ApiKeyAuth: [] }]);

  const keyOnly = new ApiGateway({
    routes: [{ prefix: "/api", upstream: "api" }],
    upstreams: { api: () => ({ status: 200 }) },
  });
  const keyOnlyDoc = keyOnly.openApiDocument() as typeof doc;
  assert.equal(keyOnlyDoc.components.securitySchemes["BearerAuth"], undefined);
});

test("rate-limit buckets are per JWT subject", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock, {
    routes: [
      {
        prefix: "/me",
        upstream: "api",
        auth: "jwt",
        rateLimit: { capacity: 1, refillPerSecond: 0.001 },
      },
    ],
  });
  const call = (sub: string) =>
    gateway.handle({
      method: "GET",
      path: "/me/profile",
      headers: bearer(aliceToken({ sub })),
    });
  assert.equal((await call("alice")).status, 200);
  assert.equal((await call("alice")).status, 429);
  assert.equal((await call("bob")).status, 200, "bob's bucket is untouched");
});

test("unknown paths: 401 without a valid credential, 404 with one", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const anonymous = await gateway.handle({ method: "GET", path: "/nope" });
  assert.equal(anonymous.status, 401);
  assert.equal(errorCode(anonymous), "UNAUTHORIZED");

  const invalidJwt = await gateway.handle({
    method: "GET",
    path: "/nope",
    headers: bearer(aliceToken({ exp: NOW_SEC - 1 })),
  });
  assert.equal(invalidJwt.status, 401);
  assert.equal(errorCode(invalidJwt), "JWT_EXPIRED");

  const validJwt = await gateway.handle({
    method: "GET",
    path: "/nope",
    headers: bearer(aliceToken()),
  });
  assert.equal(validJwt.status, 404);
  assert.equal(errorCode(validJwt), "NO_ROUTE");
  assert.equal(gateway.usageLog().at(-1)?.keyId, "jwt:alice");
});
