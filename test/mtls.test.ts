import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import {
  ApiGateway,
  authenticateClientCertificate,
  GatewayConfigError,
  MtlsAuthError,
  normalizeFingerprint256,
  resolveMtlsConfig,
  type ClientCertificateMetadata,
  type GatewayResponse,
  type MtlsConfig,
  type UpstreamRequest,
} from "../src/gateway.js";

const NOW = 1_700_000_000_000;
const DAY = 86_400_000;
const ISSUER = "CN=Partner CA,O=Example";
const FP_A = createHash("sha256").update("cert-a").digest("hex");
const FP_B = createHash("sha256").update("cert-b").digest("hex");
const FP_C = createHash("sha256").update("cert-c").digest("hex");

class FakeClock {
  t = NOW;
  now = (): number => this.t;
  advance(ms: number): void {
    this.t += ms;
  }
}

function cert(
  overrides: Partial<ClientCertificateMetadata> = {},
): ClientCertificateMetadata {
  return {
    subject: "CN=partner-a",
    subjectAltNames: ["partner-a.example"],
    fingerprint256: FP_A,
    issuer: ISSUER,
    serialNumber: "0A1B",
    notBefore: NOW - 30 * DAY,
    notAfter: NOW + 90 * DAY,
    ...overrides,
  };
}

const colonForm = (hex: string): string =>
  hex
    .toUpperCase()
    .replace(/(..)/g, "$1:")
    .replace(/:$/, "");

function codeOf(res: GatewayResponse): string {
  return (JSON.parse(res.body as string) as { error: { code: string } }).error
    .code;
}

function makeGateway(
  clock: FakeClock,
  mtls: MtlsConfig,
  seen: UpstreamRequest[] = [],
): ApiGateway {
  return new ApiGateway({
    routes: [
      { prefix: "/partner", upstream: "api", auth: "mtls" },
      {
        prefix: "/partner-write",
        upstream: "api",
        auth: "mtls",
        requiredScopes: ["orders:write"],
      },
      { prefix: "/both", upstream: "api", auth: "either" },
      { prefix: "/plain", upstream: "api" },
    ],
    upstreams: {
      api: (req) => {
        seen.push(req);
        return { status: 200, body: JSON.stringify({ ok: true }) };
      },
    },
    tenants: [{ id: "acme" }],
    // JWT track configured so "either" is fully wired.
    jwt: { secrets: "test-hs256-secret-material-0123456789abcd" },
    mtls,
    adminKey: "admin-secret",
    now: clock.now,
  });
}

const baseMtls: MtlsConfig = {
  bindings: [
    {
      fingerprint256: FP_A,
      principalId: "partner-a",
      label: "Partner A",
      tenantId: "acme",
      scopes: ["orders:read"],
    },
    {
      subjectAltName: "partner-b.example",
      tenantId: "acme",
      scopes: ["orders:read", "orders:write"],
    },
  ],
  allowedIssuers: [ISSUER],
};

test("fingerprint binding authenticates, meters as its principal, and reaches upstream", async () => {
  const clock = new FakeClock();
  const seen: UpstreamRequest[] = [];
  const gateway = makeGateway(clock, baseMtls, seen);
  const res = await gateway.handle({
    method: "GET",
    path: "/partner/orders",
    // Colon/uppercase form from the terminator binds identically.
    clientCertificate: cert({ fingerprint256: colonForm(FP_A) }),
  });
  assert.equal(res.status, 200);
  assert.equal(seen[0]!.authType, "mtls");
  assert.equal(seen[0]!.keyId, "partner-a");
  assert.equal(seen[0]!.tenantId, "acme");
  assert.deepEqual(seen[0]!.scopes, ["orders:read"]);
  assert.equal(seen[0]!.certificate?.fingerprint256, FP_A);
  assert.equal(seen[0]!.certificate?.matchedBy, "fingerprint");
  const usage = gateway.usageFor("partner-a")!;
  assert.equal(usage.authType, "mtls");
  assert.equal(usage.label, "Partner A");
  assert.equal(usage.totalRequests, 1);
  assert.equal(gateway.mtlsStats().authenticated, 1);
  assert.equal(gateway.usageLog()[0]!.authType, "mtls");
});

test("SAN binding matches case-insensitively and defaults the principal id", async () => {
  const clock = new FakeClock();
  const seen: UpstreamRequest[] = [];
  const gateway = makeGateway(clock, baseMtls, seen);
  const res = await gateway.handle({
    method: "POST",
    path: "/partner-write/orders",
    clientCertificate: cert({
      subject: "CN=partner-b",
      subjectAltNames: ["Partner-B.Example"],
      fingerprint256: FP_B,
    }),
  });
  assert.equal(res.status, 200);
  assert.equal(seen[0]!.keyId, "mtls:partner-b.example");
  assert.equal(seen[0]!.certificate?.matchedBy, "subject-alt-name");
});

test("fingerprint binding wins over a SAN binding when both match", async () => {
  const clock = new FakeClock();
  const seen: UpstreamRequest[] = [];
  const gateway = makeGateway(
    clock,
    {
      bindings: [
        { subjectAltName: "partner-a.example", principalId: "san-principal" },
        { fingerprint256: FP_A, principalId: "fp-principal" },
      ],
    },
    seen,
  );
  const res = await gateway.handle({
    method: "GET",
    path: "/partner/x",
    clientCertificate: cert(),
  });
  assert.equal(res.status, 200);
  assert.equal(seen[0]!.keyId, "fp-principal");
});

test("missing certificate on an mtls route is CERT_MISSING; wrong-kind credential is attributed", async () => {
  const clock = new FakeClock();
  const gateway = makeGateway(clock, baseMtls);
  const key = gateway.addKey({ apiKey: "plain-key-0001", allowedPrefixes: ["*"] });
  const missing = await gateway.handle({ method: "GET", path: "/partner/x" });
  assert.equal(missing.status, 401);
  assert.equal(codeOf(missing), "CERT_MISSING");
  const wrongKind = await gateway.handle({
    method: "GET",
    path: "/partner/x",
    headers: { "x-api-key": "plain-key-0001" },
  });
  assert.equal(wrongKind.status, 401);
  assert.equal(codeOf(wrongKind), "CERT_MISSING");
  const usage = gateway.usageFor(key.id)!;
  assert.equal(usage.totalRequests, 1);
});

test("expired, not-yet-valid, revoked, untrusted-issuer, and unbound certs are named", async () => {
  const clock = new FakeClock();
  const gateway = makeGateway(clock, {
    ...baseMtls,
    revokedFingerprints: [FP_C],
  });
  const cases: Array<[ClientCertificateMetadata, number, string]> = [
    [cert({ notAfter: NOW }), 401, "CERT_EXPIRED"],
    [
      cert({ notBefore: NOW + DAY, notAfter: NOW + 90 * DAY }),
      401,
      "CERT_NOT_YET_VALID",
    ],
    [cert({ fingerprint256: FP_C }), 401, "CERT_REVOKED"],
    [cert({ issuer: "CN=Rogue CA" }), 401, "CERT_UNTRUSTED_ISSUER"],
    [
      cert({ fingerprint256: FP_B, subjectAltNames: ["stranger.example"] }),
      403,
      "CERT_UNBOUND",
    ],
  ];
  for (const [metadata, status, code] of cases) {
    const res = await gateway.handle({
      method: "GET",
      path: "/partner/x",
      clientCertificate: metadata,
    });
    assert.equal(res.status, status, code);
    assert.equal(codeOf(res), code);
  }
  assert.deepEqual(gateway.mtlsStats().rejections, {
    CERT_EXPIRED: 1,
    CERT_NOT_YET_VALID: 1,
    CERT_REVOKED: 1,
    CERT_UNTRUSTED_ISSUER: 1,
    CERT_UNBOUND: 1,
  });
  assert.equal(gateway.mtlsStats().authenticated, 0);
});

test("malformed metadata fails closed as CERT_MALFORMED", async () => {
  const clock = new FakeClock();
  const gateway = makeGateway(clock, baseMtls);
  const bad: unknown[] = [
    cert({ fingerprint256: "not-hex" }),
    cert({ subject: "  " }),
    cert({ notAfter: NOW - 40 * DAY }),
    cert({ subjectAltNames: [""] }),
    { subject: "CN=x" },
  ];
  for (const metadata of bad) {
    const res = await gateway.handle({
      method: "GET",
      path: "/partner/x",
      clientCertificate: metadata as ClientCertificateMetadata,
    });
    assert.equal(res.status, 401);
    assert.equal(codeOf(res), "CERT_MALFORMED");
  }
});

test("stale revocation snapshot fails closed with 503 until refreshed", async () => {
  const clock = new FakeClock();
  const gateway = makeGateway(clock, {
    ...baseMtls,
    revokedFingerprints: [FP_C],
    revocationSnapshotAt: NOW - 2 * DAY,
    maxRevocationSnapshotAgeMs: DAY,
  });
  const res = await gateway.handle({
    method: "GET",
    path: "/partner/x",
    clientCertificate: cert(),
  });
  assert.equal(res.status, 503);
  assert.equal(codeOf(res), "CERT_REVOCATION_STALE");
  assert.equal(gateway.mtlsStats().revocationSnapshotAgeMs, 2 * DAY);
});

test("expiring certificate authenticates with warning headers; fresh one has none", async () => {
  const clock = new FakeClock();
  const gateway = makeGateway(clock, baseMtls);
  const fresh = await gateway.handle({
    method: "GET",
    path: "/partner/x",
    clientCertificate: cert(),
  });
  assert.equal(fresh.headers["x-client-certificate-expiring"], undefined);
  const expiring = await gateway.handle({
    method: "GET",
    path: "/partner/x",
    clientCertificate: cert({ notAfter: NOW + 3 * DAY }),
  });
  assert.equal(expiring.status, 200);
  assert.equal(expiring.headers["x-client-certificate-expiring"], "true");
  assert.equal(
    expiring.headers["x-client-certificate-not-after"],
    new Date(NOW + 3 * DAY).toISOString(),
  );
  assert.equal(
    expiring.headers["x-client-certificate-expires-in-ms"],
    String(3 * DAY),
  );
  assert.equal(gateway.mtlsStats().expiryWarnings, 1);
});

test("certificate plus a second valid credential kind is AUTH_METHOD_MIXED", async () => {
  const clock = new FakeClock();
  const gateway = makeGateway(clock, baseMtls);
  gateway.addKey({ apiKey: "plain-key-0002", allowedPrefixes: ["*"] });
  for (const path of ["/partner/x", "/both/x"]) {
    const res = await gateway.handle({
      method: "GET",
      path,
      headers: { "x-api-key": "plain-key-0002" },
      clientCertificate: cert(),
    });
    assert.equal(res.status, 401, path);
    assert.equal(codeOf(res), "AUTH_METHOD_MIXED", path);
  }
  assert.equal(gateway.mtlsStats().mixedMethodRejections, 2);
  // An invalid second credential never poisons the certificate.
  const ok = await gateway.handle({
    method: "GET",
    path: "/partner/x",
    headers: { "x-api-key": "garbage-key" },
    clientCertificate: cert(),
  });
  assert.equal(ok.status, 200);
});

test("either route accepts a certificate alone; expired cert beside a valid key does not poison", async () => {
  const clock = new FakeClock();
  const seen: UpstreamRequest[] = [];
  const gateway = makeGateway(clock, baseMtls, seen);
  gateway.addKey({ apiKey: "plain-key-0003", allowedPrefixes: ["*"] });
  const certOnly = await gateway.handle({
    method: "GET",
    path: "/both/x",
    clientCertificate: cert(),
  });
  assert.equal(certOnly.status, 200);
  assert.equal(seen[0]!.authType, "mtls");
  const keyWithExpiredCert = await gateway.handle({
    method: "GET",
    path: "/both/x",
    headers: { "x-api-key": "plain-key-0003" },
    clientCertificate: cert({ notAfter: NOW - DAY }),
  });
  assert.equal(keyWithExpiredCert.status, 200);
  assert.equal(seen[1]!.authType, "api-key");
});

test("requiredScopes gates certificate bindings like JWT scopes", async () => {
  const clock = new FakeClock();
  const gateway = makeGateway(clock, baseMtls);
  const res = await gateway.handle({
    method: "POST",
    path: "/partner-write/orders",
    clientCertificate: cert(), // partner-a carries only orders:read
  });
  assert.equal(res.status, 403);
  assert.equal(codeOf(res), "INSUFFICIENT_SCOPE");
  assert.equal(res.headers["www-authenticate"], undefined);
  const body = JSON.parse(res.body as string) as {
    error: { missingScopes: string[] };
  };
  assert.deepEqual(body.error.missingScopes, ["orders:write"]);
  const usage = gateway.usageFor("partner-a")!;
  assert.equal(usage.scopeRejections, 1);
});

test("certificate on an api-key route is ignored whole", async () => {
  const clock = new FakeClock();
  const seen: UpstreamRequest[] = [];
  const gateway = makeGateway(clock, baseMtls, seen);
  gateway.addKey({ apiKey: "plain-key-0004", allowedPrefixes: ["*"] });
  const res = await gateway.handle({
    method: "GET",
    path: "/plain/x",
    headers: { "x-api-key": "plain-key-0004" },
    clientCertificate: cert({ notAfter: NOW - DAY }), // expired, irrelevant here
  });
  assert.equal(res.status, 200);
  assert.equal(seen[0]!.authType, "api-key");
  assert.equal(gateway.mtlsStats().authenticated, 0);
  assert.deepEqual(gateway.mtlsStats().rejections, {});
});

test("unknown path: valid cert gets 404, expired cert is named, no credential is 401", async () => {
  const clock = new FakeClock();
  const gateway = makeGateway(clock, baseMtls);
  const notFound = await gateway.handle({
    method: "GET",
    path: "/nope",
    clientCertificate: cert(),
  });
  assert.equal(notFound.status, 404);
  const expired = await gateway.handle({
    method: "GET",
    path: "/nope",
    clientCertificate: cert({ notAfter: NOW - DAY }),
  });
  assert.equal(expired.status, 401);
  assert.equal(codeOf(expired), "CERT_EXPIRED");
  const anon = await gateway.handle({ method: "GET", path: "/nope" });
  assert.equal(anon.status, 401);
  assert.equal(codeOf(anon), "UNAUTHORIZED");
});

test("construction fails closed: mtls route without config, dead config, bad bindings", () => {
  const clock = new FakeClock();
  const upstreams = { api: () => ({ status: 200, body: "{}" }) };
  assert.throws(
    () =>
      new ApiGateway({
        routes: [{ prefix: "/p", upstream: "api", auth: "mtls" }],
        upstreams,
        now: clock.now,
      }),
    GatewayConfigError,
  );
  assert.throws(
    () =>
      new ApiGateway({
        routes: [{ prefix: "/p", upstream: "api" }],
        upstreams,
        mtls: baseMtls,
        now: clock.now,
      }),
    GatewayConfigError,
  );
  assert.throws(
    () =>
      new ApiGateway({
        routes: [{ prefix: "/p", upstream: "api", auth: "mtls" }],
        upstreams,
        mtls: { bindings: [{ fingerprint256: FP_A, tenantId: "ghost" }] },
        now: clock.now,
      }),
    GatewayConfigError,
  );
  assert.throws(
    () => resolveMtlsConfig({ bindings: [] }),
    /non-empty/,
  );
  assert.throws(
    () =>
      resolveMtlsConfig({
        bindings: [{ fingerprint256: FP_A, subjectAltName: "x.example" }],
      }),
    /exactly one/,
  );
  assert.throws(
    () =>
      resolveMtlsConfig({
        bindings: [
          { fingerprint256: FP_A, principalId: "same" },
          { fingerprint256: FP_B, principalId: "same" },
        ],
      }),
    /duplicate mtls principalId/,
  );
  assert.throws(
    () =>
      resolveMtlsConfig({
        bindings: [{ fingerprint256: FP_A }],
        maxRevocationSnapshotAgeMs: DAY,
      }),
    /revocationSnapshotAt/,
  );
});

test("clock skew widens both validity bounds when configured", () => {
  const config = resolveMtlsConfig({
    bindings: [{ fingerprint256: FP_A }],
    clockSkewMs: 60_000,
  });
  const justExpired = authenticateClientCertificate(
    cert({ notAfter: NOW - 30_000 }),
    config,
    NOW,
  );
  assert.equal(justExpired.principalId, `mtls:fp:${FP_A.slice(0, 16)}`);
  assert.throws(
    () =>
      authenticateClientCertificate(
        cert({ notAfter: NOW - 61_000 }),
        config,
        NOW,
      ),
    (err: unknown) =>
      err instanceof MtlsAuthError && err.code === "CERT_EXPIRED",
  );
});

test("normalizeFingerprint256 accepts colon form and rejects garbage", () => {
  assert.equal(normalizeFingerprint256(colonForm(FP_A)), FP_A);
  assert.equal(normalizeFingerprint256(FP_A.toUpperCase()), FP_A);
  assert.equal(normalizeFingerprint256("abcd"), undefined);
  assert.equal(normalizeFingerprint256(42), undefined);
});

test("admin /admin/mtls exposes counters; OpenAPI declares mutualTLS", async () => {
  const clock = new FakeClock();
  const gateway = makeGateway(clock, baseMtls);
  await gateway.handle({
    method: "GET",
    path: "/partner/x",
    clientCertificate: cert(),
  });
  const admin = await gateway.handle({
    method: "GET",
    path: "/admin/mtls",
    headers: { "x-admin-key": "admin-secret" },
  });
  assert.equal(admin.status, 200);
  const stats = (
    JSON.parse(admin.body as string) as {
      mtls: { enabled: boolean; bindings: number; authenticated: number };
    }
  ).mtls;
  assert.equal(stats.enabled, true);
  assert.equal(stats.bindings, 2);
  assert.equal(stats.authenticated, 1);

  const doc = gateway.openApiDocument() as {
    components: { securitySchemes: Record<string, { type: string }> };
    paths: Record<
      string,
      { get: { security: Array<Record<string, string[]>> } }
    >;
  };
  assert.equal(doc.components.securitySchemes["MutualTlsAuth"]!.type, "mutualTLS");
  assert.deepEqual(doc.paths["/partner"]!.get.security, [{ MutualTlsAuth: [] }]);
  assert.deepEqual(doc.paths["/both"]!.get.security, [
    { ApiKeyAuth: [] },
    { BearerAuth: [] },
    { MutualTlsAuth: [] },
  ]);
});
