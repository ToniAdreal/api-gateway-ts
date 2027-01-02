import { createHash, createHmac } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { ApiGateway, cohortBucket, type GatewayResponse } from "./gateway.js";

/**
 * Scripted in-process demo (`npm run demo`): drives the gateway with a fake
 * clock through auth, rate limiting, a burst ban, auto-unban, the circuit
 * breaker lifecycle, a retried request, and the admin surface, printing
 * every decision.
 */
async function main(): Promise<void> {
  let nowMs = 1_700_000_000_000;
  const flakySequence = [500, 500, 200, 500];
  let flakyFixed = 200;
  const retrySequence = [500, 200];
  let catalogCalls = 0;
  let poolAStatus = 200;
  const gateway = new ApiGateway({
    routes: [
      { prefix: "/api", upstream: "echo", rateLimit: { capacity: 3, refillPerSecond: 1 } },
      { prefix: "/billing", upstream: "echo" },
      {
        prefix: "/web",
        upstream: "echo",
        methods: ["GET", "POST"],
        cors: {
          allowedOrigins: ["https://app.example.com", "https://*.example.org"],
          allowCredentials: true,
        },
      },
      {
        prefix: "/v1",
        upstream: "echo",
        // Deprecated a day before the demo clock starts; removed
        // 180s after it, with /api as the successor version.
        version: {
          version: "v1",
          deprecatedAt: 1_699_913_600_000,
          sunsetAt: 1_700_000_180_000,
          successor: "/api",
        },
      },
      {
        prefix: "/catalog",
        upstream: "catalog",
        methods: ["GET"],
        cache: { ttlMs: 60_000, varyHeaders: ["accept-language"] },
      },
      {
        prefix: "/reports",
        upstream: "reports",
        methods: ["GET"],
        compression: { minBytes: 256 },
      },
      {
        prefix: "/pool",
        upstream: "pool-a",
        methods: ["GET"],
        pool: {
          members: [
            { upstream: "pool-a", weight: 2 },
            { upstream: "pool-b", weight: 1 },
          ],
          failureThreshold: 2,
          ejectionCooldownMs: 30_000,
          slowStartMs: 10_000,
        },
      },
      {
        prefix: "/checkout",
        upstream: "checkout-v1",
        methods: ["GET"],
        // Canary variant starts at 0%: the walkthrough ramps it to
        // 100% through the admin surface, moving every principal.
        canary: { upstream: "checkout-v2", percent: 0 },
      },
      {
        prefix: "/internal",
        upstream: "echo",
        methods: ["GET"],
        // Network policy: only the documentation range may call,
        // and forwarded addresses count only via the proxy range.
        ipAccess: { allow: ["203.0.113.0/24"], trustedProxies: ["10.0.0.0/8"] },
      },
      {
        prefix: "/search",
        upstream: "echo",
        methods: ["GET"],
        strictQueryParameters: true,
        parameters: [
          {
            name: "limit",
            in: "query",
            description: "Page size.",
            schema: { type: "integer", minimum: 1, maximum: 100, default: 20 },
          },
          {
            name: "sort",
            in: "query",
            schema: { type: "string", enum: ["newest", "oldest"] },
          },
          {
            name: "x-tenant-region",
            in: "header",
            required: true,
            schema: { type: "string", enum: ["eu", "us"] },
          },
        ],
      },
      {
        prefix: "/flaky",
        upstream: "flaky",
        resilience: { failureRateThreshold: 0.5, minSamples: 4, cooldownMs: 30_000 },
      },
      {
        prefix: "/retry",
        upstream: "retry",
        resilience: { maxRetries: 2, retryBaseDelayMs: 100 },
      },
      {
        prefix: "/me",
        upstream: "echo",
        auth: "jwt",
        requiredScopes: ["profile:read"],
        summary: "Current user profile (JWT bearer, profile:read scope)",
      },
      {
        prefix: "/orders",
        upstream: "echo",
        methods: ["POST"],
        idempotency: { ttlMs: 60_000 },
        summary: "Create an order",
        responses: { "200": "Order accepted by the echo upstream." },
        requestSchema: {
          type: "object",
          required: ["customerId", "total"],
          additionalProperties: false,
          properties: {
            customerId: { type: "string", pattern: "^cust_" },
            total: { type: "number", minimum: 0 },
          },
        },
      },
    ],
    upstreams: {
      echo: (req) => ({
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          upstreamPath: req.upstreamPath,
          method: req.method,
          traceparent: req.headers["traceparent"],
        }),
      }),
      flaky: () => ({ status: flakySequence.shift() ?? flakyFixed, body: "flaky" }),
      "pool-a": (req) => ({
        status: poolAStatus,
        body: JSON.stringify({ member: req.upstreamName }),
      }),
      "pool-b": (req) => ({
        status: 200,
        body: JSON.stringify({ member: req.upstreamName }),
      }),
      "checkout-v1": () => ({
        status: 200,
        body: JSON.stringify({ version: "v1" }),
      }),
      "checkout-v2": () => ({
        status: 200,
        body: JSON.stringify({ version: "v2" }),
      }),
      reports: () => ({
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          rows: Array.from({ length: 60 }, (_, i) => ({
            id: i,
            name: `row-${i}`,
            ok: true,
          })),
        }),
      }),
      retry: () => ({ status: retrySequence.shift() ?? 200, body: "retry" }),
      catalog: () => {
        catalogCalls += 1;
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ items: ["sku-1", "sku-2"], upstreamCall: catalogCalls }),
        };
      },
    },
    tenants: [{ id: "acme", label: "Acme", quota: { limit: 3, windowMs: 60_000 } }],
    jwt: {
      secrets: { "demo-hs-1": "demo-hs256-secret-material-0123456789abcdef" },
      issuer: "https://issuer.example",
      audience: "api-gateway",
    },
    adminKey: "demo-admin-key",
    abuse: { windowMs: 10_000, burstLimit: 6, banDurationMs: 30_000 },
    now: () => nowMs,
    sleep: () => Promise.resolve(),
    random: () => 0,
  });

  const keyA = gateway.addKey({
    apiKey: "demo-key-a-0001",
    allowedPrefixes: ["/api"],
    label: "key-a",
  });
  const keyB = gateway.addKey({
    apiKey: "demo-key-b-0002",
    allowedPrefixes: ["*"],
    label: "key-b",
  });
  const keyC = gateway.addKey({
    apiKey: "demo-key-c-0003",
    allowedPrefixes: ["*"],
    label: "key-c",
    tenantId: "acme",
  });

  const call = async (
    label: string,
    path: string,
    apiKey?: string,
  ): Promise<GatewayResponse> => {
    const res = await gateway.handle({
      method: "GET",
      path,
      headers: apiKey === undefined ? {} : { "x-api-key": apiKey },
    });
    const extra =
      res.headers["retry-after"] !== undefined
        ? ` retry-after=${res.headers["retry-after"]}s`
        : "";
    const circuit =
      res.headers["x-circuit-state"] !== undefined
        ? ` circuit=${res.headers["x-circuit-state"]} attempts=${res.headers["x-gateway-attempts"] ?? "-"}`
        : "";
    const quota =
      res.headers["x-quota-remaining"] !== undefined
        ? ` quota-remaining=${res.headers["x-quota-remaining"]}/${res.headers["x-quota-limit"]}`
        : "";
    console.log(`${label} GET ${path} -> ${res.status}${extra}${circuit}${quota} ${res.body}`);
    return res;
  };

  console.log("== auth ==");
  await call("no-key  ", "/api/users");
  await call("key-a   ", "/api/users", keyA.apiKey);
  await call("key-a   ", "/billing/invoices", keyA.apiKey);

  console.log("== rate limit: /api bucket capacity 3, refill 1/s (key-a already spent 1) ==");
  await call("key-a   ", "/api/users", keyA.apiKey);
  await call("key-a   ", "/api/users", keyA.apiKey);
  await call("key-a   ", "/api/users", keyA.apiKey);
  nowMs += 1000;
  console.log("-- fake clock +1000ms: one token refilled --");
  await call("key-a   ", "/api/users", keyA.apiKey);

  console.log("== burst ban: key-b hammers /billing (limit 6 per 10s) ==");
  for (let i = 0; i < 7; i += 1) {
    await call("key-b   ", "/billing/invoices", keyB.apiKey);
  }
  nowMs += 31_000;
  console.log("-- fake clock +31s: ban expired, auto-unban --");
  await call("key-b   ", "/billing/invoices", keyB.apiKey);

  console.log("== circuit breaker: /flaky answers 500,500,200,500 (threshold 0.5, minSamples 4) ==");
  for (let i = 0; i < 4; i += 1) {
    await call("key-b   ", "/flaky/data", keyB.apiKey);
  }
  console.log("-- breaker open: next request fast-fails without touching the upstream --");
  await call("key-b   ", "/flaky/data", keyB.apiKey);
  nowMs += 30_000;
  flakyFixed = 200;
  console.log("-- fake clock +30s: cooldown over, half-open probe admitted --");
  await call("key-b   ", "/flaky/data", keyB.apiKey);
  await call("key-b   ", "/flaky/data", keyB.apiKey);

  console.log("== retry: /retry answers 500 then 200 (idempotent GET, maxRetries 2) ==");
  await call("key-b   ", "/retry/data", keyB.apiKey);

  console.log("== request schema: /orders validates before forwarding ==");
  const postOrder = async (label: string, body: string): Promise<void> => {
    const res = await gateway.handle({
      method: "POST",
      path: "/orders",
      headers: { "x-api-key": keyB.apiKey },
      body,
    });
    console.log(`${label} POST /orders -> ${res.status} ${res.body}`);
  };
  await postOrder("key-b   ", JSON.stringify({ customerId: "cust_42", total: 19.99 }));
  await postOrder("key-b   ", JSON.stringify({ customerId: "bob", total: -5, coupon: "X" }));

  console.log("== idempotency: /orders POST retried with the same Idempotency-Key ==");
  const postOrderKeyed = async (label: string, body: string, idemKey: string): Promise<void> => {
    const res = await gateway.handle({
      method: "POST",
      path: "/orders",
      headers: { "x-api-key": keyB.apiKey, "idempotency-key": idemKey },
      body,
    });
    console.log(
      `${label} POST /orders (Idempotency-Key: ${idemKey}) -> ${res.status} replay=${res.headers["idempotent-replay"] ?? "-"} ${res.body}`,
    );
  };
  const orderBody = JSON.stringify({ customerId: "cust_7", total: 42 });
  await postOrderKeyed("key-b   ", orderBody, "order-7"); // executes
  await postOrderKeyed("key-b   ", orderBody, "order-7"); // replays, upstream untouched
  await postOrderKeyed("key-b   ", JSON.stringify({ customerId: "cust_7", total: 43 }), "order-7"); // 422 key reused
  console.log(`idempotency stats: ${JSON.stringify(gateway.idempotencyStats())}`);

  console.log("== openapi: generated from the same route table ==");
  const spec = await gateway.handle({ method: "GET", path: "/openapi.json" });
  const specDoc = JSON.parse(spec.body as string) as {
    openapi: string;
    paths: Record<string, unknown>;
  };
  console.log(
    `GET /openapi.json -> ${spec.status} openapi=${specDoc.openapi} paths=${Object.keys(specDoc.paths).join(", ")}`,
  );

  console.log("== tenant quota: acme allows 3 admitted requests per 60s window ==");
  for (let i = 0; i < 4; i += 1) {
    await call("key-c   ", "/billing/invoices", keyC.apiKey);
  }
  const resetAt = gateway.tenantQuota("acme")!.resetAt!;
  nowMs = resetAt;
  console.log("-- fake clock advanced to the quota reset instant: new window --");
  await call("key-c   ", "/billing/invoices", keyC.apiKey);
  console.log(`tenant usage: ${JSON.stringify(gateway.tenantUsageFor("acme"))}`);

  console.log("== jwt bearer: /me needs a token with profile:read scope ==");
  // The gateway only verifies; minting here with node:crypto shows the
  // wire format an identity provider would produce.
  const mintToken = (claims: Record<string, unknown>): string => {
    const b64url = (v: string): string => Buffer.from(v).toString("base64url");
    const signingInput = `${b64url(JSON.stringify({ alg: "HS256", typ: "JWT", kid: "demo-hs-1" }))}.${b64url(JSON.stringify(claims))}`;
    const signature = createHmac("sha256", "demo-hs256-secret-material-0123456789abcdef")
      .update(signingInput)
      .digest();
    return `${signingInput}.${signature.toString("base64url")}`;
  };
  const nowSec = Math.floor(nowMs / 1000);
  const aliceClaims = {
    sub: "alice",
    iss: "https://issuer.example",
    aud: "api-gateway",
    exp: nowSec + 3600,
    scope: "profile:read",
    tenant_id: "acme",
  };
  const callMe = async (label: string, token?: string): Promise<void> => {
    const res = await gateway.handle({
      method: "GET",
      path: "/me/profile",
      headers: token === undefined ? {} : { authorization: `Bearer ${token}` },
    });
    console.log(`${label} GET /me/profile -> ${res.status} ${res.body}`);
  };
  await callMe("no-token");
  await callMe("alice   ", mintToken(aliceClaims));
  await callMe("no-scope", mintToken({ ...aliceClaims, scope: "orders:write" }));
  await callMe("expired ", mintToken({ ...aliceClaims, exp: nowSec - 10 }));
  console.log(`jwt usage: ${JSON.stringify(gateway.usageFor("jwt:alice"))}`);

  console.log("== version lifecycle: /v1 deprecated, successor /api ==");
  const deprecated = await call("key-b   ", "/v1/users", keyB.apiKey);
  console.log(
    `  deprecation=${deprecated.headers["deprecation"]} sunset=${deprecated.headers["sunset"]} link=${deprecated.headers["link"]}`,
  );
  console.log(`  version states: ${JSON.stringify(gateway.versionStates())}`);
  nowMs = 1_700_000_180_000; // the exact sunset instant
  console.log("-- fake clock at the sunset instant: /v1 is gone --");
  await call("key-b   ", "/v1/users", keyB.apiKey);
  console.log(`  version states: ${JSON.stringify(gateway.versionStates())}`);

  console.log("== cors: /web browser policy (preflight needs no key) ==");
  const preflight = await gateway.handle({
    method: "OPTIONS",
    path: "/web/items",
    headers: {
      origin: "https://app.example.com",
      "access-control-request-method": "POST",
      "access-control-request-headers": "content-type, x-api-key",
    },
  });
  console.log(
    `browser   OPTIONS /web/items -> ${preflight.status} allow-origin=${preflight.headers["access-control-allow-origin"]} max-age=${preflight.headers["access-control-max-age"]}`,
  );
  const evilPreflight = await gateway.handle({
    method: "OPTIONS",
    path: "/web/items",
    headers: {
      origin: "https://evil.example",
      "access-control-request-method": "POST",
    },
  });
  console.log(`evil      OPTIONS /web/items -> ${evilPreflight.status} ${evilPreflight.body}`);
  const webCall = await gateway.handle({
    method: "GET",
    path: "/web/items",
    headers: { "x-api-key": keyB.apiKey, origin: "https://app.example.com" },
  });
  console.log(
    `key-b     GET /web/items -> ${webCall.status} allow-origin=${webCall.headers["access-control-allow-origin"]} vary=${webCall.headers["vary"]}`,
  );
  console.log(`cors stats: ${JSON.stringify(gateway.corsStats())}`);

  console.log("== cache: /catalog response cache + conditional requests ==");
  const catalogFirst = await call("key-b   ", "/catalog/items", keyB.apiKey);
  const catalogHit = await call("key-b   ", "/catalog/items", keyB.apiKey);
  console.log(
    `  x-cache ${catalogFirst.headers["x-cache"]} -> ${catalogHit.headers["x-cache"]}, etag=${catalogHit.headers["etag"]?.slice(0, 18)}..., age=${catalogHit.headers["age"]}`,
  );
  const conditional = await gateway.handle({
    method: "GET",
    path: "/catalog/items",
    headers: {
      "x-api-key": keyB.apiKey,
      "if-none-match": catalogHit.headers["etag"] ?? "",
    },
  });
  console.log(
    `key-b     GET /catalog/items (If-None-Match) -> ${conditional.status} body=${JSON.stringify(conditional.body)}`,
  );
  const privateCall = await gateway.handle({
    method: "GET",
    path: "/catalog/private",
    headers: { "x-api-key": keyB.apiKey, authorization: "Bearer demo-token" },
  });
  console.log(
    `key-b     GET /catalog/private (Authorization) -> ${privateCall.status} x-cache=${privateCall.headers["x-cache"]} (private responses are never stored)`,
  );
  console.log(`cache stats: ${JSON.stringify(gateway.cacheStats())}`);

  console.log("== tracing: W3C traceparent propagation ==");
  const traced = await gateway.handle({
    method: "GET",
    path: "/api/ping",
    headers: {
      "x-api-key": keyB.apiKey,
      traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    },
  });
  console.log(
    `key-b     GET /api/ping (traceparent in) -> ${traced.status} upstream saw ${JSON.parse(traced.body as string).traceparent}`,
  );
  console.log(`  response traceparent=${traced.headers["traceparent"]} (same trace id, gateway child span)`);
  const malformed = await gateway.handle({
    method: "GET",
    path: "/api/ping",
    headers: { "x-api-key": keyB.apiKey, traceparent: "not-a-traceparent" },
  });
  console.log(
    `key-b     GET /api/ping (malformed traceparent) -> ${malformed.status} downgraded to fresh trace ${malformed.headers["traceparent"]}`,
  );
  console.log(`tracing stats: ${JSON.stringify(gateway.tracingStats())}`);

  nowMs += 31_000; // let the burst window (and any ban) lapse
  console.log("== compression: /reports Accept-Encoding negotiation ==");
  const identityReport = await gateway.handle({
    method: "GET",
    path: "/reports/daily",
    headers: { "x-api-key": keyB.apiKey },
  });
  const gzipReport = await gateway.handle({
    method: "GET",
    path: "/reports/daily",
    headers: { "x-api-key": keyB.apiKey, "accept-encoding": "gzip, deflate, br" },
  });
  const refusedReport = await gateway.handle({
    method: "GET",
    path: "/reports/daily",
    headers: { "x-api-key": keyB.apiKey, "accept-encoding": "identity;q=0, br" },
  });
  console.log(
    `key-b     GET /reports/daily (no Accept-Encoding) -> ${identityReport.status} identity ${(identityReport.body as string).length} bytes, vary=${identityReport.headers["vary"]}`,
  );
  console.log(
    `key-b     GET /reports/daily (Accept-Encoding: gzip) -> ${gzipReport.status} ${gzipReport.headers["content-encoding"]} ${(gzipReport.body as Buffer).length} bytes, gunzips to ${gunzipSync(gzipReport.body as Buffer).length} bytes`,
  );
  console.log(
    `key-b     GET /reports/daily (identity;q=0, br only) -> ${refusedReport.status} ${refusedReport.body}`,
  );
  console.log(`compression stats: ${JSON.stringify(gateway.compressionStats())}`);

  nowMs += 11_000; // let the burst window lapse before the pool walkthrough
  console.log("== upstream pool: /pool weighted 2:1 (pool-a:pool-b), passive ejection ==");
  for (let i = 0; i < 3; i += 1) {
    const res = await gateway.handle({
      method: "GET",
      path: "/pool/data",
      headers: { "x-api-key": keyB.apiKey },
    });
    console.log(`key-b     GET /pool/data -> ${res.status} member=${res.headers["x-upstream-member"]}`);
  }
  poolAStatus = 500;
  nowMs += 11_000;
  console.log("-- pool-a starts failing: two consecutive failures eject it --");
  for (let i = 0; i < 4; i += 1) {
    const res = await gateway.handle({
      method: "GET",
      path: "/pool/data",
      headers: { "x-api-key": keyB.apiKey },
    });
    console.log(`key-b     GET /pool/data -> ${res.status} member=${res.headers["x-upstream-member"]}`);
  }
  console.log(`pool states: ${JSON.stringify(gateway.poolStates())}`);
  poolAStatus = 200;
  nowMs += 35_000; // 30s ejection cooldown + 5s into the 10s slow-start ramp
  console.log("-- fake clock +35s: pool-a returns under slow start at half weight --");
  for (let i = 0; i < 2; i += 1) {
    const res = await gateway.handle({
      method: "GET",
      path: "/pool/data",
      headers: { "x-api-key": keyB.apiKey },
    });
    console.log(`key-b     GET /pool/data -> ${res.status} member=${res.headers["x-upstream-member"]}`);
  }
  console.log(`pool states: ${JSON.stringify(gateway.poolStates())}`);

  nowMs += 11_000; // let the burst window lapse before the canary walkthrough
  console.log("== canary split: /checkout v1 stable, v2 canary at 0% ==");
  const keyD = gateway.addKey({
    apiKey: "demo-key-d-secret",
    allowedPrefixes: ["*"],
    label: "key-d",
  });
  console.log(
    `key-b cohort bucket on /checkout: ${cohortBucket("/checkout", "/checkout", keyB.principalId)} of 10000 (deterministic per principal)`,
  );
  for (const [label, secret] of [
    ["key-b", keyB.apiKey],
    ["key-d", keyD.apiKey],
  ] as const) {
    const res = await gateway.handle({
      method: "GET",
      path: "/checkout/cart",
      headers: { "x-api-key": secret },
    });
    console.log(`${label}     GET /checkout/cart -> ${res.status} variant=${res.headers["x-variant"]} ${res.body}`);
  }
  const ramp = await gateway.handle({
    method: "POST",
    path: "/admin/canary",
    headers: { "x-admin-key": "demo-admin-key" },
    body: JSON.stringify({ route: "/checkout", percent: 100 }),
  });
  console.log(`admin ramp /checkout -> ${ramp.status} ${ramp.body}`);
  for (const [label, secret] of [
    ["key-b", keyB.apiKey],
    ["key-d", keyD.apiKey],
  ] as const) {
    const res = await gateway.handle({
      method: "GET",
      path: "/checkout/cart",
      headers: { "x-api-key": secret },
    });
    console.log(`${label}     GET /checkout/cart -> ${res.status} variant=${res.headers["x-variant"]} ${res.body}`);
  }
  console.log(`canary states: ${JSON.stringify(gateway.canaryStates())}`);

  nowMs += 11_000; // let the burst window lapse before the rotation walkthrough
  console.log("== API key rotation: key-b rotates with a 60s dual-key grace window ==");
  const rotatedB = gateway.rotateKey(keyB.id, { graceMs: 60_000 })!;
  console.log(
    `rotated   ${keyB.id} -> ${rotatedB.id} (same principal ${rotatedB.principalId}, grace until +60s)`,
  );
  for (const [label, secret] of [
    ["key-b-old", keyB.apiKey],
    ["key-b-new", rotatedB.apiKey],
  ] as const) {
    const res = await gateway.handle({
      method: "GET",
      path: "/billing/invoices",
      headers: { "x-api-key": secret },
    });
    console.log(`${label} GET /billing/invoices -> ${res.status} (grace window)`);
  }
  nowMs += 61_000;
  console.log("-- fake clock +61s: grace window closed --");
  const rotatedOut = await gateway.handle({
    method: "GET",
    path: "/billing/invoices",
    headers: { "x-api-key": keyB.apiKey },
  });
  console.log(`key-b-old GET /billing/invoices -> ${rotatedOut.status} ${rotatedOut.body}`);
  const successor = await gateway.handle({
    method: "GET",
    path: "/billing/invoices",
    headers: { "x-api-key": rotatedB.apiKey },
  });
  console.log(`key-b-new GET /billing/invoices -> ${successor.status}`);
  console.log(`key hygiene totals: ${JSON.stringify(gateway.keyHygiene().totals)}`);

  console.log("== parameter contract: /search query + header contract ==");
  const keyE = gateway.addKey({
    apiKey: "demo-key-e-0001",
    allowedPrefixes: ["*"],
    label: "key-e",
  });
  for (const [label, path, extra] of [
    ["valid    ", "/search?limit=5&sort=newest", { "x-tenant-region": "eu" }],
    ["defaulted", "/search", { "x-tenant-region": "us" }],
    ["bad limit", "/search?limit=0", { "x-tenant-region": "eu" }],
    ["no region", "/search?limit=5", {}],
    ["undeclared", "/search?utm_source=ad", { "x-tenant-region": "eu" }],
  ] as const) {
    const res = await gateway.handle({
      method: "GET",
      path,
      headers: { "x-api-key": keyE.apiKey, ...extra },
    });
    console.log(`${label} GET ${path} -> ${res.status} ${res.status === 422 ? res.body : ""}`);
  }
  console.log(`contract stats: ${JSON.stringify(gateway.contractStats())}`);

  console.log("== ip access: /internal CIDR allowlist + trusted proxy ==");
  for (const [label, clientIp, forwarded] of [
    ["allowed peer  ", "203.0.113.7", undefined],
    ["outside peer  ", "198.51.100.9", undefined],
    ["spoofed XFF   ", "198.51.100.9", "203.0.113.7"],
    ["via proxy     ", "10.0.0.2", "203.0.113.7"],
  ] as const) {
    const res = await gateway.handle({
      method: "GET",
      path: "/internal/status",
      headers: {
        "x-api-key": keyE.apiKey,
        ...(forwarded !== undefined ? { "x-forwarded-for": forwarded } : {}),
      },
      clientIp,
    });
    console.log(`${label} peer=${clientIp} -> ${res.status}${res.status === 403 ? ` ${res.body}` : ""}`);
  }
  console.log(`ip access stats: ${JSON.stringify(gateway.ipAccessStats())}`);

  console.log("== fair queue: one upstream slot, acme burst vs beta ==");
  {
    const started: string[] = [];
    const gates: (() => void)[] = [];
    const fairGateway = new ApiGateway({
      routes: [{ prefix: "/api", upstream: "slow" }],
      upstreams: {
        slow: (req) => {
          started.push(`${req.tenantId}${req.upstreamPath}`);
          return new Promise((resolve) => {
            gates.push(() => resolve({ status: 200, body: "ok" }));
          });
        },
      },
      tenants: [{ id: "acme" }, { id: "beta" }],
      fairQueue: { maxConcurrent: 1, perTenantQueueLimit: 2 },
      abuse: { burstLimit: 1000 },
      now: () => nowMs,
    });
    const acmeKey = fairGateway.createKey({ allowedPrefixes: ["*"], tenantId: "acme" });
    const betaKey = fairGateway.createKey({ allowedPrefixes: ["*"], tenantId: "beta" });
    const callFair = (apiKey: string, path: string) =>
      fairGateway.handle({ method: "GET", path, headers: { "x-api-key": apiKey } });
    const inFlight = [
      callFair(acmeKey.apiKey, "/api/a0"),
      callFair(acmeKey.apiKey, "/api/a1"),
      callFair(acmeKey.apiKey, "/api/a2"),
      callFair(betaKey.apiKey, "/api/b1"),
    ];
    const shed = await callFair(acmeKey.apiKey, "/api/a3");
    console.log(`acme/a3 (queue full) -> ${shed.status} ${shed.body}`);
    nowMs += 250;
    while (gates.length > 0) {
      gates.shift()?.();
      await new Promise((resolve) => setImmediate(resolve));
    }
    const settled = await Promise.all(inFlight);
    console.log(`upstream start order: ${started.join(", ")}`);
    console.log(
      `beta wait header: x-queue-wait-ms=${settled[3]!.headers["x-queue-wait-ms"]}`,
    );
    console.log(`fair queue stats: ${JSON.stringify(fairGateway.fairQueueStats())}`);
  }

  console.log("== mtls: /partner requires a bound client certificate ==");
  {
    const DAY = 86_400_000;
    const fp = createHash("sha256").update("demo-partner-cert").digest("hex");
    const mtlsGateway = new ApiGateway({
      routes: [{ prefix: "/partner", upstream: "echo", auth: "mtls" }],
      upstreams: {
        echo: (req) => ({
          status: 200,
          body: JSON.stringify({ principal: req.keyId, authType: req.authType }),
        }),
      },
      tenants: [{ id: "acme" }],
      mtls: {
        bindings: [
          {
            fingerprint256: fp,
            principalId: "partner-a",
            tenantId: "acme",
            scopes: ["orders:read"],
          },
        ],
        allowedIssuers: ["CN=Partner CA"],
      },
      now: () => nowMs,
    });
    const partnerCert = {
      subject: "CN=partner-a",
      subjectAltNames: ["partner-a.example"],
      fingerprint256: fp,
      issuer: "CN=Partner CA",
      notBefore: nowMs - 30 * DAY,
      notAfter: nowMs + 90 * DAY,
    };
    const show = (label: string, res: GatewayResponse) =>
      console.log(
        `${label}: ${res.status} ${typeof res.body === "string" ? res.body : "<bytes>"}` +
          (res.headers["x-client-certificate-expiring"] !== undefined
            ? ` [cert expiring, not-after ${res.headers["x-client-certificate-not-after"]}]`
            : ""),
      );
    show(
      "no certificate",
      await mtlsGateway.handle({ method: "GET", path: "/partner/orders" }),
    );
    show(
      "bound certificate",
      await mtlsGateway.handle({
        method: "GET",
        path: "/partner/orders",
        clientCertificate: partnerCert,
      }),
    );
    show(
      "expiring in 3d",
      await mtlsGateway.handle({
        method: "GET",
        path: "/partner/orders",
        clientCertificate: { ...partnerCert, notAfter: nowMs + 3 * DAY },
      }),
    );
    show(
      "expired certificate",
      await mtlsGateway.handle({
        method: "GET",
        path: "/partner/orders",
        clientCertificate: { ...partnerCert, notAfter: nowMs - DAY },
      }),
    );
    console.log(`mtls stats: ${JSON.stringify(mtlsGateway.mtlsStats())}`);
  }

  console.log("== oauth introspection: /me requires an active opaque token ==");
  {
    // In production this transport POSTs the token to the issuer's
    // RFC 7662 endpoint with client auth; here a map stands in.
    const issued = new Map<string, unknown>([
      [
        "opaque-alice",
        {
          active: true,
          sub: "alice",
          client_id: "web-app",
          scope: "profile:read",
          exp: Math.floor(nowMs / 1000) + 3600,
        },
      ],
      ["opaque-revoked", { active: false }],
    ]);
    let introspections = 0;
    const oauthGateway = new ApiGateway({
      routes: [
        {
          prefix: "/me",
          upstream: "echo",
          auth: "oauth",
          requiredScopes: ["profile:read"],
        },
      ],
      upstreams: {
        echo: (req) => ({
          status: 200,
          body: JSON.stringify({ principal: req.keyId, authType: req.authType }),
        }),
      },
      oauthIntrospection: {
        introspect: (token) => {
          introspections += 1;
          return issued.get(token) ?? { active: false };
        },
      },
      now: () => nowMs,
    });
    const show = (label: string, res: GatewayResponse) =>
      console.log(`${label}: ${res.status} ${res.body}`);
    show("no token", await oauthGateway.handle({ method: "GET", path: "/me/profile" }));
    show(
      "active token",
      await oauthGateway.handle({
        method: "GET",
        path: "/me/profile",
        headers: { authorization: "Bearer opaque-alice" },
      }),
    );
    show(
      "active again (cached)",
      await oauthGateway.handle({
        method: "GET",
        path: "/me/profile",
        headers: { authorization: "Bearer opaque-alice" },
      }),
    );
    // Issuer revokes; the webhook hook drops the cached answer.
    issued.set("opaque-alice", { active: false });
    oauthGateway.invalidateOAuthToken("opaque-alice");
    show(
      "revoked + invalidated",
      await oauthGateway.handle({
        method: "GET",
        path: "/me/profile",
        headers: { authorization: "Bearer opaque-alice" },
      }),
    );
    show(
      "revoked token",
      await oauthGateway.handle({
        method: "GET",
        path: "/me/profile",
        headers: { authorization: "Bearer opaque-revoked" },
      }),
    );
    console.log(
      `introspection calls: ${introspections}; stats: ${JSON.stringify(oauthGateway.oauthIntrospectionStats())}`,
    );
  }

  console.log("== graphql guard: /graphql bounds query depth and complexity ==");
  {
    const gqlGateway = new ApiGateway({
      routes: [
        {
          prefix: "/graphql",
          upstream: "echo",
          graphql: { maxDepth: 5, maxComplexity: 100, quotaUnitsPerComplexity: 10 },
        },
      ],
      upstreams: {
        echo: () => ({
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ data: {} }),
        }),
      },
      now: () => nowMs,
    });
    const gqlKey = gqlGateway.createKey({ allowedPrefixes: ["/graphql"] });
    const show = (label: string, res: GatewayResponse) =>
      console.log(
        `${label}: ${res.status} complexity=${res.headers["x-graphql-complexity"] ?? "-"} ${res.body}`,
      );
    const post = (query: string) =>
      gqlGateway.handle({
        method: "POST",
        path: "/graphql",
        headers: { "x-api-key": gqlKey.apiKey },
        body: JSON.stringify({ query }),
      });
    show("in budget", await post("{ users(first: 10) { id name } }"));
    show("alias amplification", await post("{ a: users(first: 40) { id } b: users(first: 40) { id } }"));
    show("too deep", await post("{ a { b { c { d { e { f } } } } } }"));
    show("introspection", await post("{ __schema { types { name } } }"));
    console.log(`graphql stats: ${JSON.stringify(gqlGateway.graphqlStats())}`);
  }

  console.log("== admin: circuits ==");
  const circuits = await gateway.handle({
    method: "GET",
    path: "/admin/circuits",
    headers: { "x-admin-key": "demo-admin-key" },
  });
  console.log(circuits.body);

  console.log("== admin: usage ==");
  const usage = await gateway.handle({
    method: "GET",
    path: "/admin/usage",
    headers: { "x-admin-key": "demo-admin-key" },
  });
  console.log(usage.body);
  console.log("== admin: active bans ==");
  const bans = await gateway.handle({
    method: "GET",
    path: "/admin/bans",
    headers: { "x-admin-key": "demo-admin-key" },
  });
  console.log(bans.body);
  console.log(`== usage log: ${gateway.usageLog().length} JSONL entries ==`);
}

main().catch((err: unknown) => {
  console.error(err);
  process.exitCode = 1;
});
