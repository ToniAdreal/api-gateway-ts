import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import {
  ApiGateway,
  DEFAULT_KEY_ROTATION_GRACE_MS,
  GatewayConfigError,
  MAX_KEY_ROTATION_GRACE_MS,
  type GatewayOptions,
  type GatewayResponse,
  type UpstreamRequest,
} from "../src/gateway.js";

class FakeClock {
  t = 1_700_000_000_000;
  now = (): number => this.t;
  advance(ms: number): void {
    this.t += ms;
  }
}

function makeGateway(clock: FakeClock, overrides: Partial<GatewayOptions> = {}) {
  const calls: UpstreamRequest[] = [];
  const gateway = new ApiGateway({
    routes: [
      { prefix: "/api", upstream: "api", rateLimit: { capacity: 100, refillPerSecond: 100 } },
      { prefix: "/billing", upstream: "api" },
    ],
    upstreams: {
      api: (req) => {
        calls.push(req);
        return { status: 200, headers: {}, body: "{}" };
      },
    },
    adminKey: "test-admin-key",
    abuse: { windowMs: 10_000, burstLimit: 1000, banDurationMs: 30_000 },
    now: clock.now,
    ...overrides,
  });
  return { gateway, calls };
}

function errorCode(res: GatewayResponse): string {
  return (JSON.parse(res.body as string) as { error: { code: string } }).error.code;
}

const OLD = "rotation-old-secret-01";
const NEW = "rotation-new-secret-02";

async function call(gateway: ApiGateway, apiKey: string, path = "/api/ping") {
  return gateway.handle({ method: "GET", path, headers: { "x-api-key": apiKey } });
}

test("rotation: both keys authenticate inside the grace window, same principal", async () => {
  const clock = new FakeClock();
  const { gateway, calls } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"], label: "ci" });
  assert.equal((await call(gateway, OLD)).status, 200);

  const rotated = gateway.rotateKey(key.id, { graceMs: 60_000, apiKey: NEW })!;
  assert.equal(rotated.previousKeyId, key.id);
  assert.equal(rotated.principalId, key.id);
  assert.notEqual(rotated.id, key.id);
  assert.equal(rotated.graceUntil - rotated.rotatedAt, 60_000);
  assert.equal(rotated.label, "ci");
  assert.deepEqual(rotated.allowedPrefixes, ["/api"]);

  clock.advance(59_999);
  assert.equal((await call(gateway, OLD)).status, 200);
  assert.equal((await call(gateway, NEW)).status, 200);
  // Upstream sees one principal, two credentials.
  assert.deepEqual(
    calls.map((c) => c.keyId),
    [key.id, key.id, key.id],
  );
  assert.deepEqual(
    calls.map((c) => c.credentialId),
    [key.id, key.id, rotated.id],
  );
  // Metering is shared: successor id resolves to the same counters.
  assert.equal(gateway.usageFor(key.id)?.totalRequests, 3);
  assert.equal(gateway.usageFor(rotated.id)?.totalRequests, 3);
  assert.equal(gateway.allUsage().length, 1);
});

test("rotation: old key is KEY_ROTATED_OUT at the exact grace expiry, counted", async () => {
  const clock = new FakeClock();
  const { gateway, calls } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"] });
  const rotated = gateway.rotateKey(key.id, { graceMs: 60_000, apiKey: NEW })!;

  clock.advance(60_000); // exactly graceUntil
  const res = await call(gateway, OLD);
  assert.equal(res.status, 401);
  assert.equal(errorCode(res), "KEY_ROTATED_OUT");
  assert.equal(calls.length, 0);
  assert.equal((await call(gateway, NEW)).status, 200);

  const usage = gateway.usageFor(key.id)!;
  assert.equal(usage.rotatedOutKeyRejections, 1);
  assert.equal(usage.revokedKeyRejections, 0);
  const info = gateway.listKeys().find((k) => k.id === key.id)!;
  assert.equal(info.status, "rotated-out");
  assert.equal(info.rejectionCount, 1);
  assert.equal(info.replacedById, rotated.id);
  assert.equal(gateway.usageLog().at(-2)?.outcome, "key_rotated_out");
});

test("rotation: graceMs 0 ends the old key immediately; default grace is 24h", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const a = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"] });
  gateway.rotateKey(a.id, { graceMs: 0, apiKey: NEW });
  const res = await call(gateway, OLD);
  assert.equal(res.status, 401);
  assert.equal(errorCode(res), "KEY_ROTATED_OUT");

  const b = gateway.createKey({ allowedPrefixes: ["/api"] });
  const rotated = gateway.rotateKey(b.id)!;
  assert.equal(rotated.graceUntil - rotated.rotatedAt, DEFAULT_KEY_ROTATION_GRACE_MS);
  assert.ok(rotated.apiKey.startsWith("gwk_"));
  assert.equal((await call(gateway, b.apiKey)).status, 200);
  assert.equal((await call(gateway, rotated.apiKey)).status, 200);
});

test("revoke: immediate KEY_REVOKED, distinct from unknown, counted once per attempt", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"] });
  assert.equal((await call(gateway, OLD)).status, 200);
  clock.advance(5_000);
  assert.equal(gateway.revokeKey(key.id), true);
  clock.advance(5_000);
  assert.equal(gateway.revokeKey(key.id), true); // idempotent, first revokedAt kept

  const res = await call(gateway, OLD);
  assert.equal(res.status, 401);
  assert.equal(errorCode(res), "KEY_REVOKED");
  const unknown = await call(gateway, "never-registered-secret");
  assert.equal(errorCode(unknown), "UNAUTHORIZED");

  const usage = gateway.usageFor(key.id)!;
  assert.equal(usage.revokedKeyRejections, 1);
  const info = gateway.listKeys()[0]!;
  assert.equal(info.status, "revoked");
  assert.equal(info.revokedAt, 1_700_000_000_000 + 5_000);
  assert.equal(info.useCount, 1);
  assert.equal(info.rejectionCount, 1);
});

test("revoke: killing one credential leaves its rotation sibling alive", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"] });
  const rotated = gateway.rotateKey(key.id, { graceMs: 60_000, apiKey: NEW })!;
  gateway.revokeKey(rotated.id);
  assert.equal(errorCode(await call(gateway, NEW)), "KEY_REVOKED");
  assert.equal((await call(gateway, OLD)).status, 200); // still in grace

  gateway.revokeKey(key.id);
  assert.equal(errorCode(await call(gateway, OLD)), "KEY_REVOKED");
});

test("rotation: successor inherits route permissions and tenant", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock, {
    tenants: [{ id: "acme", quota: { limit: 100, windowMs: 60_000 } }],
  });
  const key = gateway.addKey({
    apiKey: OLD,
    allowedPrefixes: ["/api"],
    tenantId: "acme",
  });
  gateway.rotateKey(key.id, { graceMs: 60_000, apiKey: NEW });
  assert.equal((await call(gateway, NEW, "/api/ping")).status, 200);
  const forbidden = await call(gateway, NEW, "/billing/invoices");
  assert.equal(forbidden.status, 403);
  assert.equal(errorCode(forbidden), "FORBIDDEN_ROUTE");
  // One principal row in the tenant view, counting both credentials.
  assert.equal((await call(gateway, OLD, "/api/ping")).status, 200);
  const tenant = gateway.tenantUsageFor("acme")!;
  assert.deepEqual(tenant.keys, [{ keyId: key.id, used: 2 }]);
});

test("rotation: rate-limit bucket is shared across the rotation", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock, {
    routes: [
      { prefix: "/api", upstream: "api", rateLimit: { capacity: 2, refillPerSecond: 0.001 } },
    ],
  });
  const key = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"] });
  assert.equal((await call(gateway, OLD)).status, 200);
  assert.equal((await call(gateway, OLD)).status, 200);
  gateway.rotateKey(key.id, { graceMs: 60_000, apiKey: NEW });
  // A fresh credential does not mint a fresh bucket.
  assert.equal((await call(gateway, NEW)).status, 429);
});

test("rotation: unknown id is undefined; revoked or already-rotated fails closed", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  assert.equal(gateway.rotateKey("key_nope"), undefined);

  const key = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"] });
  const rotated = gateway.rotateKey(key.id, { graceMs: 60_000, apiKey: NEW })!;
  assert.throws(() => gateway.rotateKey(key.id), GatewayConfigError);
  // Rotating the successor chains under the same principal.
  const third = gateway.rotateKey(rotated.id, { graceMs: 60_000 })!;
  assert.equal(third.principalId, key.id);
  assert.equal((await call(gateway, third.apiKey)).status, 200);

  const dead = gateway.createKey({ allowedPrefixes: ["/api"] });
  gateway.revokeKey(dead.id);
  assert.throws(() => gateway.rotateKey(dead.id), GatewayConfigError);
});

test("rotation: invalid grace or duplicate successor secret leaves predecessor untouched", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"] });
  for (const graceMs of [-1, Number.NaN, Number.POSITIVE_INFINITY, MAX_KEY_ROTATION_GRACE_MS + 1]) {
    assert.throws(() => gateway.rotateKey(key.id, { graceMs }), GatewayConfigError);
  }
  assert.throws(
    () => gateway.rotateKey(key.id, { apiKey: OLD }),
    GatewayConfigError,
  );
  assert.throws(
    () => gateway.rotateKey(key.id, { apiKey: "short" }),
    GatewayConfigError,
  );
  const info = gateway.listKeys()[0]!;
  assert.equal(info.status, "active");
  assert.equal(info.replacedById, null);
  assert.equal((await call(gateway, OLD)).status, 200);
});

test("last-used tracking: useCount and lastUsedAt follow accepted requests only", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"] });
  let info = gateway.listKeys()[0]!;
  assert.equal(info.lastUsedAt, null);
  assert.equal(info.useCount, 0);

  clock.advance(1_000);
  await call(gateway, OLD);
  clock.advance(2_000);
  await call(gateway, OLD, "/billing/invoices"); // authenticated, forbidden: still a use
  await call(gateway, "never-registered-secret");
  info = gateway.listKeys()[0]!;
  assert.equal(info.useCount, 2);
  assert.equal(info.lastUsedAt, 1_700_000_000_000 + 3_000);
  assert.equal(info.rejectionCount, 0);
  void key;
});

test("hygiene: stale flags live idle keys at the exact threshold, never dead ones", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const idle = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"], label: "idle" });
  const busy = gateway.addKey({ apiKey: NEW, allowedPrefixes: ["/api"], label: "busy" });
  const dead = gateway.createKey({ allowedPrefixes: ["/api"], label: "dead" });
  gateway.revokeKey(dead.id);

  clock.advance(90_000);
  await call(gateway, NEW); // busy used just now
  const report = gateway.keyHygiene({ staleAfterMs: 90_000 });
  const byLabel = new Map(report.keys.map((k) => [k.label, k]));
  assert.equal(byLabel.get("idle")!.stale, true); // idle exactly at threshold
  assert.equal(byLabel.get("idle")!.idleMs, 90_000);
  assert.equal(byLabel.get("busy")!.stale, false);
  assert.equal(byLabel.get("dead")!.stale, false);
  assert.deepEqual(report.totals, {
    credentials: 3,
    principals: 3,
    active: 2,
    grace: 0,
    rotatedOut: 0,
    revoked: 1,
    stale: 1,
    neverUsed: 2,
  });
  assert.equal(report.generatedAt, clock.t);
  void idle;
  void busy;
  assert.throws(() => gateway.keyHygiene({ staleAfterMs: 0 }), GatewayConfigError);
  assert.throws(() => gateway.keyHygiene({ staleAfterMs: Number.NaN }), GatewayConfigError);
});

test("hygiene and listKeys never expose plaintext or hashes", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"] });
  gateway.rotateKey(key.id, { graceMs: 60_000, apiKey: NEW });
  const snapshot = JSON.stringify({
    keys: gateway.listKeys(),
    hygiene: gateway.keyHygiene(),
  });
  for (const secret of [OLD, NEW]) {
    assert.ok(!snapshot.includes(secret));
    assert.ok(!snapshot.includes(createHash("sha256").update(secret).digest("hex")));
  }
  const report = gateway.keyHygiene();
  assert.equal(report.totals.credentials, 2);
  assert.equal(report.totals.principals, 1);
  assert.equal(report.totals.grace, 1);
  assert.equal(report.totals.active, 1);
});

test("dead key on an unknown path is named, not a route-table leak", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"] });
  gateway.revokeKey(key.id);
  const res = await call(gateway, OLD, "/no-such-route");
  assert.equal(res.status, 401);
  assert.equal(errorCode(res), "KEY_REVOKED");
});

test("admin: rotate endpoint, hygiene endpoint, and named failures", async () => {
  const clock = new FakeClock();
  const { gateway } = makeGateway(clock);
  const key = gateway.addKey({ apiKey: OLD, allowedPrefixes: ["/api"] });
  const admin = { "x-admin-key": "test-admin-key" };

  const rotated = await gateway.handle({
    method: "POST",
    path: `/admin/keys/${key.id}/rotate`,
    headers: admin,
    body: JSON.stringify({ graceMs: 60_000, apiKey: NEW }),
  });
  assert.equal(rotated.status, 201);
  const rotatedBody = JSON.parse(rotated.body as string) as {
    apiKey: string;
    principalId: string;
    previousKeyId: string;
  };
  assert.equal(rotatedBody.apiKey, NEW);
  assert.equal(rotatedBody.principalId, key.id);
  assert.equal(rotatedBody.previousKeyId, key.id);
  assert.equal((await call(gateway, OLD)).status, 200);
  assert.equal((await call(gateway, NEW)).status, 200);

  const hygiene = await gateway.handle({
    method: "GET",
    path: "/admin/keys/hygiene?staleAfterMs=1000",
    headers: admin,
  });
  assert.equal(hygiene.status, 200);
  const report = JSON.parse(hygiene.body as string) as {
    staleAfterMs: number;
    totals: { credentials: number };
  };
  assert.equal(report.staleAfterMs, 1000);
  assert.equal(report.totals.credentials, 2);

  const badQuery = await gateway.handle({
    method: "GET",
    path: "/admin/keys/hygiene?staleAfterMs=abc",
    headers: admin,
  });
  assert.equal(badQuery.status, 400);

  const unknown = await gateway.handle({
    method: "POST",
    path: "/admin/keys/key_nope/rotate",
    headers: admin,
    body: "{}",
  });
  assert.equal(unknown.status, 404);

  const again = await gateway.handle({
    method: "POST",
    path: `/admin/keys/${key.id}/rotate`,
    headers: admin,
    body: "{}",
  });
  assert.equal(again.status, 409);

  const badField = await gateway.handle({
    method: "POST",
    path: `/admin/keys/${key.id}/rotate`,
    headers: admin,
    body: JSON.stringify({ graceDays: 3 }),
  });
  assert.equal(badField.status, 400);
  assert.equal(errorCode(badField), "VALIDATION");
});
