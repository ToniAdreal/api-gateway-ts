import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  GatewayConfigError,
  cidrContains,
  judgeIpAccess,
  parseCidr,
  parseIpAddress,
  resolveIpAccessPolicy,
  type GatewayOptions,
  type IpAccessConfig,
  type UpstreamRequest,
} from "../src/gateway.js";
import { startGatewayServer } from "../src/server.js";

function makeGateway(
  overrides: {
    routeIpAccess?: IpAccessConfig | undefined;
    gatewayIpAccess?: IpAccessConfig | undefined;
    cors?: boolean;
  } = {},
) {
  const calls: UpstreamRequest[] = [];
  const options: GatewayOptions = {
    routes: [
      {
        prefix: "/internal",
        upstream: "echo",
        ...(overrides.routeIpAccess !== undefined
          ? { ipAccess: overrides.routeIpAccess }
          : {}),
        ...(overrides.cors === true
          ? { cors: { allowedOrigins: ["https://app.example.com"] } }
          : {}),
        rateLimit: { capacity: 100, refillPerSecond: 100 },
      },
      { prefix: "/public", upstream: "echo" },
    ],
    upstreams: {
      echo: (req) => {
        calls.push(req);
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ clientIp: req.clientIp ?? null }),
        };
      },
    },
    adminKey: "admin-secret",
    ...(overrides.gatewayIpAccess !== undefined
      ? { ipAccess: overrides.gatewayIpAccess }
      : {}),
  };
  const gateway = new ApiGateway(options);
  const key = gateway.createKey({ allowedPrefixes: ["*"], label: "caller" });
  return { gateway, key, calls };
}

function bodyOf(res: { body: string | Buffer }): {
  error?: { code: string; reason?: string };
  clientIp?: string | null;
} {
  return JSON.parse(res.body as string) as {
    error?: { code: string; reason?: string };
    clientIp?: string | null;
  };
}

test("IPv4 CIDR matching at network, broadcast, and just-outside boundaries", () => {
  const range = parseCidr("203.0.113.0/24")!;
  assert.equal(range.text, "203.0.113.0/24");
  for (const inside of ["203.0.113.0", "203.0.113.1", "203.0.113.255"]) {
    assert.equal(cidrContains(range, parseIpAddress(inside)!), true, inside);
  }
  for (const outside of ["203.0.112.255", "203.0.114.0", "198.51.100.7"]) {
    assert.equal(cidrContains(range, parseIpAddress(outside)!), false, outside);
  }
  // Host bits are masked; a bare address is a host route; /0 is all.
  assert.equal(parseCidr("203.0.113.7/24")!.text, "203.0.113.0/24");
  assert.equal(parseCidr("203.0.113.7")!.text, "203.0.113.7/32");
  assert.equal(
    cidrContains(parseCidr("0.0.0.0/0")!, parseIpAddress("198.51.100.7")!),
    true,
  );
});

test("IPv6 parsing, canonical form, and CIDR boundaries", () => {
  assert.equal(parseIpAddress("2001:0DB8:0000:0000:0000:0000:0000:0001")!.text, "2001:db8::1");
  assert.equal(parseIpAddress("::1")!.text, "::1");
  assert.equal(parseIpAddress("::")!.text, "::");
  assert.equal(parseIpAddress("::ffff:203.0.113.7")!.text, "::ffff:203.0.113.7");
  const range = parseCidr("2001:db8:1::/48")!;
  assert.equal(cidrContains(range, parseIpAddress("2001:db8:1:ffff::1")!), true);
  assert.equal(cidrContains(range, parseIpAddress("2001:db8:2::1")!), false);
  assert.equal(cidrContains(range, parseIpAddress("2001:db8:1::")!), true);
  // A non-mapped IPv6 client never matches an IPv4 range.
  assert.equal(
    cidrContains(parseCidr("0.0.0.0/0")!, parseIpAddress("2001:db8::1")!),
    false,
  );
});

test("IPv4-mapped peers match IPv4 ranges and vice versa", () => {
  // node:http reports IPv4 sockets on a dual-stack listener this way.
  const mapped = parseIpAddress("::ffff:203.0.113.7")!;
  assert.equal(cidrContains(parseCidr("203.0.113.0/24")!, mapped), true);
  assert.equal(cidrContains(parseCidr("198.51.100.0/24")!, mapped), false);
  const plain = parseIpAddress("203.0.113.7")!;
  assert.equal(cidrContains(parseCidr("::ffff:203.0.113.0/120")!, plain), true);
  assert.equal(cidrContains(parseCidr("::ffff:198.51.100.0/120")!, plain), false);
});

test("malformed addresses and ranges parse as undefined", () => {
  for (const bad of [
    "203.0.113.256",
    "010.0.0.1", // leading zero: octal-ambiguity spoof
    "203.0.113",
    "203.0.113.7:8443",
    "[2001:db8::1]",
    "fe80::1%eth0",
    "2001:db8::1::2",
    "2001:db8:gggg::1",
    " 203.0.113.7",
    "",
  ]) {
    assert.equal(parseIpAddress(bad), undefined, bad);
  }
  for (const bad of [
    "203.0.113.0/33",
    "2001:db8::/129",
    "203.0.113.0/-1",
    "203.0.113.0/08",
    "203.0.113.0/",
    "/24",
    "example.com/24",
  ]) {
    assert.equal(parseCidr(bad), undefined, bad);
  }
});

test("deny wins over allow for an address matching both", async () => {
  const { gateway, key, calls } = makeGateway({
    routeIpAccess: { allow: ["203.0.113.0/24"], deny: ["203.0.113.66"] },
  });
  const denied = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": key.apiKey },
    clientIp: "203.0.113.66",
  });
  assert.equal(denied.status, 403);
  assert.equal(bodyOf(denied).error?.code, "IP_NOT_ALLOWED");
  assert.equal(bodyOf(denied).error?.reason, "denylist");
  assert.equal(calls.length, 0);
  const allowed = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": key.apiKey },
    clientIp: "203.0.113.67",
  });
  assert.equal(allowed.status, 200);
  assert.equal(bodyOf(allowed).clientIp, "203.0.113.67");
});

test("the network gate runs before auth and meters unattributed", async () => {
  const { gateway, key, calls } = makeGateway({
    routeIpAccess: { allow: ["203.0.113.0/24"] },
  });
  // No credential at all from a denied address: 403, not 401 — the
  // caller learns nothing about the credential surface.
  const noKey = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    clientIp: "198.51.100.9",
  });
  assert.equal(noKey.status, 403);
  assert.equal(bodyOf(noKey).error?.reason, "not-in-allowlist");
  // A valid key from a denied address is still denied, uncharged.
  const withKey = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": key.apiKey },
    clientIp: "198.51.100.9",
  });
  assert.equal(withKey.status, 403);
  assert.equal(calls.length, 0);
  assert.equal(gateway.usageFor(key.id)?.totalRequests, 0);
  const log = gateway.usageLog().filter((e) => e.outcome === "ip_not_allowed");
  assert.equal(log.length, 2);
  assert.ok(log.every((e) => e.keyId === null && e.status === 403));
  // The configured ranges are never echoed to the caller.
  assert.ok(!(withKey.body as string).includes("203.0.113"));
  // Allowed address, no credential: the auth gate answers as usual.
  const allowedNoKey = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    clientIp: "203.0.113.9",
  });
  assert.equal(allowedNoKey.status, 401);
});

test("a spoofed X-Forwarded-For from an untrusted peer is ignored whole", async () => {
  const { gateway, key } = makeGateway({
    routeIpAccess: { allow: ["203.0.113.0/24"] },
  });
  const spoof = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": key.apiKey, "x-forwarded-for": "203.0.113.7" },
    clientIp: "198.51.100.9",
  });
  assert.equal(spoof.status, 403);
  // And the reverse: an allowed peer naming a denied address in the
  // header is judged by its own address, not the claim.
  const honest = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": key.apiKey, "x-forwarded-for": "198.51.100.9" },
    clientIp: "203.0.113.7",
  });
  assert.equal(honest.status, 200);
  assert.equal(bodyOf(honest).clientIp, "203.0.113.7");
  const stats = gateway.ipAccessStats()[0]!;
  assert.equal(stats.forwardedIgnored, 2);
  assert.equal(stats.forwardedResolved, 0);
});

test("trusted proxies: the first untrusted hop is the client", async () => {
  const { gateway, key } = makeGateway({
    routeIpAccess: {
      allow: ["203.0.113.0/24"],
      trustedProxies: ["10.0.0.0/8"],
    },
  });
  const viaProxy = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: {
      "x-api-key": key.apiKey,
      "x-forwarded-for": "203.0.113.9, 10.0.0.2",
    },
    clientIp: "10.0.0.1",
  });
  assert.equal(viaProxy.status, 200);
  assert.equal(bodyOf(viaProxy).clientIp, "203.0.113.9");
  // A client-supplied prefix left of the first untrusted hop is
  // never believed: the judged client is 198.51.100.9, not the
  // claimed 203.0.113.9.
  const prefixed = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: {
      "x-api-key": key.apiKey,
      "x-forwarded-for": "203.0.113.9, 198.51.100.9",
    },
    clientIp: "10.0.0.1",
  });
  assert.equal(prefixed.status, 403);
  assert.equal(bodyOf(prefixed).error?.reason, "not-in-allowlist");
  // Every hop trusted: the leftmost forwarded address is the client.
  const allTrusted = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: {
      "x-api-key": key.apiKey,
      "x-forwarded-for": "203.0.113.9, 10.0.0.2",
    },
    clientIp: "10.0.0.1",
  });
  assert.equal(allTrusted.status, 200);
  const stats = gateway.ipAccessStats()[0]!;
  assert.equal(stats.forwardedResolved, 3);
  assert.equal(stats.allowed, 2);
  assert.equal(stats.deniedNotInAllowlist, 1);
});

test("malformed forwarded entries fail closed only from a trusted peer", async () => {
  const { gateway, key } = makeGateway({
    routeIpAccess: {
      allow: ["203.0.113.0/24", "198.51.100.0/24"],
      trustedProxies: ["10.0.0.0/8"],
    },
  });
  const malformed = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: {
      "x-api-key": key.apiKey,
      "x-forwarded-for": "203.0.113.9, not-an-ip",
    },
    clientIp: "10.0.0.1",
  });
  assert.equal(malformed.status, 403);
  assert.equal(bodyOf(malformed).error?.reason, "invalid-forwarded-for");
  const withPort = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: {
      "x-api-key": key.apiKey,
      "x-forwarded-for": "203.0.113.9:8443",
    },
    clientIp: "10.0.0.1",
  });
  assert.equal(withPort.status, 403);
  assert.equal(bodyOf(withPort).error?.reason, "invalid-forwarded-for");
  // The same garbage from an untrusted peer is simply ignored.
  const untrusted = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": key.apiKey, "x-forwarded-for": "not-an-ip" },
    clientIp: "198.51.100.9",
  });
  assert.equal(untrusted.status, 200);
  assert.equal(gateway.ipAccessStats()[0]!.deniedUnjudgeable, 2);
});

test("a missing or invalid peer address fails closed on policy routes only", async () => {
  const { gateway, key } = makeGateway({
    routeIpAccess: { allow: ["203.0.113.0/24"] },
  });
  const missing = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": key.apiKey },
  });
  assert.equal(missing.status, 403);
  assert.equal(bodyOf(missing).error?.reason, "missing-client-ip");
  const invalid = await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": key.apiKey },
    clientIp: "not-an-ip",
  });
  assert.equal(invalid.status, 403);
  assert.equal(bodyOf(invalid).error?.reason, "invalid-client-ip");
  // Routes without a policy never need a peer address.
  const open = await gateway.handle({
    method: "GET",
    path: "/public/x",
    headers: { "x-api-key": key.apiKey },
  });
  assert.equal(open.status, 200);
  assert.equal(bodyOf(open).clientIp, null);
});

test("merge rule: route allow replaces, deny accumulates, opt-out exits", async () => {
  const { gateway, key } = makeGateway({
    gatewayIpAccess: {
      allow: ["203.0.113.0/24"],
      deny: ["203.0.113.66"],
    },
    routeIpAccess: { allow: ["198.51.100.0/24", "203.0.113.0/24"] },
  });
  const call = (clientIp: string, path = "/internal/x") =>
    gateway.handle({
      method: "GET",
      path,
      headers: { "x-api-key": key.apiKey },
      clientIp,
    });
  // Route allow replaced the gateway allow, so the route's own
  // ranges pass on /internal...
  assert.equal((await call("198.51.100.9")).status, 200);
  // ...but the gateway-wide deny still binds the route.
  const denied = await call("203.0.113.66");
  assert.equal(denied.status, 403);
  assert.equal(bodyOf(denied).error?.reason, "denylist");
  // The gateway policy alone governs routes without their own.
  assert.equal((await call("198.51.100.9", "/public/x")).status, 403);
  assert.equal((await call("203.0.113.9", "/public/x")).status, 200);
  const stats = gateway.ipAccessStats();
  assert.deepEqual(
    stats.map((s) => s.route),
    ["/internal", "/public"],
  );
  assert.deepEqual(stats[0]!.deny, ["203.0.113.66/32"]);
});

test("route opt-out and gateway-wide disable", async () => {
  const optedOut = makeGateway({
    gatewayIpAccess: { allow: ["203.0.113.0/24"] },
    routeIpAccess: { enabled: false },
  });
  const res = await optedOut.gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": optedOut.key.apiKey },
    clientIp: "198.51.100.9",
  });
  assert.equal(res.status, 200);
  // The opted-out route has no stats row; the gateway policy still
  // governs the other route.
  assert.deepEqual(
    optedOut.gateway.ipAccessStats().map((s) => s.route),
    ["/public"],
  );

  const disabled = makeGateway({
    gatewayIpAccess: { enabled: false, allow: ["203.0.113.0/24"] },
    routeIpAccess: { allow: ["198.51.100.0/24"] },
  });
  const ownPolicy = await disabled.gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": disabled.key.apiKey },
    clientIp: "203.0.113.9",
  });
  assert.equal(ownPolicy.status, 403);
  const noPolicy = await disabled.gateway.handle({
    method: "GET",
    path: "/public/x",
    headers: { "x-api-key": disabled.key.apiKey },
    clientIp: "203.0.113.9",
  });
  assert.equal(noPolicy.status, 200);
});

test("malformed policy declarations fail closed at construction", () => {
  const bad: { route?: IpAccessConfig; gateway?: IpAccessConfig }[] = [
    { route: { allow: ["203.0.113.0/33"] } },
    { route: { allow: [] } },
    { route: { deny: ["not-a-range"] } },
    { route: { trustedProxies: ["10.0.0.0/8", ""] } },
    { gateway: { allow: ["010.0.0.0/8"] } },
    { route: { allow: ["203.0.113.0/24"], enabled: "yes" as never } },
    { route: { allowlist: ["203.0.113.0/24"] } as never },
    {
      route: {
        allow: Array.from({ length: 513 }, (_, i) => `203.0.${i % 256}.0/24`),
      },
    },
  ];
  for (const overrides of bad) {
    assert.throws(
      () =>
        makeGateway({
          routeIpAccess: overrides.route,
          gatewayIpAccess: overrides.gateway,
        }),
      GatewayConfigError,
      JSON.stringify(overrides).slice(0, 80),
    );
  }
  // Duplicates collapse after canonicalization.
  const policy = resolveIpAccessPolicy(undefined, {
    allow: ["203.0.113.7/24", "203.0.113.0/24"],
  }, "test")!;
  assert.deepEqual(
    policy.allow.map((r) => r.text),
    ["203.0.113.0/24"],
  );
});

test("judgeIpAccess verdicts name the deciding range for operators", () => {
  const policy = resolveIpAccessPolicy(undefined, {
    allow: ["203.0.113.0/24"],
    deny: ["203.0.113.66"],
  }, "test")!;
  assert.deepEqual(judgeIpAccess(policy, "203.0.113.66", undefined), {
    allowed: false,
    reason: "denylist",
    clientIp: "203.0.113.66",
    forwarded: "none",
    matchedCidr: "203.0.113.66/32",
  });
  assert.equal(judgeIpAccess(policy, undefined, "203.0.113.7").reason, "missing-client-ip");
});

test("CORS preflights are network-gated before the preflight answer", async () => {
  const { gateway } = makeGateway({
    routeIpAccess: { allow: ["203.0.113.0/24"] },
    cors: true,
  });
  const preflight = (clientIp: string) =>
    gateway.handle({
      method: "OPTIONS",
      path: "/internal/x",
      headers: {
        origin: "https://app.example.com",
        "access-control-request-method": "GET",
      },
      clientIp,
    });
  const denied = await preflight("198.51.100.9");
  assert.equal(denied.status, 403);
  assert.equal(bodyOf(denied).error?.code, "IP_NOT_ALLOWED");
  const allowed = await preflight("203.0.113.9");
  assert.equal(allowed.status, 204);
});

test("stats and the admin endpoint expose counters and canonical ranges", async () => {
  const { gateway, key } = makeGateway({
    routeIpAccess: {
      allow: ["203.0.113.7/24"],
      deny: ["203.0.113.66"],
      trustedProxies: ["10.0.0.0/8"],
    },
  });
  await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": key.apiKey },
    clientIp: "203.0.113.9",
  });
  await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": key.apiKey },
    clientIp: "203.0.113.66",
  });
  await gateway.handle({
    method: "GET",
    path: "/internal/x",
    headers: { "x-api-key": key.apiKey },
    clientIp: "198.51.100.9",
  });
  const stats = gateway.ipAccessStats()[0]!;
  assert.deepEqual(stats.allow, ["203.0.113.0/24"]);
  assert.deepEqual(stats.deny, ["203.0.113.66/32"]);
  assert.deepEqual(stats.trustedProxies, ["10.0.0.0/8"]);
  assert.equal(stats.checked, 3);
  assert.equal(stats.allowed, 1);
  assert.equal(stats.denied, 2);
  assert.equal(stats.deniedByDenylist, 1);
  assert.equal(stats.deniedNotInAllowlist, 1);
  const admin = await gateway.handle({
    method: "GET",
    path: "/admin/ip-access",
    headers: { "x-admin-key": "admin-secret" },
  });
  assert.equal(admin.status, 200);
  const parsed = JSON.parse(admin.body as string) as {
    ipAccess: { route: string }[];
  };
  assert.equal(parsed.ipAccess[0]!.route, "/internal");
});

test("OpenAPI documents the network gate without publishing ranges", () => {
  const { gateway } = makeGateway({
    gatewayIpAccess: { allow: ["203.0.113.0/24"] },
    routeIpAccess: { enabled: false },
  });
  const doc = gateway.openApiDocument();
  const text = JSON.stringify(doc);
  assert.ok(text.includes("IP_NOT_ALLOWED"));
  assert.ok(!text.includes("203.0.113"));
  const paths = doc["paths"] as Record<
    string,
    Record<string, { responses: Record<string, { description: string }> }>
  >;
  // Gateway-wide policy: documented on /public, opted out on /internal.
  assert.ok(paths["/public"]!["get"]!.responses["403"]!.description.includes("IP_NOT_ALLOWED"));
  assert.ok(!paths["/internal"]!["get"]!.responses["403"]!.description.includes("IP_NOT_ALLOWED"));
});

test("the node:http adapter supplies the socket peer address", async () => {
  const { gateway, key } = makeGateway({
    routeIpAccess: { allow: ["127.0.0.0/8"] },
  });
  const { port, close } = await startGatewayServer(gateway, 0);
  try {
    const ok = await fetch(`http://127.0.0.1:${port}/internal/x`, {
      headers: { "x-api-key": key.apiKey },
    });
    assert.equal(ok.status, 200);
    await ok.text();
  } finally {
    await close();
  }
  const deniedSetup = makeGateway({
    routeIpAccess: { deny: ["127.0.0.0/8", "::1/128"] },
  });
  const second = await startGatewayServer(deniedSetup.gateway, 0);
  try {
    const denied = await fetch(`http://127.0.0.1:${second.port}/internal/x`, {
      headers: { "x-api-key": deniedSetup.key.apiKey },
    });
    assert.equal(denied.status, 403);
    const parsed = (await denied.json()) as { error: { code: string } };
    assert.equal(parsed.error.code, "IP_NOT_ALLOWED");
  } finally {
    await second.close();
  }
});
