import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiGateway } from "../src/gateway.js";
import { startGatewayServer } from "../src/server.js";

test("HTTP server round-trips auth, proxying, and admin usage", async () => {
  const gateway = new ApiGateway({
    routes: [{ prefix: "/api", upstream: "echo" }],
    upstreams: {
      echo: (req) => ({
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ upstreamPath: req.upstreamPath, body: req.body }),
      }),
    },
    adminKey: "http-admin-key",
  });
  const key = gateway.addKey({ apiKey: "http-test-key-0001", allowedPrefixes: ["/api"] });
  const { port, close } = await startGatewayServer(gateway, 0);
  const base = `http://127.0.0.1:${port}`;
  try {
    const unauthenticated = await fetch(`${base}/api/ping`);
    assert.equal(unauthenticated.status, 401);
    await unauthenticated.text();

    const ok = await fetch(`${base}/api/ping`, {
      method: "POST",
      headers: { "x-api-key": key.apiKey },
      body: "hello",
    });
    assert.equal(ok.status, 200);
    const payload = (await ok.json()) as { upstreamPath: string; body: string };
    assert.equal(payload.upstreamPath, "/ping");
    assert.equal(payload.body, "hello");

    const usage = await fetch(`${base}/admin/usage/${key.id}`, {
      headers: { "x-admin-key": "http-admin-key" },
    });
    assert.equal(usage.status, 200);
    const counters = (await usage.json()) as { proxied: number; totalRequests: number };
    assert.equal(counters.proxied, 1);
    assert.equal(counters.totalRequests, 1);
  } finally {
    await close();
  }
});
