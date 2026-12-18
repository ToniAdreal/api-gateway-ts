import { pathToFileURL } from "node:url";
import { ApiGateway, type UpstreamHandler } from "./gateway.js";
import { startGatewayServer } from "./server.js";

export * from "./gateway.js";
export * from "./server.js";

/**
 * Demo server entry point (`npm start`): an echo upstream behind /api and
 * /billing, a generated demo key allowed everywhere, and admin endpoints
 * guarded by GATEWAY_ADMIN_KEY (default "dev-admin-key" for local use only).
 */
async function main(): Promise<void> {
  const echo: UpstreamHandler = (req) => ({
    status: 200,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      upstreamPath: req.upstreamPath,
      method: req.method,
      keyId: req.keyId,
      echo: req.body,
    }),
  });

  const gateway = new ApiGateway({
    routes: [
      { prefix: "/api", upstream: "echo", rateLimit: { capacity: 20, refillPerSecond: 5 } },
      { prefix: "/billing", upstream: "echo" },
    ],
    upstreams: { echo },
    adminKey: process.env["GATEWAY_ADMIN_KEY"] ?? "dev-admin-key",
  });
  const demoKey = gateway.createKey({ allowedPrefixes: ["*"], label: "demo" });

  const port = Number(process.env["PORT"] ?? 8787);
  const { port: bound } = await startGatewayServer(gateway, port);
  console.log(`api-gateway-ts listening on http://localhost:${bound}`);
  console.log(`demo API key (shown once): ${demoKey.apiKey}`);
  console.log(
    `try: curl -H "x-api-key: ${demoKey.apiKey}" http://localhost:${bound}/api/ping`,
  );
  console.log(
    `admin: curl -H "x-admin-key: ${process.env["GATEWAY_ADMIN_KEY"] ?? "dev-admin-key"}" http://localhost:${bound}/admin/usage`,
  );
}

const invokedDirectly =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;
if (invokedDirectly) {
  main().catch((err: unknown) => {
    console.error(err);
    process.exitCode = 1;
  });
}
