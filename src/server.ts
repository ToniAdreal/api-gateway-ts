import { createServer, type Server } from "node:http";
import type { ApiGateway } from "./gateway.js";

/** Adapt an ApiGateway to a real HTTP server (node:http, zero dependencies). */
export function createGatewayServer(gateway: ApiGateway): Server {
  return createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      void (async () => {
        try {
          const response = await gateway.handle({
            method: req.method ?? "GET",
            path: req.url ?? "/",
            headers: req.headers,
            body: Buffer.concat(chunks).toString("utf8"),
            // Transport peer for CIDR policy judging; forwarded
            // headers are believed only via trustedProxies config.
            ...(req.socket.remoteAddress !== undefined
              ? { clientIp: req.socket.remoteAddress }
              : {}),
          });
          res.writeHead(response.status, response.headers);
          res.end(response.body);
        } catch {
          res.writeHead(500, { "content-type": "application/json" });
          res.end(
            JSON.stringify({ error: { code: "INTERNAL", message: "internal error" } }),
          );
        }
      })();
    });
  });
}

export async function startGatewayServer(
  gateway: ApiGateway,
  port = 0,
): Promise<{ server: Server; port: number; close: () => Promise<void> }> {
  const server = createGatewayServer(gateway);
  await new Promise<void>((resolve) => server.listen(port, resolve));
  const address = server.address();
  const boundPort = typeof address === "object" && address !== null ? address.port : port;
  return {
    server,
    port: boundPort,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
