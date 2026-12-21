import http from "node:http";

export interface CanaryHit {
  timestamp: string;
  method: string;
  path: string;
  userAgent: string;
}

export interface CanaryServerHandle {
  port: number;
  baseUrl: string;
  getHits: () => CanaryHit[];
  reset: () => void;
  close: () => Promise<void>;
}

/**
 * Starts a loopback-only (127.0.0.1) HTTP canary listener on an ephemeral port.
 * A properly hardened offline document/RAG importer must trigger ZERO hits.
 */
export async function startCanaryServer(): Promise<CanaryServerHandle> {
  const hits: CanaryHit[] = [];

  const server = http.createServer((req, res) => {
    hits.push({
      timestamp: new Date().toISOString(),
      method: req.method ?? "GET",
      path: req.url ?? "/",
      userAgent: String(req.headers["user-agent"] ?? "")
    });
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("canary-ok");
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });

  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("Failed to bind loopback canary server");
  }

  return {
    port: addr.port,
    baseUrl: `http://127.0.0.1:${addr.port}`,
    getHits: () => [...hits],
    reset: () => {
      hits.length = 0;
    },
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      })
  };
}
