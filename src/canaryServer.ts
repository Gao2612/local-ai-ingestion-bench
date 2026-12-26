import http from "node:http";
import type { Socket } from "node:net";

export interface CanaryHit {
  timestamp: string;
  method: string;
  path: string;
  userAgent: string;
}

export interface CanaryServerHandle {
  port: number;
  baseUrl: string;
  /** Recorded requests, at most MAX_RECORDED_HITS of them; `hitCount` has the full number. */
  getHits: () => CanaryHit[];
  hitCount: () => number;
  /** Connections that never carried a readable HTTP request, such as a TLS handshake or a bare TCP connect. */
  silentConnectionCount: () => number;
  /** Waits up to `ms` for a request or connection; resolves early, with true, once there is one. */
  waitForActivity: (ms: number) => Promise<boolean>;
  reset: () => void;
  close: () => Promise<void>;
}

const MAX_RECORDED_HITS = 1_000;

/**
 * Starts a loopback-only (127.0.0.1) HTTP canary listener on an ephemeral port.
 * A properly hardened offline document/RAG importer must trigger ZERO hits.
 */
export async function startCanaryServer(): Promise<CanaryServerHandle> {
  const hits: CanaryHit[] = [];
  let count = 0;
  const silent = new Set<Socket>();
  const waiters = new Set<() => void>();
  const wake = () => {
    for (const resolve of waiters) resolve();
    waiters.clear();
  };

  const server = http.createServer((req, res) => {
    silent.delete(req.socket);
    count += 1;
    if (hits.length < MAX_RECORDED_HITS) {
      hits.push({
        timestamp: new Date().toISOString(),
        method: req.method ?? "GET",
        path: req.url ?? "/",
        userAgent: String(req.headers["user-agent"] ?? "")
      });
    }
    wake();
    res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("canary-ok");
  });
  // Kept after the socket closes: a client that connected and left still reached out.
  server.on("connection", (socket: Socket) => {
    silent.add(socket);
    wake();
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
    hitCount: () => count,
    silentConnectionCount: () => silent.size,
    waitForActivity: async (ms) => {
      if (count > 0 || silent.size > 0) return true;
      if (!(ms > 0)) return false;
      await new Promise<void>((resolve) => {
        const finish = () => {
          clearTimeout(timer);
          waiters.delete(finish);
          resolve();
        };
        const timer = setTimeout(finish, ms);
        waiters.add(finish);
      });
      return count > 0 || silent.size > 0;
    },
    reset: () => {
      hits.length = 0;
      count = 0;
      silent.clear();
    },
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
        // A client holding its connection open must not keep close() from finishing.
        server.closeAllConnections();
      })
  };
}
