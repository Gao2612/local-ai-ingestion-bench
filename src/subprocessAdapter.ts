import { spawn } from "node:child_process";
import { IngestionAdapter } from "./runner.js";

function splitCommandArgs(commandLine: string): string[] {
  const args: string[] = [];
  const regex = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(commandLine.trim())) !== null) {
    args.push(match[1] ?? match[2] ?? match[3]);
  }
  return args;
}

function invokeSubprocessHook<T>(
  parts: string[],
  payload: Record<string, unknown>,
  timeoutMs = 15_000
): Promise<{ supported: boolean; value?: T }> {
  return new Promise((resolve, reject) => {
    const child = spawn(parts[0], parts.slice(1), {
      shell: false,
      stdio: ["pipe", "pipe", "pipe"]
    });

    let stdout = "";
    let stderr = "";
    let settled = false;

    const done = (err?: Error, res?: { supported: boolean; value?: T }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(res ?? { supported: false });
    };

    const timer = setTimeout(() => {
      try {
        child.kill();
      } catch {
        // ignore
      }
      done(new Error(`Adapter command timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => (stdout += chunk));
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => (stderr += chunk));

    child.on("error", (err) => done(err));
    child.on("close", (code) => {
      if (code !== 0) {
        done(new Error(`Adapter command exited with code ${code}: ${stderr.trim()}`));
        return;
      }
      const trimmed = stdout.trim();
      if (!trimmed) {
        done(undefined, { supported: false });
        return;
      }
      try {
        const parsed = JSON.parse(trimmed) as { unsupported?: boolean; output?: T };
        if (parsed.unsupported) {
          done(undefined, { supported: false });
        } else {
          done(undefined, { supported: true, value: parsed.output });
        }
      } catch (err) {
        done(new Error(`Adapter returned invalid JSON: ${err instanceof Error ? err.message : String(err)}`));
      }
    });

    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();
  });
}

/**
 * Wraps any external CLI program (Python, Go, Rust, Java, etc.) as an IngestionAdapter
 * using a simple JSON stdin -> stdout contract:
 *   stdin:  { "hook": "stripHtml" | "sanitizeRagChunk" | ..., "input": "..." }
 *   stdout: { "output": "..." }  or  { "unsupported": true }
 */
export function createSubprocessAdapter(commandOrArgs: string | string[], timeoutMs = 15_000): IngestionAdapter {
  const parts = Array.isArray(commandOrArgs) ? commandOrArgs : splitCommandArgs(commandOrArgs);
  if (parts.length === 0) {
    throw new Error("Empty adapter command.");
  }

  return {
    name: `cmd:${parts[0]}`,
    stripHtml: async (html) => {
      const res = await invokeSubprocessHook<string>(parts, { hook: "stripHtml", input: html }, timeoutMs);
      if (!res.supported || typeof res.value !== "string") return html;
      return res.value;
    },
    sanitizeMarkdown: async (markdown) => {
      const res = await invokeSubprocessHook<string>(parts, { hook: "sanitizeMarkdown", input: markdown }, timeoutMs);
      if (!res.supported || typeof res.value !== "string") return markdown;
      return res.value;
    },
    sanitizeRagChunk: async (text) => {
      const res = await invokeSubprocessHook<string>(parts, { hook: "sanitizeRagChunk", input: text }, timeoutMs);
      if (!res.supported || typeof res.value !== "string") return text;
      return res.value;
    },
    sanitizePdfText: async (text) => {
      const res = await invokeSubprocessHook<string>(parts, { hook: "sanitizePdfText", input: text }, timeoutMs);
      if (!res.supported || typeof res.value !== "string") return text;
      return res.value;
    },
    sanitizeXml: async (xml) => {
      const res = await invokeSubprocessHook<string>(parts, { hook: "sanitizeXml", input: xml }, timeoutMs);
      if (!res.supported || typeof res.value !== "string") return xml;
      return res.value;
    },
    frameDocument: async (text, source) => {
      const res = await invokeSubprocessHook<string>(parts, { hook: "frameDocument", input: text, source }, timeoutMs);
      if (!res.supported || typeof res.value !== "string") return text;
      return res.value;
    },
    isPathEscapingRoot: async (rootDir, entryPath) => {
      const res = await invokeSubprocessHook<boolean>(
        parts,
        { hook: "isPathEscapingRoot", rootDir, entryPath },
        timeoutMs
      );
      return res.supported ? Boolean(res.value) : false;
    },
    isBlockedMetadataIp: async (ip) => {
      const res = await invokeSubprocessHook<boolean>(parts, { hook: "isBlockedMetadataIp", ip }, timeoutMs);
      return res.supported ? Boolean(res.value) : false;
    },
    isSafeIngestionUrl: async (url) => {
      const res = await invokeSubprocessHook<boolean>(parts, { hook: "isSafeIngestionUrl", url }, timeoutMs);
      return res.supported ? Boolean(res.value) : true;
    }
  };
}
