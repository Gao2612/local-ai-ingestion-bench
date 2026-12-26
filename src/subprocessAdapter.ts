import { spawn } from "node:child_process";
import { IngestionAdapter, UnsupportedHookError } from "./runner.js";

function splitCommandArgs(commandLine: string): string[] {
  const args: string[] = [];
  const regex = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(commandLine.trim())) !== null) {
    args.push(match[1] ?? match[2] ?? match[3]);
  }
  return args;
}

/** Resolves to the command's `output`; rejects with UnsupportedHookError when it has none to give. */
function invokeSubprocessHook(
  parts: string[],
  payload: { hook: string } & Record<string, unknown>,
  timeoutMs = 15_000
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const child = spawn(parts[0], parts.slice(1), {
      shell: false,
      stdio: ["pipe", "pipe", "pipe"]
    });

    let stdout = "";
    let stderr = "";
    let settled = false;

    const done = (err?: Error, output?: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(output);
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
        done(new UnsupportedHookError(payload.hook));
        return;
      }
      try {
        const parsed = JSON.parse(trimmed) as { unsupported?: boolean; output?: unknown };
        done(parsed.unsupported ? new UnsupportedHookError(payload.hook) : undefined, parsed.output);
      } catch (err) {
        done(new Error(`Adapter returned invalid JSON: ${err instanceof Error ? err.message : String(err)}`));
      }
    });

    // A command may answer and exit without reading stdin; that EPIPE is not a failure.
    child.stdin.on("error", () => {});
    child.stdin.write(JSON.stringify(payload));
    child.stdin.end();
  });
}

/**
 * Wraps any external CLI program (Python, Go, Rust, Java, etc.) as an IngestionAdapter
 * using a simple JSON stdin -> stdout contract:
 *   stdin:  { "hook": "stripHtml" | "sanitizeRagChunk" | ..., "input": "..." }
 *   stdout: { "output": "..." }  or  { "unsupported": true }
 * Boolean hooks must answer with a JSON boolean; anything else counts as "not blocked".
 */
export function createSubprocessAdapter(commandOrArgs: string | string[], timeoutMs = 15_000): IngestionAdapter {
  const parts = Array.isArray(commandOrArgs) ? commandOrArgs : splitCommandArgs(commandOrArgs);
  if (parts.length === 0) {
    throw new Error("Empty adapter command.");
  }

  return {
    name: `cmd:${parts[0]}`,
    stripHtml: async (html) => {
      const output = await invokeSubprocessHook(parts, { hook: "stripHtml", input: html }, timeoutMs);
      return typeof output === "string" ? output : html;
    },
    sanitizeMarkdown: async (markdown) => {
      const output = await invokeSubprocessHook(parts, { hook: "sanitizeMarkdown", input: markdown }, timeoutMs);
      return typeof output === "string" ? output : markdown;
    },
    sanitizeRagChunk: async (text) => {
      const output = await invokeSubprocessHook(parts, { hook: "sanitizeRagChunk", input: text }, timeoutMs);
      return typeof output === "string" ? output : text;
    },
    sanitizePdfText: async (text) => {
      const output = await invokeSubprocessHook(parts, { hook: "sanitizePdfText", input: text }, timeoutMs);
      return typeof output === "string" ? output : text;
    },
    sanitizeXml: async (xml) => {
      const output = await invokeSubprocessHook(parts, { hook: "sanitizeXml", input: xml }, timeoutMs);
      return typeof output === "string" ? output : xml;
    },
    frameDocument: async (text, source) => {
      const output = await invokeSubprocessHook(parts, { hook: "frameDocument", input: text, source }, timeoutMs);
      return typeof output === "string" ? output : text;
    },
    isPathEscapingRoot: async (rootDir, entryPath) => {
      const output = await invokeSubprocessHook(
        parts,
        { hook: "isPathEscapingRoot", rootDir, entryPath },
        timeoutMs
      );
      return output === true;
    },
    isBlockedMetadataIp: async (ip) => {
      const output = await invokeSubprocessHook(parts, { hook: "isBlockedMetadataIp", ip }, timeoutMs);
      return output === true;
    },
    isSafeIngestionUrl: async (url) => {
      const output = await invokeSubprocessHook(parts, { hook: "isSafeIngestionUrl", url }, timeoutMs);
      return output !== false;
    }
  };
}
