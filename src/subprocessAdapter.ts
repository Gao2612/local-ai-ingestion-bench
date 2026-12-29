import { ChildProcess, spawn, spawnSync } from "node:child_process";
import type { Socket } from "node:net";
import path from "node:path";
import { AdapterStartError, DEFAULT_HOOK_TIMEOUT_MS, HookTimeoutError, IngestionAdapter, OutputLimitError, UnsupportedHookError } from "./runner.js";

/** An answer to a probe of a few hundred bytes has no reason to be larger than this. */
const MAX_OUTPUT_CHARS = 16 * 1024 * 1024;
const MAX_STDERR_CHARS = 4_096;
/** How long to wait for the output pipes once the command itself has exited. */
const PIPE_GRACE_MS = 500;

/** Splits a command line into arguments. Quotes group text anywhere in an argument; backslashes are literal. */
export function splitCommandArgs(commandLine: string): string[] {
  const args: string[] = [];
  let current: string | undefined;
  let quote = "";
  for (const char of commandLine) {
    if (quote) {
      if (char === quote) quote = "";
      else current += char;
    } else if (char === '"' || char === "'") {
      quote = char;
      current ??= "";
    } else if (/\s/.test(char)) {
      if (current !== undefined) args.push(current);
      current = undefined;
    } else {
      current = (current ?? "") + char;
    }
  }
  if (quote) throw new AdapterStartError(`Adapter command has an unclosed ${quote} quote.`);
  if (current !== undefined) args.push(current);
  return args;
}

/** Proxies hide requests from the loopback canary, so loopback addresses always bypass them. */
export function bypassProxyForLoopback(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const current = env.NO_PROXY ?? env.no_proxy;
  if (current?.trim() === "*") return env;
  const list = [current, "127.0.0.1", "localhost"].filter(Boolean).join(",");
  return { ...env, NO_PROXY: list, no_proxy: list };
}

const running = new Set<ChildProcess>();

function killTree(child: ChildProcess): void {
  try {
    if (process.platform === "win32") {
      // Windows has no process groups to signal; taskkill follows the tree while its root still runs.
      const taskkill = path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "taskkill.exe");
      if (child.pid) spawnSync(taskkill, ["/pid", String(child.pid), "/t", "/f"], { stdio: "ignore", windowsHide: true, timeout: 5_000 });
      child.kill("SIGKILL");
    } else if (child.pid) {
      // The command leads its own process group, so this also reaches what it started.
      process.kill(-child.pid, "SIGKILL");
    }
  } catch {
    child.kill("SIGKILL");
  }
}

/** npx and other commands that are .cmd files work in a terminal, but Windows starts them only through cmd. */
function startHint(code: string | undefined): string {
  return process.platform === "win32" && ["ENOENT", "EINVAL"].includes(code ?? "")
    ? '. If it is a .cmd or .bat file, as npx is, start it with "cmd /c"'
    : "";
}

/** JSON in plain ASCII, so that it reads the same in every encoding a command may expect on stdin. */
function asciiJson(value: unknown): string {
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

/** Kills adapter commands that are still running, for a caller that is about to exit early. */
export function killRunningAdapterCommands(): void {
  for (const child of running) killTree(child);
}

/** Resolves to the command's `output`; rejects with UnsupportedHookError when it has none to give. */
function invokeSubprocessHook(
  parts: string[],
  payload: { hook: string } & Record<string, unknown>,
  timeoutMs: number,
  maxChars = MAX_OUTPUT_CHARS
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn(parts[0], parts.slice(1), {
        shell: false,
        stdio: ["pipe", "pipe", "pipe"],
        detached: process.platform !== "win32",
        windowsHide: true,
        env: bypassProxyForLoopback(process.env)
      });
    } catch (err) {
      reject(new AdapterStartError(`Cannot start adapter command "${parts[0]}": ${(err as Error).message}${startHint((err as NodeJS.ErrnoException).code)}`));
      return;
    }
    running.add(child);

    let stdout = "";
    let stderr = "";
    let settled = false;
    let graceTimer: NodeJS.Timeout | undefined;

    const done = (err?: Error, output?: unknown) => {
      if (settled) return;
      settled = true;
      running.delete(child);
      clearTimeout(timer);
      clearTimeout(graceTimer);
      // A background process may still hold these pipes. Left open they cannot break it, and
      // without a reference they do not keep this process alive.
      for (const stream of [child.stdin, child.stdout, child.stderr]) (stream as unknown as Socket).unref?.();
      child.unref();
      if (err) reject(err);
      else resolve(output);
    };
    const abort = (reason: Error) => {
      if (settled) return;
      killTree(child);
      done(reason);
    };

    const timer = setTimeout(
      () => abort(new HookTimeoutError(`Adapter command timed out after ${timeoutMs}ms`)),
      timeoutMs
    );

    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      if (settled) return;
      stdout += chunk;
      if (stdout.length > maxChars) abort(new OutputLimitError(`Adapter command wrote more than ${maxChars} characters`));
    });
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => (stderr = (stderr + chunk).slice(-MAX_STDERR_CHARS)));
    for (const stream of [child.stdout, child.stderr]) stream.on("error", () => {});

    child.on("error", (err: NodeJS.ErrnoException) =>
      done(
        ["ENOENT", "EACCES", "ENOEXEC", "ENOTDIR", "EINVAL"].includes(err.code ?? "")
          ? new AdapterStartError(
              `Cannot start adapter command "${parts[0]}": ${err.code === "ENOENT" ? "command not found" : err.message}${startHint(err.code)}`
            )
          : err
      )
    );
    const finish = (code: number | null, signal: NodeJS.Signals | null) => {
      if (settled) return;
      if (code !== 0) {
        const how = code === null ? `was killed by ${signal}` : `exited with code ${code}`;
        done(new Error(`Adapter command ${how}${stderr.trim() ? `: ${stderr.trim()}` : ""}`));
        return;
      }
      const trimmed = stdout.trim();
      if (!trimmed) {
        done(new UnsupportedHookError(payload.hook));
        return;
      }
      let parsed: { unsupported?: boolean; output?: unknown } | null;
      try {
        parsed = JSON.parse(trimmed);
      } catch (err) {
        done(new Error(`Adapter returned invalid JSON: ${(err as Error).message}`));
        return;
      }
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        done(new Error("Adapter returned JSON that is not an object"));
        return;
      }
      done(parsed.unsupported ? new UnsupportedHookError(payload.hook) : undefined, parsed.output);
    };
    child.on("close", finish);
    // Without this, a background process that inherited stdout would hold the answer back until the timeout.
    child.on("exit", (code, signal) => {
      graceTimer = setTimeout(() => finish(code, signal), PIPE_GRACE_MS);
    });

    // A command may answer and exit without reading stdin; that EPIPE is not a failure.
    child.stdin.on("error", () => {});
    child.stdin.end(asciiJson(payload));
  });
}

/**
 * Wraps any external CLI program (Python, Go, Rust, Java, etc.) as an IngestionAdapter
 * using a simple JSON stdin -> stdout contract:
 *   stdin:  { "hook": "stripHtml" | "sanitizeRagChunk" | ..., "input": "..." }
 *   stdout: { "output": "..." }  or  { "unsupported": true }
 * Text hooks must answer with a JSON string; anything else is a failed hook.
 * Boolean hooks must answer with a JSON boolean; anything else counts as "not blocked".
 */
export function createSubprocessAdapter(
  commandOrArgs: string | string[],
  timeoutMs = DEFAULT_HOOK_TIMEOUT_MS
): IngestionAdapter {
  const parts = Array.isArray(commandOrArgs) ? commandOrArgs : splitCommandArgs(commandOrArgs);
  if (!parts[0]) {
    throw new AdapterStartError("Empty adapter command.");
  }
  const invoke = (hook: string, fields: Record<string, unknown>, maxChars?: number) =>
    invokeSubprocessHook(parts, { hook, ...fields }, timeoutMs, maxChars);
  const importOutput = { maxChars: MAX_OUTPUT_CHARS };
  // The benchmark rejects answers that are not strings, so they can be passed on as they are.
  const text = (hook: string) => async (input: string) => (await invoke(hook, { input })) as string;

  return {
    name: `cmd:${parts[0]}`,
    // This adapter kills the command when it times out, which the benchmark's own limit cannot do.
    hookTimeoutMs: timeoutMs + 5_000,
    stripHtml: text("stripHtml"),
    sanitizeMarkdown: text("sanitizeMarkdown"),
    sanitizeRagChunk: text("sanitizeRagChunk"),
    sanitizePdfText: text("sanitizePdfText"),
    sanitizeXml: text("sanitizeXml"),
    frameDocument: async (input, source) => (await invoke("frameDocument", { input, source })) as string,
    isPathEscapingRoot: async (rootDir, entryPath) => (await invoke("isPathEscapingRoot", { rootDir, entryPath })) === true,
    isBlockedMetadataIp: async (ip) => (await invoke("isBlockedMetadataIp", { ip })) === true,
    isSafeIngestionUrl: async (url) => (await invoke("isSafeIngestionUrl", { url })) !== false,
    importOutput,
    importFile: async (filePath, outputDir) => (await invoke("importFile", { path: filePath, outputDir }, importOutput.maxChars)) as string
  };
}
