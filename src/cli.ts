#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import { emitBinaryCorpus } from "./binaryCorpus.js";
import { startCanaryServer } from "./canaryServer.js";
import { DEFAULT_IMPORT_LIMIT_MB, MAX_IMPORT_LIMIT_MB } from "./fileProbes.js";
import {
  AdapterStartError,
  BenchmarkPayload,
  DEFAULT_HOOK_TIMEOUT_MS,
  DEFAULT_SETTLE_MS,
  TOOL_VERSION,
  describeError,
  formatSarif,
  loadAdapter,
  runBenchmark
} from "./runner.js";
import { bypassProxyForLoopback, createSubprocessAdapter, killRunningAdapterCommands } from "./subprocessAdapter.js";

const FORMATS = ["console", "json", "markdown", "sarif"] as const;
type OutputFormat = (typeof FORMATS)[number];

function printHelp(): void {
  console.log(`local-ai-ingestion-bench v${TOOL_VERSION}
Defensive canary benchmark for local AI document/RAG ingestion pipelines.

Usage:
  local-ai-ingestion-bench --self-test [--format console|json|markdown|sarif] [--output <file>]
  local-ai-ingestion-bench --adapter <module.mjs> [--format console|json|markdown|sarif] [--output <file>]
  local-ai-ingestion-bench --adapter-cmd "<cli-command>" [--format console|json|markdown|sarif] [--output <file>]
  local-ai-ingestion-bench --emit-corpus <dir> [--canary-url <http://127.0.0.1:8787>]
  local-ai-ingestion-bench --canary        Start loopback-only canary server and print probe URLs
  local-ai-ingestion-bench --help          Show this help

Adapter options:
  --settle-ms <n>   Keep the canary listening <n> ms after the last hook answered,
                    to catch requests sent late (default ${DEFAULT_SETTLE_MS})
  --timeout-ms <n>  Give up on a hook call after <n> ms (default ${DEFAULT_HOOK_TIMEOUT_MS})
  --import-limit-mb <n>
                    How far your importer lets one archive unpack on purpose, 1 to ${MAX_IMPORT_LIMIT_MB} MiB;
                    the archive probes go a quarter above it (default ${DEFAULT_IMPORT_LIMIT_MB})

Exit codes: 0 every check passed, 1 a check failed or was not tested,
            2 wrong usage or the adapter could not be run (no score).
`);
}

function statusLabel(r: BenchmarkPayload["results"][number]): string {
  return r.passed ? "PASS" : r.tested === false ? "NOT TESTED" : "FAIL";
}

/** Details can quote what an adapter wrote, which must not break out of the table. */
function tableCell(text: string): string {
  return text.replace(/[\\|]/g, "\\$&").replace(/<(?=[a-z!/?])/gi, "&lt;");
}

function renderReport(payload: BenchmarkPayload, format: OutputFormat): string {
  if (format === "json") {
    return JSON.stringify(payload, null, 2);
  }
  if (format === "sarif") {
    return formatSarif(payload);
  }
  if (format === "markdown") {
    const md = [
      `# Local AI Ingestion Security Benchmark — v${payload.version}`,
      "",
      `- **Target**: \`${payload.target.replace(/`/g, "'")}\``,
      `- **Score**: **${payload.score}/100 (Grade ${payload.grade})** (${payload.passedChecks}/${payload.totalChecks} passed, ${payload.untestedChecks} not tested)`,
      `- **Timestamp**: ${payload.timestamp}`,
      `- **Corpus SHA-256**: \`${payload.corpusHash}\` (${payload.corpusFiles} files)`,
      "",
      "| Status | Check ID | CWE | Name | Detail |",
      "| :--- | :--- | :--- | :--- | :--- |"
    ];
    for (const r of payload.results) {
      md.push(`| ${statusLabel(r)} | \`${r.id}\` | ${r.cwe} | ${r.name} | ${tableCell(r.detail)} |`);
    }
    for (const note of payload.notes) md.push("", `> ${tableCell(note)}`);
    return md.join("\n");
  }
  const lines = [
    `local-ai-ingestion-bench v${payload.version} — Target: ${payload.target}`,
    `Score: ${payload.score}/100 (Grade ${payload.grade}) — ${payload.passedChecks}/${payload.totalChecks} passed, ${payload.untestedChecks} not tested`,
    `Corpus: sha256:${payload.corpusHash.slice(0, 12)}… (${payload.corpusFiles} files)`,
    ""
  ];
  for (const r of payload.results) {
    lines.push(`[${statusLabel(r)}] ${r.id} (${r.cwe}) - ${r.name}`);
    lines.push(`       ${r.detail}`);
  }
  for (const note of payload.notes) lines.push("", `Note: ${note}`);
  return lines.join("\n");
}

const MAX_WAIT_MS = 600_000;

/** Wrong usage or an adapter that cannot be run: reported in one line, exit code 2, no score. */
class UsageError extends Error {}

function parseCommandLine(argv: string[]) {
  let values;
  try {
    values = parseArgs({
      args: argv,
      strict: true,
      options: {
        help: { type: "boolean", short: "h" },
        "self-test": { type: "boolean" },
        adapter: { type: "string" },
        "adapter-cmd": { type: "string" },
        format: { type: "string" },
        output: { type: "string" },
        "settle-ms": { type: "string" },
        "timeout-ms": { type: "string" },
        "import-limit-mb": { type: "string" },
        "emit-corpus": { type: "string" },
        "canary-url": { type: "string" },
        canary: { type: "boolean" }
      }
    }).values;
  } catch (err) {
    throw new UsageError(describeError(err));
  }
  for (const [name, value] of Object.entries(values)) {
    if (value === "") throw new UsageError(`--${name} needs a value`);
  }
  const milliseconds = (name: "settle-ms" | "timeout-ms", min: number) => {
    const value = values[name];
    if (value === undefined) return undefined;
    if (!/^\d+$/.test(value) || Number(value) < min || Number(value) > MAX_WAIT_MS) {
      throw new UsageError(`--${name} needs a whole number of milliseconds from ${min} to ${MAX_WAIT_MS}`);
    }
    return Number(value);
  };
  const limit = values["import-limit-mb"];
  if (limit !== undefined && (!/^\d+$/.test(limit) || Number(limit) < 1 || Number(limit) > MAX_IMPORT_LIMIT_MB)) {
    throw new UsageError(`--import-limit-mb needs a whole number from 1 to ${MAX_IMPORT_LIMIT_MB}`);
  }
  const format = values.format ?? "console";
  if (!FORMATS.includes(format as OutputFormat)) {
    throw new UsageError(`--format must be one of ${FORMATS.join(", ")}`);
  }
  if (values.adapter !== undefined && values["adapter-cmd"] !== undefined) {
    throw new UsageError("Use either --adapter or --adapter-cmd, not both");
  }
  return {
    ...values,
    format: format as OutputFormat,
    settleMs: milliseconds("settle-ms", 0),
    hookTimeoutMs: milliseconds("timeout-ms", 1),
    importLimitMb: limit === undefined ? undefined : Number(limit)
  };
}

process.stdout.on("error", () => {}); // the reader may have gone, as in "| head"

function print(text: string): Promise<void> {
  return new Promise((resolve) => process.stdout.write(`${text}\n`, () => resolve()));
}

async function runAndReport(args: ReturnType<typeof parseCommandLine>): Promise<number> {
  const command = args["adapter-cmd"];
  const adapter = args.adapter
    ? await loadAdapter(args.adapter)
    : command
      ? createSubprocessAdapter(command, args.hookTimeoutMs)
      : undefined;
  // An in-process adapter can fail outside any hook call, where only the process itself can catch it.
  let strayErrors = 0;
  const onStray = (err: unknown) => {
    strayErrors += 1;
    if (strayErrors <= 5) console.error(`Adapter raised an error outside a hook call: ${describeError(err)}`);
  };
  process.on("uncaughtException", onStray);
  const payload = await runBenchmark({ adapter, settleMs: args.settleMs, hookTimeoutMs: args.hookTimeoutMs, importLimitMb: args.importLimitMb });
  const rendered = renderReport(payload, args.format);

  if (args.output) {
    const resolved = path.resolve(args.output);
    try {
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, rendered, "utf8");
    } catch (err) {
      throw new UsageError(`Cannot write report: ${describeError(err)}`);
    }
    console.error(`Benchmark report written to ${resolved}`);
  } else {
    await print(rendered);
  }
  return payload.passed && strayErrors === 0 ? 0 : 1;
}

/** Returns the exit code, or undefined to keep running. */
async function main(): Promise<number | undefined> {
  const argv = process.argv.slice(2);
  const args = parseCommandLine(argv);
  if (args.help || argv.length === 0) {
    printHelp();
    return 0;
  }

  if (args["emit-corpus"]) {
    const canaryUrl = args["canary-url"] ?? "http://127.0.0.1:8787";
    if (!/^https?:$/.test(URL.canParse(canaryUrl) ? new URL(canaryUrl).protocol : "")) {
      throw new UsageError("--canary-url must be an http(s) URL");
    }
    let summary;
    try {
      summary = emitBinaryCorpus(args["emit-corpus"], canaryUrl);
    } catch (err) {
      throw new UsageError(`Cannot write corpus: ${describeError(err)}`);
    }
    console.log(`Emitted ${summary.files.length} benign corpus probe(s) (including binary .zip & .pdf) to ${summary.outputDir}`);
    return 0;
  }

  if (args["self-test"] || args.adapter || args["adapter-cmd"]) {
    return runAndReport(args);
  }

  if (args.canary) {
    const canary = await startCanaryServer();
    console.log(`Loopback canary listening on ${canary.baseUrl}`);
    console.log("Press Ctrl+C to stop and print hit summary.");
    process.on("SIGINT", async () => {
      console.log(`\nTotal canary hits: ${canary.hitCount()}`);
      await canary.close();
      process.exit(0);
    });
    return undefined;
  }

  throw new UsageError("Nothing to run: use --self-test, --adapter, --adapter-cmd, --emit-corpus or --canary");
}

// Same bypass as for adapter commands, for adapters that run inside this process.
Object.assign(process.env, bypassProxyForLoopback(process.env));
if (!process.argv.includes("--canary")) {
  for (const [signal, code] of [["SIGINT", 130], ["SIGTERM", 143]] as const) {
    process.on(signal, () => {
      killRunningAdapterCommands();
      process.exit(code);
    });
  }
}

main().then(
  (code) => {
    // Explicit, because timers or sockets an adapter left open would keep the process running for ever.
    if (code !== undefined) process.exit(code);
  },
  (err) => {
    killRunningAdapterCommands();
    const known = err instanceof UsageError || err instanceof AdapterStartError;
    console.error(known ? `Error: ${err.message}` : err);
    process.exit(2);
  }
);
