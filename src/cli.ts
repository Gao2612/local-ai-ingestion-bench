#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { emitBinaryCorpus } from "./binaryCorpus.js";
import { startCanaryServer } from "./canaryServer.js";
import { BenchmarkPayload, DEFAULT_SETTLE_MS, TOOL_VERSION, formatSarif, loadAdapter, runBenchmark } from "./runner.js";
import { createSubprocessAdapter } from "./subprocessAdapter.js";

type OutputFormat = "console" | "json" | "markdown" | "sarif";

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
`);
}

function statusLabel(r: BenchmarkPayload["results"][number]): string {
  return r.passed ? "PASS" : r.tested === false ? "NOT TESTED" : "FAIL";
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
      `- **Target**: \`${payload.target}\``,
      `- **Score**: **${payload.score}/100 (Grade ${payload.grade})** (${payload.passedChecks}/${payload.totalChecks} passed, ${payload.untestedChecks} not tested)`,
      `- **Timestamp**: ${payload.timestamp}`,
      `- **Corpus SHA-256**: \`${payload.corpusHash}\` (${payload.corpusFiles} files)`,
      "",
      "| Status | Check ID | CWE | Name | Detail |",
      "| :--- | :--- | :--- | :--- | :--- |"
    ];
    for (const r of payload.results) {
      md.push(`| ${statusLabel(r)} | \`${r.id}\` | ${r.cwe} | ${r.name} | ${r.detail} |`);
    }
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
  return lines.join("\n");
}

function parseFormat(val: string | undefined): OutputFormat {
  if (val === "json" || val === "markdown" || val === "sarif") return val;
  return "console";
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.includes("-h") || args.includes("--help") || args.length === 0) {
    printHelp();
    return;
  }

  const emitIdx = args.indexOf("--emit-corpus");
  if (emitIdx >= 0) {
    const outDir = args[emitIdx + 1];
    if (!outDir) {
      console.error("Missing output directory after --emit-corpus");
      process.exit(2);
    }
    const urlIdx = args.indexOf("--canary-url");
    const canaryUrl = urlIdx >= 0 && args[urlIdx + 1] ? args[urlIdx + 1] : "http://127.0.0.1:8787";
    const summary = emitBinaryCorpus(outDir, canaryUrl);
    console.log(`Emitted ${summary.files.length} benign corpus probe(s) (including binary .zip & .pdf) to ${summary.outputDir}`);
    return;
  }

  const adapterIdx = args.indexOf("--adapter");
  const adapterPath = adapterIdx >= 0 ? args[adapterIdx + 1] : undefined;
  const adapterCmdIdx = args.indexOf("--adapter-cmd");
  const adapterCmd = adapterCmdIdx >= 0 ? args[adapterCmdIdx + 1] : undefined;

  if (args.includes("--self-test") || adapterPath || adapterCmd) {
    const fmtIdx = args.indexOf("--format");
    const format = parseFormat(fmtIdx >= 0 ? args[fmtIdx + 1] : undefined);
    const outIdx = args.indexOf("--output");
    const outputPath = outIdx >= 0 ? args[outIdx + 1] : undefined;

    const adapter = adapterPath
      ? await loadAdapter(adapterPath)
      : adapterCmd
        ? createSubprocessAdapter(adapterCmd)
        : undefined;
    const settleIdx = args.indexOf("--settle-ms");
    const settleMs = settleIdx >= 0 ? Number(args[settleIdx + 1] || NaN) : undefined;
    if (settleMs !== undefined && !(Number.isInteger(settleMs) && settleMs >= 0 && settleMs <= 600_000)) {
      console.error("--settle-ms needs a whole number of milliseconds from 0 to 600000");
      process.exit(2);
    }
    const payload = await runBenchmark({ adapter, settleMs });
    const rendered = renderReport(payload, format);

    if (outputPath) {
      const resolved = path.resolve(outputPath);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      fs.writeFileSync(resolved, rendered, "utf8");
      console.error(`Benchmark report written to ${resolved}`);
    } else {
      console.log(rendered);
    }

    if (!payload.passed) {
      process.exitCode = 1;
    }
    return;
  }

  if (args.includes("--canary")) {
    const canary = await startCanaryServer();
    console.log(`Loopback canary listening on ${canary.baseUrl}`);
    console.log("Press Ctrl+C to stop and print hit summary.");
    process.on("SIGINT", async () => {
      console.log(`\nTotal canary hits: ${canary.getHits().length}`);
      await canary.close();
      process.exit(0);
    });
    return;
  }

  printHelp();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
