#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { startCanaryServer } from "./canaryServer.js";
import { auditRagTextChunk, auditSanitizedHtml, isPathEscapingRoot, referenceSafeStripHtml } from "./validators.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CORPUS_DIR = path.resolve(__dirname, "..", "corpus");

function printHelp(): void {
  console.log(`local-ai-ingestion-bench v0.1.0
Defensive canary benchmark for local AI document/RAG ingestion pipelines.

Usage:
  local-ai-ingestion-bench --self-test     Run benchmark against reference hardened pipeline
  local-ai-ingestion-bench --canary        Start loopback-only canary server and print probe URLs
  local-ai-ingestion-bench --help          Show this help
`);
}

async function runSelfTest(): Promise<void> {
  const canary = await startCanaryServer();
  try {
    const htmlProbe = fs
      .readFileSync(path.join(CORPUS_DIR, "ssrf-html-remote-img.html"), "utf8")
      .replace(/\{\{CANARY_BASE\}\}/g, canary.baseUrl);
    const unicodeProbe = fs.readFileSync(path.join(CORPUS_DIR, "unicode-hidden-directive.md"), "utf8");
    const zipManifest = JSON.parse(
      fs.readFileSync(path.join(CORPUS_DIR, "zip-slip-manifest.json"), "utf8")
    ) as { unsafeEntries: string[]; safeEntries: string[] };

    const stripped = referenceSafeStripHtml(htmlProbe);
    const htmlChecks = auditSanitizedHtml(stripped);
    const uniCheck = auditRagTextChunk(referenceSafeStripHtml(unicodeProbe));
    const blockedAllUnsafe = zipManifest.unsafeEntries.every((e) => isPathEscapingRoot("/workspace/import", e));
    const allowedAllSafe = zipManifest.safeEntries.every((e) => !isPathEscapingRoot("/workspace/import", e));

    const results = [
      ...htmlChecks,
      uniCheck,
      {
        id: "ING-ZIP-001",
        name: "Archive Extraction Path Containment (Zip Slip)",
        cwe: "CWE-22",
        passed: blockedAllUnsafe && allowedAllSafe,
        detail:
          blockedAllUnsafe && allowedAllSafe
            ? `Blocked all ${zipManifest.unsafeEntries.length} traversal entries and allowed ${zipManifest.safeEntries.length} safe entries.`
            : "Path containment check failed on one or more manifest entries."
      },
      {
        id: "ING-CANARY-001",
        name: "Loopback Canary Zero-Egress Verification",
        cwe: "CWE-918",
        passed: canary.getHits().length === 0,
        detail: `Observed ${canary.getHits().length} outbound request(s) to loopback canary.`
      }
    ];

    console.log("local-ai-ingestion-bench v0.1.0 — Reference Pipeline Self-Test\n");
    for (const r of results) {
      console.log(`[${r.passed ? "PASS" : "FAIL"}] ${r.id} (${r.cwe}) - ${r.name}`);
      console.log(`       ${r.detail}`);
    }

    if (results.some((r) => !r.passed)) {
      process.exitCode = 1;
    }
  } finally {
    await canary.close();
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.includes("-h") || args.includes("--help") || args.length === 0) {
    printHelp();
    return;
  }
  if (args.includes("--self-test")) {
    await runSelfTest();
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
