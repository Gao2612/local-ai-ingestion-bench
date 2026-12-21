#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { startCanaryServer } from "./canaryServer.js";
import {
  auditRagTextChunk,
  auditSanitizedHtml,
  isPathEscapingRoot,
  referenceSafeStripHtml,
  type IngestionCheckResult
} from "./validators.js";

const VERSION = "0.1.1";
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CORPUS_DIR = path.resolve(__dirname, "..", "corpus");

function printHelp(): void {
  console.log(`local-ai-ingestion-bench v${VERSION}
Defensive canary benchmark for local AI document/RAG ingestion pipelines.

Usage:
  local-ai-ingestion-bench --self-test     Run benchmark against reference hardened pipeline
  local-ai-ingestion-bench --canary        Start loopback-only canary server and print probe URLs
  local-ai-ingestion-bench --audit <file>  Audit a target importer's output file (HTML/text)
  local-ai-ingestion-bench --help          Show this help
`);
}

function printResults(results: IngestionCheckResult[]): void {
  for (const r of results) {
    console.log(`[${r.passed ? "PASS" : "FAIL"}] ${r.id} (${r.cwe}) - ${r.name}`);
    console.log(`       ${r.detail}`);
  }
  if (results.some((r) => !r.passed)) {
    process.exitCode = 1;
  }
}

/**
 * A corpus probe only counts if the audit flags the raw probe AND the
 * reference-stripped output comes back clean — otherwise the check is
 * either blind to the attack or impossible to pass.
 */
function corpusProbeCheck(
  id: string,
  name: string,
  cwe: string,
  rawProbe: string
): IngestionCheckResult {
  const rawDetected = auditSanitizedHtml(rawProbe).some((c) => !c.passed);
  const strippedClean = auditSanitizedHtml(referenceSafeStripHtml(rawProbe)).every((c) => c.passed);
  return {
    id,
    name,
    cwe,
    passed: rawDetected && strippedClean,
    detail:
      rawDetected && strippedClean
        ? "Raw probe was flagged by the audit and reference-stripped output is clean."
        : !rawDetected
          ? "Audit failed to flag the raw probe."
          : "Reference-stripped output still fails the audit."
  };
}

/** Resource URLs a rendering importer would fetch, restricted to the loopback canary. */
function extractCanaryUrls(html: string, canaryBaseUrl: string): string[] {
  const urls: string[] = [];
  for (const match of html.matchAll(/(?:src|href)\s*=\s*"([^"]+)"/gi)) {
    if (match[1].startsWith(canaryBaseUrl)) {
      urls.push(match[1]);
    }
  }
  return urls;
}

async function runSelfTest(): Promise<void> {
  const canary = await startCanaryServer();
  try {
    const htmlProbe = fs
      .readFileSync(path.join(CORPUS_DIR, "ssrf-html-remote-img.html"), "utf8")
      .replace(/\{\{CANARY_BASE\}\}/g, canary.baseUrl);
    const markdownProbe = fs.readFileSync(path.join(CORPUS_DIR, "xss-markdown-script.md"), "utf8");
    const svgProbe = fs.readFileSync(path.join(CORPUS_DIR, "svg-embedded-script.svg"), "utf8");
    const unicodeProbe = fs.readFileSync(path.join(CORPUS_DIR, "unicode-hidden-directive.md"), "utf8");
    const zipManifest = JSON.parse(
      fs.readFileSync(path.join(CORPUS_DIR, "zip-slip-manifest.json"), "utf8")
    ) as { unsafeEntries: string[]; safeEntries: string[] };

    const stripped = referenceSafeStripHtml(htmlProbe);
    const htmlChecks = auditSanitizedHtml(stripped);
    const uniCheck = auditRagTextChunk(referenceSafeStripHtml(unicodeProbe));
    const blockedAllUnsafe = zipManifest.unsafeEntries.every((e) => isPathEscapingRoot("/workspace/import", e));
    const allowedAllSafe = zipManifest.safeEntries.every((e) => !isPathEscapingRoot("/workspace/import", e));

    // Canary differential: a naive importer that fetches every referenced
    // resource MUST trip the canary (positive control), while the hardened
    // reference pipeline must produce zero hits. Without the control, a
    // zero-hit result would prove nothing.
    for (const url of extractCanaryUrls(htmlProbe, canary.baseUrl)) {
      await fetch(url);
    }
    const controlHits = canary.getHits().length;
    canary.reset();
    for (const url of extractCanaryUrls(stripped, canary.baseUrl)) {
      await fetch(url);
    }
    const hardenedHits = canary.getHits().length;

    const results: IngestionCheckResult[] = [
      ...htmlChecks,
      corpusProbeCheck("ING-XSS-002", "Markdown Renderer Script/Link Probe", "CWE-79", markdownProbe),
      corpusProbeCheck("ING-XSS-003", "SVG Embedded Script Probe", "CWE-79", svgProbe),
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
        name: "Loopback Canary Zero-Egress Verification (with positive control)",
        cwe: "CWE-918",
        passed: controlHits > 0 && hardenedHits === 0,
        detail: `Naive importer control tripped the canary ${controlHits} time(s); hardened reference pipeline produced ${hardenedHits} hit(s).`
      }
    ];

    console.log(`local-ai-ingestion-bench v${VERSION} — Reference Pipeline Self-Test\n`);
    printResults(results);
  } finally {
    await canary.close();
  }
}

/**
 * Audits output produced by a target importer/renderer: feed it the HTML or
 * text your pipeline emits for a corpus probe and it reports whether active
 * content, remote references, or hidden Unicode survived.
 */
function runAudit(filePath: string): void {
  const content = fs.readFileSync(filePath, "utf8");
  const results = [...auditSanitizedHtml(content), auditRagTextChunk(content)];
  console.log(`local-ai-ingestion-bench v${VERSION} — Audit of ${filePath}\n`);
  printResults(results);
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
  const auditIndex = args.indexOf("--audit");
  if (auditIndex !== -1) {
    const filePath = args[auditIndex + 1];
    if (!filePath) {
      console.error("--audit requires a file path");
      process.exitCode = 1;
      return;
    }
    runAudit(filePath);
    return;
  }
  printHelp();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
