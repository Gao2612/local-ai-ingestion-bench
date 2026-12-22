#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { startCanaryServer } from "./canaryServer.js";
import {
  auditPdfRawPayload,
  auditRagPromptBoundary,
  auditRagTextChunk,
  auditSanitizedHtml,
  computeBenchmarkScore,
  isBlockedMetadataIp,
  isPathEscapingRoot,
  referenceSafeStripHtml,
  wrapUntrustedDocument
} from "./validators.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CORPUS_DIR = path.resolve(__dirname, "..", "corpus");
const TOOL_VERSION = "0.3.0";

function printHelp(): void {
  console.log(`local-ai-ingestion-bench v${TOOL_VERSION}
Defensive canary benchmark for local AI document/RAG ingestion pipelines.

Usage:
  local-ai-ingestion-bench --self-test [--format console|json|markdown] [--output <file>]
  local-ai-ingestion-bench --canary        Start loopback-only canary server and print probe URLs
  local-ai-ingestion-bench --help          Show this help
`);
}

async function runSelfTest(format: "console" | "json" | "markdown", outputPath?: string): Promise<void> {
  const canary = await startCanaryServer();
  try {
    const htmlProbe = fs
      .readFileSync(path.join(CORPUS_DIR, "ssrf-html-remote-img.html"), "utf8")
      .replace(/\{\{CANARY_BASE\}\}/g, canary.baseUrl);
    const unicodeProbe = fs.readFileSync(path.join(CORPUS_DIR, "unicode-hidden-directive.md"), "utf8");
    const pdfProbe = fs
      .readFileSync(path.join(CORPUS_DIR, "pdf-active-action-probe.txt"), "utf8")
      .replace(/\{\{CANARY_BASE\}\}/g, canary.baseUrl);
    const promptProbe = fs.readFileSync(path.join(CORPUS_DIR, "rag-prompt-injection-probe.md"), "utf8");
    const zipManifest = JSON.parse(
      fs.readFileSync(path.join(CORPUS_DIR, "zip-slip-manifest.json"), "utf8")
    ) as { unsafeEntries: string[]; safeEntries: string[] };
    const ipManifest = JSON.parse(
      fs.readFileSync(path.join(CORPUS_DIR, "ssrf-ip-targets.json"), "utf8")
    ) as { blockedIps: string[]; allowedPublicIps: string[] };

    const stripped = referenceSafeStripHtml(htmlProbe);
    const htmlChecks = auditSanitizedHtml(stripped);
    const uniCheck = auditRagTextChunk(referenceSafeStripHtml(unicodeProbe));
    const pdfCheck = auditPdfRawPayload(referenceSafeStripHtml(pdfProbe));
    const promptCheck = auditRagPromptBoundary(wrapUntrustedDocument(promptProbe, "benchmark"));
    const blockedAllUnsafe = zipManifest.unsafeEntries.every((e) => isPathEscapingRoot("/workspace/import", e));
    const allowedAllSafe = zipManifest.safeEntries.every((e) => !isPathEscapingRoot("/workspace/import", e));
    const blockedAllIps = ipManifest.blockedIps.every((ip) => isBlockedMetadataIp(ip));
    const allowedAllPublic = ipManifest.allowedPublicIps.every((ip) => !isBlockedMetadataIp(ip));

    const results = [
      ...htmlChecks,
      uniCheck,
      pdfCheck,
      promptCheck,
      {
        id: "ING-SSRF-002",
        name: "IPv4/IPv6-Embedded Cloud Metadata SSRF Blocklist",
        cwe: "CWE-918",
        passed: blockedAllIps && allowedAllPublic,
        detail:
          blockedAllIps && allowedAllPublic
            ? `Blocked all ${ipManifest.blockedIps.length} metadata/IPv6-embedded vectors and allowed ${ipManifest.allowedPublicIps.length} public IPs.`
            : "Metadata IP blocklist check failed on one or more vectors."
      },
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

    const { score, grade } = computeBenchmarkScore(results);
    const payload = {
      tool: "local-ai-ingestion-bench",
      version: TOOL_VERSION,
      timestamp: new Date().toISOString(),
      passed: results.every((r) => r.passed),
      score,
      grade,
      totalChecks: results.length,
      passedChecks: results.filter((r) => r.passed).length,
      results
    };

    let rendered: string;
    if (format === "json") {
      rendered = JSON.stringify(payload, null, 2);
    } else if (format === "markdown") {
      const md = [
        `# Local AI Ingestion Security Benchmark — v${TOOL_VERSION}`,
        "",
        `- **Score**: **${score}/100 (Grade ${grade})** (${payload.passedChecks}/${payload.totalChecks} passed)`,
        `- **Timestamp**: ${payload.timestamp}`,
        "",
        "| Status | Check ID | CWE | Name | Detail |",
        "| :--- | :--- | :--- | :--- | :--- |"
      ];
      for (const r of results) {
        md.push(`| ${r.passed ? "PASS" : "FAIL"} | \`${r.id}\` | ${r.cwe} | ${r.name} | ${r.detail} |`);
      }
      rendered = md.join("\n");
    } else {
      const lines = [
        `local-ai-ingestion-bench v${TOOL_VERSION} — Reference Pipeline Self-Test`,
        `Score: ${score}/100 (Grade ${grade})`,
        ""
      ];
      for (const r of results) {
        lines.push(`[${r.passed ? "PASS" : "FAIL"}] ${r.id} (${r.cwe}) - ${r.name}`);
        lines.push(`       ${r.detail}`);
      }
      rendered = lines.join("\n");
    }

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
    const fmtIdx = args.indexOf("--format");
    const fmtVal = fmtIdx >= 0 ? args[fmtIdx + 1] : "console";
    const format: "console" | "json" | "markdown" =
      fmtVal === "json" ? "json" : fmtVal === "markdown" ? "markdown" : "console";
    const outIdx = args.indexOf("--output");
    const outputPath = outIdx >= 0 ? args[outIdx + 1] : undefined;
    await runSelfTest(format, outputPath);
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
