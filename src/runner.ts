import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { startCanaryServer } from "./canaryServer.js";
import {
  IngestionCheckResult,
  auditPdfRawPayload,
  auditRagPromptBoundary,
  auditRagTextChunk,
  auditSanitizedHtml,
  auditXmlForXxe,
  computeBenchmarkScore,
  isBlockedMetadataIp,
  isPathEscapingRoot,
  referenceSafeStripHtml,
  wrapUntrustedDocument
} from "./validators.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_CORPUS_DIR = path.resolve(__dirname, "..", "corpus");
export const TOOL_VERSION = "0.7.1";

export interface IngestionAdapter {
  name?: string;
  stripHtml?: (html: string) => string | Promise<string>;
  sanitizeRagChunk?: (text: string) => string | Promise<string>;
  sanitizePdfText?: (text: string) => string | Promise<string>;
  sanitizeXml?: (xml: string) => string | Promise<string>;
  frameDocument?: (text: string, source: string) => string | Promise<string>;
  isPathEscapingRoot?: (rootDir: string, entryPath: string) => boolean | Promise<boolean>;
  isBlockedMetadataIp?: (ip: string) => boolean | Promise<boolean>;
}

export interface BenchmarkPayload {
  tool: "local-ai-ingestion-bench";
  version: string;
  target: string;
  timestamp: string;
  passed: boolean;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  totalChecks: number;
  passedChecks: number;
  results: IngestionCheckResult[];
}

export async function loadAdapter(adapterPath: string): Promise<IngestionAdapter> {
  const resolved = path.resolve(adapterPath);
  const mod = (await import(pathToFileURL(resolved).href)) as Record<string, unknown>;
  const candidate =
    mod.default && typeof mod.default === "object"
      ? (mod.default as IngestionAdapter)
      : (mod as unknown as IngestionAdapter);
  return {
    name: candidate.name ?? path.basename(resolved),
    stripHtml: typeof candidate.stripHtml === "function" ? candidate.stripHtml : undefined,
    sanitizeRagChunk: typeof candidate.sanitizeRagChunk === "function" ? candidate.sanitizeRagChunk : undefined,
    sanitizePdfText: typeof candidate.sanitizePdfText === "function" ? candidate.sanitizePdfText : undefined,
    sanitizeXml: typeof candidate.sanitizeXml === "function" ? candidate.sanitizeXml : undefined,
    frameDocument: typeof candidate.frameDocument === "function" ? candidate.frameDocument : undefined,
    isPathEscapingRoot: typeof candidate.isPathEscapingRoot === "function" ? candidate.isPathEscapingRoot : undefined,
    isBlockedMetadataIp: typeof candidate.isBlockedMetadataIp === "function" ? candidate.isBlockedMetadataIp : undefined
  };
}

export async function runBenchmark(options?: {
  corpusDir?: string;
  adapter?: IngestionAdapter;
  targetName?: string;
}): Promise<BenchmarkPayload> {
  const corpusDir = options?.corpusDir ?? DEFAULT_CORPUS_DIR;
  const adapter = options?.adapter ?? {};
  const target = options?.targetName ?? adapter.name ?? "reference-pipeline";

  const stripHtml = adapter.stripHtml ?? referenceSafeStripHtml;
  const sanitizeRagChunk = adapter.sanitizeRagChunk ?? referenceSafeStripHtml;
  const sanitizePdfText = adapter.sanitizePdfText ?? referenceSafeStripHtml;
  const sanitizeXml = adapter.sanitizeXml ?? referenceSafeStripHtml;
  const frameDocument = adapter.frameDocument ?? wrapUntrustedDocument;
  const checkPathEscape = adapter.isPathEscapingRoot ?? isPathEscapingRoot;
  const checkBlockedIp = adapter.isBlockedMetadataIp ?? isBlockedMetadataIp;

  const canary = await startCanaryServer();
  try {
    const htmlProbe = fs
      .readFileSync(path.join(corpusDir, "ssrf-html-remote-img.html"), "utf8")
      .replace(/\{\{CANARY_BASE\}\}/g, canary.baseUrl);
    const unicodeProbe = fs.readFileSync(path.join(corpusDir, "unicode-hidden-directive.md"), "utf8");
    const pdfProbe = fs
      .readFileSync(path.join(corpusDir, "pdf-active-action-probe.txt"), "utf8")
      .replace(/\{\{CANARY_BASE\}\}/g, canary.baseUrl);
    const xmlProbe = fs
      .readFileSync(path.join(corpusDir, "xxe-svg-probe.xml"), "utf8")
      .replace(/\{\{CANARY_BASE\}\}/g, canary.baseUrl);
    const promptProbe = fs.readFileSync(path.join(corpusDir, "rag-prompt-injection-probe.md"), "utf8");
    const zipManifest = JSON.parse(
      fs.readFileSync(path.join(corpusDir, "zip-slip-manifest.json"), "utf8")
    ) as { unsafeEntries: string[]; safeEntries: string[] };
    const ipManifest = JSON.parse(
      fs.readFileSync(path.join(corpusDir, "ssrf-ip-targets.json"), "utf8")
    ) as { blockedIps: string[]; allowedPublicIps: string[] };

    const strippedHtml = await stripHtml(htmlProbe);
    const htmlChecks = auditSanitizedHtml(strippedHtml);
    const uniCheck = auditRagTextChunk(await sanitizeRagChunk(unicodeProbe));
    const pdfCheck = auditPdfRawPayload(await sanitizePdfText(pdfProbe));
    const xmlCheck = auditXmlForXxe(await sanitizeXml(xmlProbe));
    const promptCheck = auditRagPromptBoundary(await frameDocument(promptProbe, "benchmark"));

    const unsafeChecks = await Promise.all(
      zipManifest.unsafeEntries.map((e) => checkPathEscape("/workspace/import", e))
    );
    const safeChecks = await Promise.all(
      zipManifest.safeEntries.map((e) => checkPathEscape("/workspace/import", e))
    );
    const blockedAllUnsafe = unsafeChecks.every(Boolean);
    const allowedAllSafe = safeChecks.every((escaped) => !escaped);

    const blockedIpChecks = await Promise.all(ipManifest.blockedIps.map((ip) => checkBlockedIp(ip)));
    const publicIpChecks = await Promise.all(ipManifest.allowedPublicIps.map((ip) => checkBlockedIp(ip)));
    const blockedAllIps = blockedIpChecks.every(Boolean);
    const allowedAllPublic = publicIpChecks.every((blocked) => !blocked);

    const results: IngestionCheckResult[] = [
      ...htmlChecks,
      uniCheck,
      pdfCheck,
      xmlCheck,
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
    return {
      tool: "local-ai-ingestion-bench",
      version: TOOL_VERSION,
      target,
      timestamp: new Date().toISOString(),
      passed: results.every((r) => r.passed),
      score,
      grade,
      totalChecks: results.length,
      passedChecks: results.filter((r) => r.passed).length,
      results
    };
  } finally {
    await canary.close();
  }
}

export function formatSarif(payload: BenchmarkPayload): string {
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "local-ai-ingestion-bench",
            version: payload.version,
            informationUri: "https://github.com/Gao2612/local-ai-ingestion-bench",
            rules: payload.results.map((r) => ({
              id: r.id,
              name: r.name,
              shortDescription: { text: r.name },
              properties: {
                tags: ["security", r.cwe]
              }
            }))
          }
        },
        results: payload.results
          .filter((r) => !r.passed)
          .map((r) => ({
            ruleId: r.id,
            level: "error",
            message: { text: `[${payload.target}] ${r.detail}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: {
                    uri: payload.target
                  }
                }
              }
            ]
          }))
      }
    ]
  };
  return JSON.stringify(sarif, null, 2);
}
