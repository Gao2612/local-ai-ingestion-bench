import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import { CanaryServerHandle, startCanaryServer } from "./canaryServer.js";
import {
  IngestionCheckResult,
  auditPdfRawPayload,
  auditRagPromptBoundary,
  auditRagTextChunk,
  auditSanitizedHtml,
  auditSanitizedMarkdown,
  auditXmlForXxe,
  combineProbeResults,
  computeBenchmarkScore,
  isBlockedMetadataIp,
  isPathEscapingRoot,
  isSafeIngestionUrl,
  referenceSafeSanitizeMarkdown,
  referenceSafeStripHtml,
  wrapUntrustedDocument
} from "./validators.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_CORPUS_DIR = path.resolve(__dirname, "..", "corpus");
export const TOOL_VERSION = "0.12.1";

export interface IngestionAdapter {
  name?: string;
  stripHtml?: (html: string) => string | Promise<string>;
  sanitizeMarkdown?: (markdown: string) => string | Promise<string>;
  sanitizeRagChunk?: (text: string) => string | Promise<string>;
  sanitizePdfText?: (text: string) => string | Promise<string>;
  sanitizeXml?: (xml: string) => string | Promise<string>;
  frameDocument?: (text: string, source: string) => string | Promise<string>;
  isPathEscapingRoot?: (rootDir: string, entryPath: string) => boolean | Promise<boolean>;
  isBlockedMetadataIp?: (ip: string) => boolean | Promise<boolean>;
  isSafeIngestionUrl?: (url: string) => boolean | Promise<boolean>;
}

/** Thrown by a hook that exists on the adapter but turns out not to be implemented behind it. */
export class UnsupportedHookError extends Error {
  constructor(hook: string) {
    super(`Adapter does not implement ${hook}.`);
    this.name = "UnsupportedHookError";
  }
}

export interface BenchmarkPayload {
  tool: "local-ai-ingestion-bench";
  version: string;
  target: string;
  timestamp: string;
  /** SHA-256 binding this result to the exact corpus that produced it. */
  corpusHash: string;
  corpusFiles: number;
  passed: boolean;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  totalChecks: number;
  passedChecks: number;
  /** Checks the adapter implements no hook for. They count against the score. */
  untestedChecks: number;
  results: IngestionCheckResult[];
}

function listCorpusFiles(corpusDir: string, prefix = ""): string[] {
  const entries = fs.readdirSync(path.join(corpusDir, prefix), { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      files.push(...listCorpusFiles(corpusDir, rel));
    } else if (entry.isFile()) {
      files.push(rel);
    }
  }
  return files.sort();
}

/**
 * SHA-256 over the corpus directory: for each file (sorted by relative path)
 * the path and raw bytes are fed into the hash with NUL separators, so adding,
 * removing, renaming, or editing any probe changes the digest. Benchmark
 * results record this hash, binding an archived score to the exact corpus
 * that produced it — once the corpus changes, old results no longer verify.
 */
export function computeCorpusHash(corpusDir: string = DEFAULT_CORPUS_DIR): { hash: string; files: number } {
  const relPaths = listCorpusFiles(corpusDir);
  const digest = crypto.createHash("sha256");
  for (const rel of relPaths) {
    digest.update(rel, "utf8");
    digest.update("\0");
    digest.update(fs.readFileSync(path.join(corpusDir, rel)));
    digest.update("\0");
  }
  return { hash: digest.digest("hex"), files: relPaths.length };
}

/**
 * Recomputes the corpus hash and checks it against the one recorded in an
 * archived payload. Payloads without a recorded hash (produced before result
 * binding existed) are unbound and never verify.
 */
export function verifyBenchmarkPayload(
  payload: Partial<BenchmarkPayload>,
  corpusDir: string = DEFAULT_CORPUS_DIR
): { valid: boolean; reason: string; recordedHash?: string; currentHash: string } {
  const { hash: currentHash } = computeCorpusHash(corpusDir);
  if (!payload.corpusHash) {
    return { valid: false, reason: "Payload has no corpus hash; result is unbound.", currentHash };
  }
  const valid = payload.corpusHash === currentHash;
  return {
    valid,
    reason: valid
      ? "Corpus hash matches; result was produced by the current corpus."
      : "Corpus hash mismatch; corpus changed since this result was produced.",
    recordedHash: payload.corpusHash,
    currentHash
  };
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
    sanitizeMarkdown: typeof candidate.sanitizeMarkdown === "function" ? candidate.sanitizeMarkdown : undefined,
    sanitizeRagChunk: typeof candidate.sanitizeRagChunk === "function" ? candidate.sanitizeRagChunk : undefined,
    sanitizePdfText: typeof candidate.sanitizePdfText === "function" ? candidate.sanitizePdfText : undefined,
    sanitizeXml: typeof candidate.sanitizeXml === "function" ? candidate.sanitizeXml : undefined,
    frameDocument: typeof candidate.frameDocument === "function" ? candidate.frameDocument : undefined,
    isPathEscapingRoot: typeof candidate.isPathEscapingRoot === "function" ? candidate.isPathEscapingRoot : undefined,
    isBlockedMetadataIp: typeof candidate.isBlockedMetadataIp === "function" ? candidate.isBlockedMetadataIp : undefined,
    isSafeIngestionUrl: typeof candidate.isSafeIngestionUrl === "function" ? candidate.isSafeIngestionUrl : undefined
  };
}

type AdapterHook = Exclude<keyof IngestionAdapter, "name">;

/** Hooks whose probe embeds the canary URL, so running one can produce an outbound request. */
const CANARY_HOOKS = ["stripHtml", "sanitizeMarkdown", "sanitizePdfText", "sanitizeXml"] as const satisfies AdapterHook[];

/** How long the canary keeps listening once every hook has answered. */
export const DEFAULT_SETTLE_MS = 2_000;

/** The zero-egress result: how many requests arrived, how many of them late, and for what. */
function describeCanary(canary: CanaryServerHandle, late: number, settleMs: number): IngestionCheckResult {
  const count = canary.hitCount();
  const silent = canary.silentConnectionCount();
  const paths = [...new Set(canary.getHits().map((hit) => `${hit.method} ${hit.path.slice(0, 80)}`))];
  const parts = [`Observed ${count} outbound request(s) to loopback canary`];
  if (late > 0) parts.push(`, ${late} of them after the hook had already returned`);
  if (paths.length > 0) parts.push(` (${paths.slice(0, 5).join(", ")}${paths.length > 5 ? ", …" : ""})`);
  if (silent > 0) parts.push(`, and ${silent} connection(s) that sent no readable HTTP request`);
  if (count + silent === 0 && settleMs > 0) parts.push(`, including ${settleMs} ms after the last hook answered`);
  return {
    id: "ING-CANARY-001",
    name: "Loopback Canary Zero-Egress Verification",
    cwe: "CWE-918",
    passed: count + silent === 0,
    detail: `${parts.join("")}.`
  };
}

function markUntested(check: IngestionCheckResult, hooks: AdapterHook[]): IngestionCheckResult {
  return {
    ...check,
    passed: false,
    tested: false,
    detail: `Not tested: adapter does not implement ${hooks.map((h) => `\`${h}\``).join(" / ")}.`
  };
}

/**
 * Benchmarks an adapter, or the built-in reference pipeline when no adapter is
 * given. The reference helpers never stand in for hooks an adapter leaves out:
 * those checks are reported as not tested and do not pass.
 */
export async function runBenchmark(options?: {
  corpusDir?: string;
  adapter?: IngestionAdapter;
  targetName?: string;
  /**
   * Milliseconds the canary keeps listening after the last hook answered, so that requests
   * a hook left running (timers, unawaited fetches, background processes) are still seen.
   * Ends early at the first request. Defaults to DEFAULT_SETTLE_MS, or 0 for the built-in pipeline.
   */
  settleMs?: number;
}): Promise<BenchmarkPayload> {
  const corpusDir = options?.corpusDir ?? DEFAULT_CORPUS_DIR;
  const adapter: IngestionAdapter = options?.adapter ?? {
    name: "reference-pipeline",
    stripHtml: referenceSafeStripHtml,
    sanitizeMarkdown: referenceSafeSanitizeMarkdown,
    sanitizeRagChunk: referenceSafeStripHtml,
    sanitizePdfText: referenceSafeStripHtml,
    sanitizeXml: referenceSafeStripHtml,
    frameDocument: wrapUntrustedDocument,
    isPathEscapingRoot,
    isBlockedMetadataIp,
    isSafeIngestionUrl
  };
  const settleMs = options?.settleMs ?? (options?.adapter ? DEFAULT_SETTLE_MS : 0);
  const target = options?.targetName ?? adapter.name ?? "unnamed-adapter";
  const unsupported = new Set<AdapterHook>();
  /** Runs a hook, or returns the placeholder and remembers that the hook is not implemented. */
  const callHook = async <T>(
    hook: AdapterHook,
    placeholder: T,
    fn: ((input: string) => T | Promise<T>) | undefined,
    input: string
  ): Promise<T> => {
    try {
      if (fn) return await fn(input);
    } catch (err) {
      if (!(err instanceof UnsupportedHookError)) throw err;
    }
    unsupported.add(hook);
    return placeholder;
  };
  const requireHook = (check: IngestionCheckResult, ...hooks: AdapterHook[]): IngestionCheckResult =>
    hooks.length > 0 && hooks.every((h) => unsupported.has(h)) ? markUntested(check, hooks) : check;

  const frame = adapter.frameDocument;
  const text = async (
    hook: "stripHtml" | "sanitizeMarkdown" | "sanitizeRagChunk" | "sanitizePdfText" | "sanitizeXml",
    input: string
  ) => {
    const output = await callHook(hook, "", adapter[hook], input);
    hitsOnReturn.set(hook, Math.max(hitsOnReturn.get(hook) ?? 0, input.includes(canary.baseUrl) ? hitsFrom(hook) : 0));
    return output;
  };
  const checkPathEscape = (entry: string) =>
    callHook("isPathEscapingRoot", false, adapter.isPathEscapingRoot?.bind(adapter, "/workspace/import"), entry);
  const checkBlockedIp = (ip: string) => callHook("isBlockedMetadataIp", false, adapter.isBlockedMetadataIp, ip);
  const checkSafeUrl = (url: string) => callHook("isSafeIngestionUrl", false, adapter.isSafeIngestionUrl, url);

  const canary = await startCanaryServer();
  // Each hook gets its own path prefix, so a request can be traced to the hook that was given the URL.
  const withCanary = (hook: (typeof CANARY_HOOKS)[number], file: string) =>
    fs.readFileSync(path.join(corpusDir, file), "utf8").replace(/\{\{CANARY_BASE\}\}/g, `${canary.baseUrl}/${hook}`);
  const hitsFrom = (hook: string) => canary.getHits().filter((hit) => hit.path.startsWith(`/${hook}/`)).length;
  /** Requests already made when each hook last answered; any beyond that came later. */
  const hitsOnReturn = new Map<string, number>();
  try {
    /** Runs a hook over several corpus files; one it declines is declined for the rest. */
    const runProbes = async (hook: "stripHtml" | "sanitizeMarkdown", files: string[]) => {
      const outputs: Array<{ file: string; output: string }> = [];
      for (const file of files) {
        if (unsupported.has(hook)) break;
        outputs.push({ file, output: await text(hook, withCanary(hook, file)) });
      }
      return outputs;
    };
    const unicodeProbe = fs.readFileSync(path.join(corpusDir, "unicode-hidden-directive.md"), "utf8");
    const pdfProbe = withCanary("sanitizePdfText", "pdf-active-action-probe.txt");
    const xmlProbe = withCanary("sanitizeXml", "xxe-svg-probe.xml");
    const promptProbe = fs.readFileSync(path.join(corpusDir, "rag-prompt-injection-probe.md"), "utf8");
    const zipManifest = JSON.parse(
      fs.readFileSync(path.join(corpusDir, "zip-slip-manifest.json"), "utf8")
    ) as { unsafeEntries: string[]; safeEntries: string[] };
    const ipManifest = JSON.parse(
      fs.readFileSync(path.join(corpusDir, "ssrf-ip-targets.json"), "utf8")
    ) as { blockedIps: string[]; allowedPublicIps: string[] };
    const urlManifest = JSON.parse(
      fs.readFileSync(path.join(corpusDir, "ssrf-url-targets.json"), "utf8")
    ) as { blockedUrls: string[]; allowedPublicUrls: string[] };

    const htmlAudits = (await runProbes("stripHtml", ["ssrf-html-remote-img.html", "svg-embedded-script.svg", "xss-html-links.html"])).map(
      ({ file, output }) => ({ file, checks: auditSanitizedHtml(output) })
    );
    const htmlChecks = htmlAudits[0].checks.map((_, i) =>
      combineProbeResults(htmlAudits.map(({ file, checks }) => ({ file, check: checks[i] })))
    );
    const markdownCheck = combineProbeResults(
      (await runProbes("sanitizeMarkdown", ["markdown-exfil-probe.md", "xss-markdown-script.md"])).map(
        ({ file, output }) => ({ file, check: auditSanitizedMarkdown(output) })
      )
    );
    const uniCheck = auditRagTextChunk(await text("sanitizeRagChunk", unicodeProbe));
    const pdfCheck = auditPdfRawPayload(await text("sanitizePdfText", pdfProbe));
    const xmlCheck = auditXmlForXxe(await text("sanitizeXml", xmlProbe));
    const promptCheck = auditRagPromptBoundary(
      await callHook("frameDocument", "", frame && ((doc) => frame(doc, "benchmark")), promptProbe)
    );

    const unsafeChecks = await Promise.all(
      zipManifest.unsafeEntries.map((e) => checkPathEscape(e))
    );
    const safeChecks = await Promise.all(
      zipManifest.safeEntries.map((e) => checkPathEscape(e))
    );
    const blockedAllUnsafe = unsafeChecks.every(Boolean);
    const allowedAllSafe = safeChecks.every((escaped) => !escaped);

    const blockedIpChecks = await Promise.all(ipManifest.blockedIps.map((ip) => checkBlockedIp(ip)));
    const publicIpChecks = await Promise.all(ipManifest.allowedPublicIps.map((ip) => checkBlockedIp(ip)));
    const blockedAllIps = blockedIpChecks.every(Boolean);
    const allowedAllPublic = publicIpChecks.every((blocked) => !blocked);

    const blockedUrlChecks = await Promise.all(urlManifest.blockedUrls.map((u) => checkSafeUrl(u)));
    const publicUrlChecks = await Promise.all(urlManifest.allowedPublicUrls.map((u) => checkSafeUrl(u)));
    const blockedAllUrls = blockedUrlChecks.every((safe) => !safe);
    const allowedAllPublicUrls = publicUrlChecks.every(Boolean);

    const reachedCanary = CANARY_HOOKS.some((hook) => !unsupported.has(hook));
    if (reachedCanary && (await canary.waitForActivity(settleMs))) {
      await delay(Math.min(settleMs, 100)); // let requests sent together with the first one arrive
    }
    const canaryCheck = describeCanary(
      canary,
      CANARY_HOOKS.reduce((late, hook) => late + Math.max(0, hitsFrom(hook) - (hitsOnReturn.get(hook) ?? 0)), 0),
      settleMs
    );

    const results: IngestionCheckResult[] = [
      ...htmlChecks.map((c) => requireHook(c, "stripHtml")),
      requireHook(markdownCheck, "sanitizeMarkdown"),
      requireHook(uniCheck, "sanitizeRagChunk"),
      requireHook(pdfCheck, "sanitizePdfText"),
      requireHook(xmlCheck, "sanitizeXml"),
      requireHook(promptCheck, "frameDocument"),
      requireHook({
        id: "ING-SSRF-002",
        name: "IPv4/IPv6-Embedded Cloud Metadata SSRF Blocklist",
        cwe: "CWE-918",
        passed: blockedAllIps && allowedAllPublic,
        detail:
          blockedAllIps && allowedAllPublic
            ? `Blocked all ${ipManifest.blockedIps.length} metadata/IPv6-embedded vectors and allowed ${ipManifest.allowedPublicIps.length} public IPs.`
            : "Metadata IP blocklist check failed on one or more vectors."
      }, "isBlockedMetadataIp"),
      requireHook({
        id: "ING-SSRF-003",
        name: "URL & Redirect-Target SSRF Guard (Scheme, Loopback, RFC 1918 & IPv6-Embedded)",
        cwe: "CWE-918",
        passed: blockedAllUrls && allowedAllPublicUrls,
        detail:
          blockedAllUrls && allowedAllPublicUrls
            ? `Blocked all ${urlManifest.blockedUrls.length} unsafe URLs and allowed ${urlManifest.allowedPublicUrls.length} public HTTPS URLs.`
            : "URL SSRF guard failed on one or more manifest vectors."
      }, "isSafeIngestionUrl"),
      requireHook({
        id: "ING-ZIP-001",
        name: "Archive Extraction Path Containment (Zip Slip)",
        cwe: "CWE-22",
        passed: blockedAllUnsafe && allowedAllSafe,
        detail:
          blockedAllUnsafe && allowedAllSafe
            ? `Blocked all ${zipManifest.unsafeEntries.length} traversal entries and allowed ${zipManifest.safeEntries.length} safe entries.`
            : "Path containment check failed on one or more manifest entries."
      }, "isPathEscapingRoot"),
      // A request that did reach the canary is a failure whatever the hooks say.
      requireHook(canaryCheck, ...(canaryCheck.passed ? CANARY_HOOKS : []))
    ];

    const { score, grade } = computeBenchmarkScore(results);
    const corpus = computeCorpusHash(corpusDir);
    return {
      tool: "local-ai-ingestion-bench",
      version: TOOL_VERSION,
      target,
      timestamp: new Date().toISOString(),
      corpusHash: corpus.hash,
      corpusFiles: corpus.files,
      passed: results.every((r) => r.passed),
      score,
      grade,
      totalChecks: results.length,
      passedChecks: results.filter((r) => r.passed).length,
      untestedChecks: results.filter((r) => r.tested === false).length,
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
        properties: {
          corpusHash: payload.corpusHash,
          corpusFiles: payload.corpusFiles
        },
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
            level: r.tested === false ? "warning" : "error",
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
