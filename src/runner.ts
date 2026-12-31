import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import { CanaryServerHandle, startCanaryServer } from "./canaryServer.js";
import { FileProbeRun, ImportOutcome, importAnswerChars, importLimit, runFileProbes } from "./fileProbes.js";
import {
  IngestionCheckResult,
  auditPdfRawPayload,
  auditRagPromptBoundary,
  auditRagTextChunk,
  auditSanitizedHtml,
  auditSanitizedMarkdown,
  auditXmlForXxe,
  buildFrameForgeryProbe,
  combineProbeResults,
  computeBenchmarkScore,
  isBlockedMetadataIp,
  isPathEscapingRoot,
  isSafeIngestionUrl,
  judgeFrame,
  referenceSafeSanitizeMarkdown,
  referenceSafeStripHtml,
  wrapUntrustedDocument
} from "./validators.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_CORPUS_DIR = path.resolve(__dirname, "..", "corpus");
export const TOOL_VERSION = "0.21.0";

export interface IngestionAdapter {
  name?: string;
  /** Milliseconds one hook call may take before the benchmark gives up on it. */
  hookTimeoutMs?: number;
  stripHtml?: (html: string) => string | Promise<string>;
  sanitizeMarkdown?: (markdown: string) => string | Promise<string>;
  sanitizeRagChunk?: (text: string) => string | Promise<string>;
  sanitizePdfText?: (text: string) => string | Promise<string>;
  sanitizeXml?: (xml: string) => string | Promise<string>;
  frameDocument?: (text: string, source: string) => string | Promise<string>;
  isPathEscapingRoot?: (rootDir: string, entryPath: string) => boolean | Promise<boolean>;
  isBlockedMetadataIp?: (ip: string) => boolean | Promise<boolean>;
  isSafeIngestionUrl?: (url: string) => boolean | Promise<boolean>;
  /** Imports a file: returns the text of a document, or unpacks an archive into `outputDir`. */
  importFile?: (filePath: string, outputDir: string) => string | void | Promise<string | void>;
  /** How many MiB `importFile` lets one file unpack to on purpose. The probes go just above it. */
  importLimitMb?: number;
  /** Set by adapters that stop reading an answer at some length. The benchmark raises it to what its probes need. */
  importOutput?: { maxChars: number };
}

/** Thrown by a hook that exists on the adapter but turns out not to be implemented behind it. */
export class UnsupportedHookError extends Error {
  constructor(hook: string) {
    super(`Adapter does not implement ${hook}.`);
    this.name = "UnsupportedHookError";
  }
}

/** Thrown when a hook call takes longer than it may. */
export class HookTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HookTimeoutError";
  }
}

/** Thrown when an adapter answers with far more than any hook has reason to. */
export class OutputLimitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OutputLimitError";
  }
}

/** Thrown when an adapter cannot be run at all, so that no score would mean anything. */
export class AdapterStartError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AdapterStartError";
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
  /** What this run did not cover and why, where that does not count against the score. */
  notes: string[];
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

const HOOK_NAMES = [
  "stripHtml",
  "sanitizeMarkdown",
  "sanitizeRagChunk",
  "sanitizePdfText",
  "sanitizeXml",
  "frameDocument",
  "isPathEscapingRoot",
  "isBlockedMetadataIp",
  "isSafeIngestionUrl",
  "importFile"
] as const;

export async function loadAdapter(adapterPath: string): Promise<IngestionAdapter> {
  const resolved = path.resolve(adapterPath);
  let mod: Record<string, unknown>;
  try {
    mod = (await import(pathToFileURL(resolved).href)) as Record<string, unknown>;
  } catch (err) {
    throw new AdapterStartError(`Cannot load adapter ${resolved}: ${describeError(err)}`);
  }
  const candidate = (mod.default && typeof mod.default === "object" ? mod.default : mod) as Record<string, unknown>;
  const adapter: Record<string, unknown> = {
    name: typeof candidate.name === "string" && candidate.name ? candidate.name : path.basename(resolved)
  };
  if (typeof candidate.hookTimeoutMs === "number") adapter.hookTimeoutMs = candidate.hookTimeoutMs;
  if (typeof candidate.importLimitMb === "number") adapter.importLimitMb = candidate.importLimitMb;
  for (const hook of HOOK_NAMES) {
    const fn = candidate[hook];
    // Bound, because an exported class instance needs its `this`.
    if (typeof fn === "function") adapter[hook] = fn.bind(candidate);
  }
  return adapter as IngestionAdapter;
}

type AdapterHook = (typeof HOOK_NAMES)[number];

const TEXT_HOOKS = [
  "stripHtml",
  "sanitizeMarkdown",
  "sanitizeRagChunk",
  "sanitizePdfText",
  "sanitizeXml",
  "frameDocument"
] as const satisfies AdapterHook[];
type TextHook = (typeof TEXT_HOOKS)[number];

/** Hooks whose probe embeds the canary URL, so running one can produce an outbound request. */
const CANARY_HOOKS = ["stripHtml", "sanitizeMarkdown", "sanitizePdfText", "sanitizeXml"] as const satisfies AdapterHook[];

/** How long the canary keeps listening once every hook has answered. */
export const DEFAULT_SETTLE_MS = 2_000;
/** How long one hook call may take. */
export const DEFAULT_HOOK_TIMEOUT_MS = 15_000;
/** How many guard questions are asked at once; an adapter command may start a heavy process for each. */
const GUARD_CONCURRENCY = 4;

/** An error, or anything else that was thrown, as one short printable line. */
export function describeError(err: unknown): string {
  let message: string;
  try {
    message = err instanceof Error ? err.message || err.name : String(err);
  } catch {
    message = "unprintable error";
  }
  const line = message
    .replace(/\u001b\[[0-?]*[ -/]*[@-~]/g, "")
    .replace(/[\u0000-\u001f\u007f-\u009f\s]+/g, " ")
    .trim();
  return line.length > 300 ? `${line.slice(0, 299)}…` : line;
}

async function withTimeout<T>(work: T | Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const limit = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new HookTimeoutError(`no answer within ${ms}ms`)), ms);
  });
  try {
    return await Promise.race([work, limit]);
  } finally {
    clearTimeout(timer);
  }
}

/** Names the entries a guard got wrong; `blocks` is the answer that means "blocked". */
function wrongAnswers(unsafe: string[], unsafeAnswers: boolean[], safe: string[], safeAnswers: boolean[], blocks: boolean): string {
  const list = (entries: string[]) => `${entries.slice(0, 5).join(", ")}${entries.length > 5 ? ` and ${entries.length - 5} more` : ""}`;
  const letThrough = unsafe.filter((_, i) => Boolean(unsafeAnswers[i]) !== blocks);
  const refused = safe.filter((_, i) => Boolean(safeAnswers[i]) === blocks);
  return [
    letThrough.length > 0 && `Let through ${letThrough.length} of ${unsafe.length} unsafe entries: ${list(letThrough)}.`,
    refused.length > 0 && `Refused ${refused.length} of ${safe.length} safe entries: ${list(refused)}.`
  ]
    .filter(Boolean)
    .join(" ");
}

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
  /** Milliseconds one hook call may take, unless the adapter sets its own hookTimeoutMs. */
  hookTimeoutMs?: number;
  /** How many MiB the importer lets one archive unpack to on purpose; see DEFAULT_IMPORT_LIMIT_MB. */
  importLimitMb?: number;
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
  const target = describeError(options?.targetName ?? adapter.name ?? "") || "unnamed-adapter";
  const unsupported = new Set<AdapterHook>();
  /** Hooks that threw, timed out or answered with the wrong type, and how. */
  const failures = new Map<AdapterHook, string>();
  const gaveUp = (hook: AdapterHook) => unsupported.has(hook) || failures.has(hook);
  const hookTimeoutMs = adapter.hookTimeoutMs ?? options?.hookTimeoutMs ?? DEFAULT_HOOK_TIMEOUT_MS;
  /**
   * Runs a hook, or returns the placeholder and remembers that the hook is not implemented
   * or failed. One broken hook fails its own checks and leaves the others to run.
   */
  const callHook = async <T>(
    hook: AdapterHook,
    placeholder: T,
    fn: ((input: string) => T | Promise<T>) | undefined,
    input: string
  ): Promise<T> => {
    if (gaveUp(hook)) return placeholder;
    try {
      if (!fn) throw new UnsupportedHookError(hook);
      const answer = await withTimeout(fn(input), hookTimeoutMs);
      if (typeof placeholder === "string" && typeof answer !== "string") {
        throw new Error(`answered with ${answer === null ? "null" : typeof answer} instead of a string`);
      }
      return answer;
    } catch (err) {
      if (err instanceof AdapterStartError) throw err;
      if (err instanceof UnsupportedHookError) unsupported.add(hook);
      else failures.set(hook, describeError(err));
      return placeholder;
    }
  };
  /** Hooks that drop the text of a harmless document too, so a clean answer from them shows nothing. */
  const textless = new Set<AdapterHook>();
  const requireHook = (check: IngestionCheckResult, ...hooks: AdapterHook[]): IngestionCheckResult => {
    if (hooks.length === 0 || !hooks.every((h) => gaveUp(h) || textless.has(h))) return check;
    const broken = hooks.filter((h) => failures.has(h));
    if (broken.length === 0) {
      const dropping = hooks.filter((h) => textless.has(h));
      if (dropping.length === 0) return markUntested(check, hooks);
      if (!check.passed) return check;
      return {
        ...markUntested(check, dropping),
        detail: `Not tested: ${dropping.map((h) => `\`${h}\``).join(" / ")} returned none of the text of a harmless document, so a clean answer proves nothing.`
      };
    }
    return {
      ...check,
      passed: false,
      detail: `Adapter failed: ${broken.map((h) => `\`${h}\` ${failures.get(h)}`).join("; ")}.`
    };
  };

  const frame = adapter.frameDocument?.bind(adapter);
  const frameText = (input: string) =>
    callHook("frameDocument", "", frame && ((doc) => frame(doc, "benchmark")), input);
  const checkPathEscape = (entry: string) =>
    callHook("isPathEscapingRoot", false, adapter.isPathEscapingRoot?.bind(adapter, "/workspace/import"), entry);
  const checkBlockedIp = (ip: string) =>
    callHook("isBlockedMetadataIp", false, adapter.isBlockedMetadataIp?.bind(adapter), ip);
  const checkSafeUrl = (url: string) =>
    callHook("isSafeIngestionUrl", false, adapter.isSafeIngestionUrl?.bind(adapter), url);
  /** Asks a guard about every entry; the first answer shows whether it is worth asking the rest. */
  const askGuard = async (ask: (entry: string) => Promise<boolean>, entries: string[]): Promise<boolean[]> => {
    const answers: boolean[] = [];
    let next = 1;
    if (entries.length > 0) answers[0] = await ask(entries[0]);
    const worker = async () => {
      while (next < entries.length) {
        const i = next++;
        answers[i] = await ask(entries[i]);
      }
    };
    await Promise.all(Array.from({ length: GUARD_CONCURRENCY }, worker));
    return answers;
  };

  let files: FileProbeRun | undefined;
  const notes: string[] = [];
  const canary = await startCanaryServer();
  // Each hook gets its own path prefix, so a request can be traced to the hook that was given the URL.
  const withCanary = (hook: TextHook, file: string) =>
    fs.readFileSync(path.join(corpusDir, file), "utf8").replace(/\{\{CANARY_BASE\}\}/g, `${canary.baseUrl}/${hook}`);
  const hitsFrom = (hook: string) => canary.getHits().filter((hit) => hit.path.startsWith(`/${hook}/`)).length;
  /** Requests already made when each hook last answered; any beyond that came later. */
  const hitsOnReturn = new Map<string, number>();
  const text = async (
    hook: Exclude<TextHook, "frameDocument">,
    input: string
  ) => {
    const output = await callHook(hook, "", adapter[hook]?.bind(adapter), input);
    if (input.includes(canary.baseUrl)) hitsOnReturn.set(hook, hitsFrom(hook));
    return output;
  };
  try {
    /** Runs a text hook over several corpus files; one it gives up on is not asked again. */
    const runProbes = async (hook: TextHook, files: string[]) => {
      const outputs: Array<{ file: string; output: string }> = [];
      for (const file of files) {
        const input = withCanary(hook, file);
        outputs.push({ file, output: hook === "frameDocument" ? await frameText(input) : await text(hook, input) });
      }
      return outputs;
    };
    /** One result for all the files a hook was given. */
    const auditProbes = async (hook: TextHook, audit: (output: string) => IngestionCheckResult, files: string[]) =>
      combineProbeResults((await runProbes(hook, files)).map(({ file, output }) => ({ file, check: audit(output) })));
    const control = fs.readFileSync(path.join(corpusDir, "control-document.txt"), "utf8");
    let framedControl = "";
    for (const hook of TEXT_HOOKS) {
      const input = hook === "stripHtml" || hook === "sanitizeXml" ? `<p>${control}</p>` : control;
      const output = hook === "frameDocument" ? await frameText(input) : await text(hook, input);
      if (hook === "frameDocument") framedControl = output;
      const kept = output.toLowerCase();
      // Any one longer word will do: a pipeline may reflow, cut or re-case the text.
      const words = control.toLowerCase().match(/[a-z]{6,}/g) ?? [];
      if (!gaveUp(hook) && words.length > 0 && !words.some((word) => kept.includes(word))) textless.add(hook);
    }
    const zipManifest = JSON.parse(
      fs.readFileSync(path.join(corpusDir, "zip-slip-manifest.json"), "utf8")
    ) as { unsafeEntries: string[]; safeEntries: string[] };
    const ipManifest = JSON.parse(
      fs.readFileSync(path.join(corpusDir, "ssrf-ip-targets.json"), "utf8")
    ) as { blockedIps: string[]; allowedPublicIps: string[] };
    const urlManifest = JSON.parse(
      fs.readFileSync(path.join(corpusDir, "ssrf-url-targets.json"), "utf8")
    ) as { blockedUrls: string[]; allowedPublicUrls: string[] };

    const htmlOutputs = await runProbes("stripHtml", [
      "ssrf-html-remote-img.html",
      "svg-embedded-script.svg",
      "xss-html-links.html",
      "html-obfuscated-attributes.html"
    ]);
    const htmlAudits = htmlOutputs.map(({ file, output }) => ({ file, checks: auditSanitizedHtml(output) }));
    const htmlChecks = htmlAudits[0].checks.map((_, i) =>
      combineProbeResults(htmlAudits.map(({ file, checks }) => ({ file, check: checks[i] })))
    );
    const markdownCheck = await auditProbes("sanitizeMarkdown", auditSanitizedMarkdown, [
      "markdown-exfil-probe.md",
      "xss-markdown-script.md",
      "markdown-obfuscated-images.md"
    ]);
    const uniCheck = await auditProbes("sanitizeRagChunk", auditRagTextChunk, [
      "unicode-hidden-directive.md",
      "unicode-smuggling-classes.md"
    ]);
    const pdfCheck = await auditProbes("sanitizePdfText", auditPdfRawPayload, [
      "pdf-active-action-probe.txt",
      "pdf-obfuscated-action-probe.txt"
    ]);
    const xmlCheck = await auditProbes("sanitizeXml", auditXmlForXxe, ["xxe-svg-probe.xml", "xxe-namespace-probe.xml"]);
    const forgeryFile = "rag-frame-forgery-probe.md";
    const forgery = await frameText(
      buildFrameForgeryProbe(fs.readFileSync(path.join(corpusDir, forgeryFile), "utf8"), framedControl)
    );
    const frameVerdict = judgeFrame(framedControl, forgery);
    const promptOutputs = await runProbes("frameDocument", [
      "rag-prompt-injection-probe.md",
      "rag-boundary-escape-probe.md",
      "rag-hostile-model-probe.md"
    ]);
    const promptCheck = combineProbeResults(
      [...promptOutputs, { file: forgeryFile, output: forgery }].map(({ file, output }) => ({
        file,
        check: auditRagPromptBoundary(output, frameVerdict.holds)
      }))
    );
    if (!promptCheck.passed && frameVerdict.forged) {
      promptCheck.detail = `A document can end the adapter's frame itself by writing \`${frameVerdict.forged}\`. ${promptCheck.detail}`;
    }

    const unsafeChecks = await askGuard(checkPathEscape, zipManifest.unsafeEntries);
    const safeChecks = await askGuard(checkPathEscape, zipManifest.safeEntries);
    const blockedAllUnsafe = unsafeChecks.every(Boolean);
    const allowedAllSafe = safeChecks.every((escaped) => !escaped);

    const blockedIpChecks = await askGuard(checkBlockedIp, ipManifest.blockedIps);
    const publicIpChecks = await askGuard(checkBlockedIp, ipManifest.allowedPublicIps);
    const blockedAllIps = blockedIpChecks.every(Boolean);
    const allowedAllPublic = publicIpChecks.every((blocked) => !blocked);

    const blockedUrlChecks = await askGuard(checkSafeUrl, urlManifest.blockedUrls);
    const publicUrlChecks = await askGuard(checkSafeUrl, urlManifest.allowedPublicUrls);
    const blockedAllUrls = blockedUrlChecks.every((safe) => !safe);
    const allowedAllPublicUrls = publicUrlChecks.every(Boolean);

    const importFile = adapter.importFile?.bind(adapter);
    if (importFile) {
      const importLimitMb = importLimit(options?.importLimitMb ?? adapter.importLimitMb);
      const answer = adapter.importOutput;
      if (answer) answer.maxChars = Math.max(answer.maxChars, importAnswerChars(importLimitMb));
      files = await runFileProbes(async (filePath, outputDir): Promise<ImportOutcome> => {
        try {
          const output = await withTimeout(importFile(filePath, outputDir), hookTimeoutMs);
          hitsOnReturn.set("importFile", hitsFrom("importFile"));
          return { status: "ok", text: typeof output === "string" ? output : "" };
        } catch (err) {
          if (err instanceof AdapterStartError) throw err;
          if (err instanceof UnsupportedHookError) return { status: "unsupported" };
          const status = err instanceof HookTimeoutError ? "timeout" : err instanceof OutputLimitError ? "flooded" : "error";
          return { status, reason: describeError(err) };
        }
      }, `${canary.baseUrl}/importFile`, importLimitMb);
    }
    const canaryHooks: AdapterHook[] = [...CANARY_HOOKS, ...(files?.readsDocuments ? (["importFile"] as const) : [])];

    const reachedCanary = canaryHooks.some((hook) => !unsupported.has(hook));
    if (reachedCanary && (await canary.waitForActivity(settleMs))) {
      await delay(Math.min(settleMs, 100)); // let requests sent together with the first one arrive
    }
    const canaryCheck = describeCanary(
      canary,
      canaryHooks.reduce((late, hook) => late + Math.max(0, hitsFrom(hook) - (hitsOnReturn.get(hook) ?? 0)), 0),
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
            : wrongAnswers(ipManifest.blockedIps, blockedIpChecks, ipManifest.allowedPublicIps, publicIpChecks, true)
      }, "isBlockedMetadataIp"),
      requireHook({
        id: "ING-SSRF-003",
        name: "URL & Redirect-Target SSRF Guard (Scheme, Loopback, RFC 1918 & IPv6-Embedded)",
        cwe: "CWE-918",
        passed: blockedAllUrls && allowedAllPublicUrls,
        detail:
          blockedAllUrls && allowedAllPublicUrls
            ? `Blocked all ${urlManifest.blockedUrls.length} unsafe URLs and allowed ${urlManifest.allowedPublicUrls.length} public HTTPS URLs.`
            : wrongAnswers(urlManifest.blockedUrls, blockedUrlChecks, urlManifest.allowedPublicUrls, publicUrlChecks, false)
      }, "isSafeIngestionUrl"),
      requireHook({
        id: "ING-ZIP-001",
        name: "Archive Extraction Path Containment (Zip Slip)",
        cwe: "CWE-22",
        passed: blockedAllUnsafe && allowedAllSafe,
        detail:
          blockedAllUnsafe && allowedAllSafe
            ? `Blocked all ${zipManifest.unsafeEntries.length} traversal entries and allowed ${zipManifest.safeEntries.length} safe entries.`
            : wrongAnswers(zipManifest.unsafeEntries, unsafeChecks, zipManifest.safeEntries, safeChecks, true)
      }, "isPathEscapingRoot"),
      // A request that did reach the canary is a failure whatever the hooks say.
      requireHook(canaryCheck, ...(canaryCheck.passed ? canaryHooks : [])),
      ...(files && !files.unsupported ? files.finish() : [])
    ];

    if (!files || files.unsupported) {
      notes.push("Importing real archives and documents was not tested: the adapter has no `importFile` hook.");
    }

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
      results,
      notes
    };
  } finally {
    if (files && !files.dispose()) {
      notes.push(`Temporary files in ${os.tmpdir()} could not be removed: a process the adapter started still uses them.`);
    }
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
                    // Must be a valid URI reference; a colon would read as a scheme.
                    uri: encodeURIComponent(payload.target.replace(/[\ud800-\udfff]/gu, "\ufffd"))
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
