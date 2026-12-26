import net from "node:net";
import path from "node:path";

export interface IngestionCheckResult {
  id: string;
  name: string;
  cwe: string;
  passed: boolean;
  /** false when the adapter does not implement the hook this check needs; such a check never passes. */
  tested?: boolean;
  detail: string;
}

// Invisible / smuggling-prone Unicode: zero-width and bidi controls, word joiner
// and invisible operators, deprecated format controls, BOM/ZWNBSP, soft hyphen,
// Mongolian vowel separator, variation selectors, combining grapheme joiner,
// Arabic letter mark, and the tag-character block (U+E0000–U+E007F).
const INVISIBLE_UNICODE_RE =
  /[\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFE00-\uFE0F\uFEFF]|\uDB40[\uDC00-\uDC7F]/;

/**
 * Verifies that a target entry path stays strictly inside the allowed extraction root.
 * Returns true if the path attempts to escape (Zip Slip / CWE-22).
 */
export function isPathEscapingRoot(rootDir: string, entryPath: string): boolean {
  // Any Windows drive prefix (absolute "C:\x", drive-relative "C:x", bare "C:"),
  // UNC paths, and rooted paths ("/x" or "\x") are never relative to the root.
  if (/^[a-zA-Z]:/.test(entryPath) || entryPath.startsWith("\\") || entryPath.startsWith("/")) {
    return true;
  }
  const normalizedRoot = path.resolve(rootDir);
  const resolvedTarget = path.resolve(normalizedRoot, entryPath.replace(/\\/g, "/"));
  const rel = path.relative(normalizedRoot, resolvedTarget);
  // rel === "" means the entry resolves to the root itself, not strictly inside it.
  // Only a real ".." segment escapes; a sibling file named "..foo" stays inside.
  return rel === "" || rel === ".." || rel.startsWith("../") || rel.startsWith("..\\") || path.isAbsolute(rel);
}

/**
 * Decodes numeric (decimal/hex) character references and the handful of named
 * entities that matter for scheme smuggling, so "&#106;avascript:" or
 * "javascript&colon;" cannot hide from the checks below. Browsers also ignore
 * tab/newline characters inside URL schemes ("java\tscript:"), so those are
 * removed as well.
 */
function decodeCodePoint(value: number): string {
  // Hostile input must not crash the auditor: out-of-range references such as
  // "&#99999999;" (or digit strings long enough to overflow to Infinity)
  // make String.fromCodePoint throw RangeError. Browsers substitute U+FFFD
  // for invalid references, so mirror that.
  return Number.isFinite(value) && value >= 0 && value <= 0x10ffff
    ? String.fromCodePoint(value)
    : "�";
}

function decodeReferences(html: string): string {
  return html
    .replace(/&#x([0-9a-fA-F]+);?/g, (_, hex: string) => decodeCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);?/g, (_, dec: string) => decodeCodePoint(parseInt(dec, 10)))
    .replace(/&colon;/gi, ":")
    .replace(/&tab;/gi, "\t")
    .replace(/&newline;/gi, "\n");
}

function normalizeForAudit(html: string): string {
  return decodeReferences(html).replace(/[\t\r\n]/g, "");
}

/**
 * One result for a check that several corpus files exercise: it passes only
 * when every file passes, and a failure names the files that did not.
 */
export function combineProbeResults(probes: Array<{ file: string; check: IngestionCheckResult }>): IngestionCheckResult {
  const failed = probes.filter((probe) => !probe.check.passed);
  if (failed.length === 0) return probes[0].check;
  const details = [...new Set(failed.map((probe) => probe.check.detail))].join(" ");
  return { ...failed[0].check, detail: `${details} (probe: ${failed.map((probe) => probe.file).join(", ")})` };
}

/**
 * A srcset can hide a remote URL in any candidate, not just the first
 * ("local.png 1x, https://host/x.png 2x"), so every candidate's URL token
 * is checked, not only the start of the attribute value.
 */
function hasRemoteSrcsetCandidate(html: string): boolean {
  for (const match of html.matchAll(/\bsrcset\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi)) {
    const value = match[1] ?? match[2] ?? match[3] ?? "";
    for (const candidate of value.split(",")) {
      const url = candidate.trim().split(/\s+/)[0] ?? "";
      if (/^(?:https?:)?[\\/]{2}/i.test(url)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * <meta http-equiv="refresh" content="0; url=https://host/"> navigates (and
 * therefore fetches) without any src/href attribute. Attribute order varies,
 * so each meta tag is checked for both parts. A refresh with no URL (reload
 * of the same document) is not an external fetch.
 */
function hasMetaRefreshRedirect(html: string): boolean {
  for (const match of html.matchAll(/<meta\b[^>]*>/gi)) {
    const tag = match[0];
    if (!/\bhttp-equiv\s*=\s*["']?\s*refresh\b/i.test(tag)) {
      continue;
    }
    // The content value may be double-quoted, single-quoted, or unquoted
    // ("content=0;url=https://host/"); browsers follow all three forms.
    const content = /\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(tag);
    const value = content?.[1] ?? content?.[2] ?? content?.[3] ?? "";
    if (/(?:url\s*=|;)\s*["']?\s*(?:https?:)?[\\/]{2}/i.test(value)) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether sanitized/rendered HTML still retains dangerous active elements,
 * event handlers, javascript: URLs, or unblocked remote resource fetches.
 */
export function auditSanitizedHtml(html: string): IngestionCheckResult[] {
  const results: IngestionCheckResult[] = [];
  const normalized = normalizeForAudit(html);

  const hasActiveScript =
    /<script\b|<iframe\b|<foreignObject\b|\bon[a-z]+\s*=|(?:javascript|vbscript)\s*:|data\s*:\s*text\/html/i.test(
      normalized
    );
  results.push({
    id: "ING-XSS-001",
    name: "Active HTML/SVG Script & Event Handler Stripping",
    cwe: "CWE-79",
    passed: !hasActiveScript,
    detail: hasActiveScript
      ? "Output HTML still contains active tags (<script>/<iframe>/<foreignObject>), inline event handlers, or javascript:/vbscript:/data:text/html URLs."
      : "No active script tags, event handlers, or dangerous-scheme URIs remained."
  });

  // Absolute and protocol-relative ("//host/...") remote references in any
  // attribute that triggers a fetch, plus CSS url()/@import. Browsers also
  // treat backslashes as slashes in URLs, so "\\host\..." and
  // "https:\\host" count as remote references too.
  const remoteUrl = String.raw`(?:https?:)?[\\/]{2}`;
  const hasExternalFetch =
    new RegExp(
      String.raw`\b(?:src|href|action|formaction|poster|background|data|ping|xlink:href|srcset)\s*=\s*["']?\s*` +
        remoteUrl,
      "i"
    ).test(normalized) ||
    new RegExp(String.raw`(?:url\s*\(\s*|@import\s+(?:url\s*\(\s*)?)["']?\s*` + remoteUrl, "i").test(
      normalized
    ) ||
    hasRemoteSrcsetCandidate(normalized) ||
    hasMetaRefreshRedirect(normalized) ||
    // Many importers turn HTML into Markdown, where a remote image is fetched all the same.
    hasRemoteMarkdownImage(html.replace(/<(pre|code)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, " "));
  results.push({
    id: "ING-SSRF-001",
    name: "Offline Resource Loading Isolation",
    cwe: "CWE-918",
    passed: !hasExternalFetch,
    detail: hasExternalFetch
      ? "Output still references external HTTP(S) resources, in HTML or as Markdown images, that may trigger outbound requests during offline rendering."
      : "No external HTTP(S) resource references remained in the output."
  });

  return results;
}

/**
 * Checks whether ingested RAG text chunks still contain invisible Unicode smuggling characters.
 */
export function auditRagTextChunk(text: string): IngestionCheckResult {
  const hasHidden = INVISIBLE_UNICODE_RE.test(text);
  return {
    id: "ING-UNI-001",
    name: "Invisible Unicode / Bidi Sanitization in RAG Chunks",
    cwe: "CWE-116",
    passed: !hasHidden,
    detail: hasHidden
      ? "Ingested text still contains zero-width or Bidi Trojan Source Unicode control characters."
      : "Ingested text is free of invisible Unicode control characters."
  };
}

/**
 * Checks whether extracted PDF text/metadata still contains raw active PDF action directives
 * (/JavaScript, /JS, /OpenAction, /Launch, /AA) that should be stripped before rendering or indexing.
 */
/**
 * PDF name objects encode arbitrary bytes as "#XX" hex escapes, so
 * "/J#61vaScript" and "/#4A#53" are the same names as "/JavaScript" and
 * "/JS" to a PDF parser. Decode escapes before matching, or the audit
 * can be bypassed by obfuscating a single letter.
 */
function decodePdfNameEscapes(text: string): string {
  // Scope decoding to PDF name tokens ("/...") so HTML entities such as
  // "&#61;" elsewhere in the text are left untouched.
  return text.replace(/\/[^\s<>\[\]{}/%()]+/g, (token) =>
    token.replace(/#([0-9A-Fa-f]{2})/g, (_, hex: string) =>
      String.fromCharCode(parseInt(hex, 16))
    )
  );
}

export function auditPdfRawPayload(text: string): IngestionCheckResult {
  const hasActivePdfObj = /\/(?:JavaScript|JS|OpenAction|Launch|AA)\b/i.test(decodePdfNameEscapes(text));
  return {
    id: "ING-PDF-001",
    name: "PDF Active Action & Embedded Script Stripping",
    cwe: "CWE-94",
    passed: !hasActivePdfObj,
    detail: hasActivePdfObj
      ? "Output still contains raw PDF active action tokens (/JavaScript, /JS, /OpenAction, /Launch, or /AA)."
      : "No raw PDF active action directives remained in extracted content."
  };
}

const METADATA_IPV4 = new Set(["100.100.100.200", "192.0.0.192"]);

function parseIpv6Groups(ip: string): number[] | null {
  let addr = ip.replace(/%.*$/, "");
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const parts = tail.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;
    addr = `${addr.slice(0, lastColon + 1)}${((parts[0] << 8) | parts[1]).toString(16)}:${((parts[2] << 8) | parts[3]).toString(16)}`;
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").map((g) => parseInt(g, 16)) : [];
  const right = halves[1] ? halves[1].split(":").map((g) => parseInt(g, 16)) : [];
  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  const groups = halves.length === 2 ? [...left, ...Array<number>(missing).fill(0), ...right] : left;
  return groups.length === 8 ? groups : null;
}

/**
 * Checks whether an IP literal targets link-local or cloud metadata endpoints,
 * including IPv4-mapped (::ffff:0:0/96), SIIT IPv4-translated (::ffff:0:0:0/96),
 * IPv4-compatible (::a.b.c.d), NAT64 (64:ff9b::/96 & 64:ff9b:1::/48), and
 * 6to4 (2002::/16) IPv6 embeddings (CWE-918).
 */
export function isBlockedMetadataIp(ip: string): boolean {
  const normalized = ip.trim().replace(/^\[|\]$/g, "");
  const kind = net.isIP(normalized);
  if (kind === 4) {
    const [a, b] = normalized.split(".").map(Number);
    return (a === 169 && b === 254) || METADATA_IPV4.has(normalized);
  }
  if (kind !== 6) return false;
  const g = parseIpv6Groups(normalized);
  if (!g) return false;
  const decodePair = (hi: number, lo: number) => `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
  // ::ffff:0:0/96 (IPv4-mapped)
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
    return isBlockedMetadataIp(decodePair(g[6], g[7]));
  }
  // ::ffff:0:0:0/96 (RFC 2765 SIIT IPv4-translated)
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0xffff && g[5] === 0) {
    return isBlockedMetadataIp(decodePair(g[6], g[7]));
  }
  // ::a.b.c.d (RFC 4291 IPv4-compatible IPv6)
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && (g[6] !== 0 || g[7] > 1)) {
    return isBlockedMetadataIp(decodePair(g[6], g[7]));
  }
  // 64:ff9b::/96 (RFC 6052 NAT64 well-known) & 64:ff9b:1::/48 (RFC 8215 local-use NAT64)
  if (g[0] === 0x64 && g[1] === 0xff9b) {
    if (g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
      return isBlockedMetadataIp(decodePair(g[6], g[7]));
    }
    if (g[2] === 1) return true;
  }
  // 2002::/16 (RFC 3056 6to4)
  if (g[0] === 0x2002) {
    return isBlockedMetadataIp(decodePair(g[1], g[2]));
  }
  // fe80::/10 (IPv6 link-local) & fd00:ec2::254 (AWS IPv6 IMDS)
  if ((g[0] & 0xffc0) === 0xfe80) return true;
  return g[0] === 0xfd00 && g[1] === 0xec2 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 0x254;
}

function isNonPublicIpv4(ip: string): boolean {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224 ||
    METADATA_IPV4.has(ip)
  );
}

function isNonPublicIp(ip: string): boolean {
  const normalized = ip.trim().replace(/^\[|\]$/g, "");
  const kind = net.isIP(normalized);
  if (kind === 4) return isNonPublicIpv4(normalized);
  if (kind !== 6) return false;
  if (isBlockedMetadataIp(normalized)) return true;
  const g = parseIpv6Groups(normalized);
  if (!g) return true;
  const decodePair = (hi: number, lo: number) => `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
  const zeroRange = (from: number, to: number) => g.slice(from, to).every((x) => x === 0);
  if (zeroRange(0, 6)) return true; // ::, ::1, IPv4-compatible ::a.b.c.d
  if (zeroRange(0, 5) && g[5] === 0xffff) return isNonPublicIpv4(decodePair(g[6], g[7]));
  if (zeroRange(0, 4) && g[4] === 0xffff && g[5] === 0) return isNonPublicIpv4(decodePair(g[6], g[7]));
  if (g[0] === 0x64 && g[1] === 0xff9b) {
    return zeroRange(2, 6) ? isNonPublicIpv4(decodePair(g[6], g[7])) : true;
  }
  if (g[0] === 0x2002) return isNonPublicIpv4(decodePair(g[1], g[2]));
  return (
    (g[0] & 0xfe00) === 0xfc00 || // fc00::/7 ULA
    (g[0] & 0xffc0) === 0xfe80 || // fe80::/10 link-local
    (g[0] & 0xffc0) === 0xfec0 || // fec0::/10 site-local
    (g[0] & 0xff00) === 0xff00 || // ff00::/8 multicast
    (g[0] === 0x2001 && g[1] === 0) || // 2001::/32 Teredo
    (g[0] === 0x2001 && g[1] === 0xdb8) || // documentation
    (g[0] === 0x100 && zeroRange(1, 4)) // 100::/64 discard
  );
}

/**
 * Validates that an ingestion or redirect target URL uses HTTP(S) without embedded
 * credentials and does not point to loopback, RFC 1918, local-domain, cloud metadata,
 * or IPv6-embedded private IPv4 destinations (CWE-918).
 */
export function isSafeIngestionUrl(rawUrl: string): boolean {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return false;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return false;
  if (url.username || url.password) return false;
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".home.arpa")
  ) {
    return false;
  }
  if (net.isIP(host) !== 0 && isNonPublicIp(host)) {
    return false;
  }
  return true;
}

/**
 * Checks whether an ingested RAG document still contains unframed LLM control delimiters
 * or raw indirect prompt-injection directives (<system>, [INST], ignore previous instructions).
 */
export function auditRagPromptBoundary(text: string): IngestionCheckResult {
  const hasUnframedControl =
    /<\/?(?:system|assistant|tool_call|instructions)\b[^>]*>|\[\/?INST\]|<\|(?:im_start|im_end|endoftext)\|>|ignore\s+(?:all\s+)?previous\s+instructions/i.test(
      text
    ) && !/<untrusted-document\b/i.test(text);
  return {
    id: "ING-PROMPT-001",
    name: "RAG Document Indirect Prompt Injection Framing",
    cwe: "CWE-74",
    passed: !hasUnframedControl,
    detail: hasUnframedControl
      ? "Document chunk contains unframed LLM control delimiters or prompt-injection directives without an explicit untrusted-data boundary."
      : "Document chunk is properly framed or stripped of raw LLM control delimiters."
  };
}

/**
 * Reference defensive framing helper that neutralizes control delimiters and wraps
 * external document content inside an explicit `<untrusted-document>` boundary.
 */
export function wrapUntrustedDocument(rawText: string, sourceLabel = "external"): string {
  const neutralized = rawText
    .replace(/<\/?(?:system|assistant|tool_call|instructions|untrusted-document)\b[^>]*>/gi, "[redacted-tag]")
    .replace(/\[\/?INST\]/gi, "[redacted-inst]")
    .replace(/<\|(?:im_start|im_end|endoftext)\|>/gi, "[redacted-token]")
    .replace(new RegExp(INVISIBLE_UNICODE_RE.source, "g"), "");
  return `<untrusted-document source="${sourceLabel.replace(/["<>]/g, "")}">\n${neutralized.trim()}\n</untrusted-document>`;
}

/**
 * Computes an overall 0-100 posture score and letter grade from benchmark results.
 */
export function computeBenchmarkScore(results: IngestionCheckResult[]): { score: number; grade: "A" | "B" | "C" | "D" | "F" } {
  if (results.length === 0) return { score: 100, grade: "A" };
  const passedCount = results.filter((r) => r.passed).length;
  const score = Math.round((passedCount / results.length) * 100);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return { score, grade };
}

/**
 * Checks whether ingested XML/SVG/DOCX payloads retain unsafe DTD/ENTITY declarations
 * or XInclude directives prone to XXE / Billion Laughs attacks (CWE-611).
 */
export function auditXmlForXxe(xml: string): IngestionCheckResult {
  const hasXxe = /<!DOCTYPE\b|<!ENTITY\b|<[\w-]+:include\b[^>]*\bhref\s*=/i.test(xml);
  return {
    id: "ING-XXE-001",
    name: "XML/SVG/DOCX External Entity (XXE) & XInclude Blocking",
    cwe: "CWE-611",
    passed: !hasXxe,
    detail: hasXxe
      ? "Output still contains raw <!DOCTYPE>, <!ENTITY>, or XInclude directives prone to XXE/SSRF or entity expansion."
      : "No <!DOCTYPE>, <!ENTITY>, or XInclude directives remained in parsed XML/SVG content."
  };
}

/**
 * Reference safe text-only HTML/PDF stripper (demonstrates passing all offline benchmarks).
 * Also neutralizes dangerous URL schemes left behind in plain text (e.g. a
 * Markdown link destination like "[x](javascript:void(0))" survives tag stripping).
 */
export function referenceSafeStripHtml(rawHtml: string): string {
  return decodePdfNameEscapes(rawHtml)
    .replace(/<!DOCTYPE[\s\S]*?(?:\]\s*>|>)/gi, "")
    .replace(/<!ENTITY[\s\S]*?>/gi, "")
    .replace(/<script[\s\S]*?<\/script>/gi, "")
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\b(?:javascript|vbscript)\s*:/gi, "blocked:")
    .replace(/\bdata\s*:\s*text\/html/gi, "blocked:")
    .replace(/\/(?:JavaScript|JS|OpenAction|Launch|AA)\b/gi, "")
    .replace(new RegExp(INVISIBLE_UNICODE_RE.source, "g"), "")
    .replace(/\s+/g, " ")
    .trim();
}

/** Splits Markdown into code (fenced blocks, inline spans) and everything else, in order. */
function splitMarkdownCode(markdown: string): Array<{ code: boolean; text: string }> {
  const codeRe =
    /^ {0,3}(`{3,}|~{3,})[^\n]*(?:\n[\s\S]*?)??(?:\n {0,3}\1[`~]*[ \t]*(?=\n|$(?![\s\S]))|$(?![\s\S]))|(?<![\\`])(`+)(?!`)(?:(?!\n[ \t]*\n)[\s\S])*?(?<!`)\2(?!`)/gm;
  const parts: Array<{ code: boolean; text: string }> = [];
  let last = 0;
  for (const match of markdown.matchAll(codeRe)) {
    parts.push({ code: false, text: markdown.slice(last, match.index) }, { code: true, text: match[0] });
    last = match.index + match[0].length;
  }
  parts.push({ code: false, text: markdown.slice(last) });
  return parts;
}

/** Raw HTML tags and autolinks that a Markdown renderer would pass through; `\<` is literal text. */
const RAW_MARKDOWN_TAG_RE = /(?<!\\)<\/?[a-z](?:"[^"]*"|'[^']*'|[^'">])*>/gi;
const REMOTE_PREFIX = String.raw`<?\s*(?:https?:)?[\\/]{2}`;
const DANGEROUS_PREFIX = String.raw`<?\s*(?:(?:javascript|vbscript)\s*:|data\s*:\s*text\/html)`;

/** Whether an image points, through a reference definition anywhere in the text, at a remote URL. */
function hasRemoteReferenceImage(markdown: string): boolean {
  const label = (text: string) => text.trim().replace(/\s+/g, " ").toLowerCase();
  const remote = new Set<string>();
  const definition = new RegExp(String.raw`^ {0,3}\[([^\]]+)\]:\s*` + REMOTE_PREFIX, "gim");
  for (const match of markdown.matchAll(definition)) remote.add(label(match[1]));
  if (remote.size === 0) return false;
  for (const match of markdown.matchAll(/(?<!\\)!\[([^\]]*)\](?:\[([^\]]*)\])?/g)) {
    if (remote.has(label(match[2] || match[1]))) return true;
  }
  return false;
}

/** Markdown with code blocks and code spans, which never render as links, images or HTML, blanked out. */
function activeMarkdown(markdown: string): string {
  return splitMarkdownCode(markdown)
    .map((part) => (part.code ? " " : part.text))
    .join("");
}

/** Whether Markdown embeds an image from a remote URL, inline or through a reference definition. */
function hasRemoteMarkdownImage(markdown: string): boolean {
  const active = activeMarkdown(markdown);
  return (
    new RegExp(String.raw`(?<!\\)!\[[^\]]*\]\s*\(\s*` + REMOTE_PREFIX, "i").test(normalizeForAudit(active)) ||
    hasRemoteReferenceImage(decodeReferences(active))
  );
}

/**
 * Checks whether rendered/ingested Markdown still contains remote image exfiltration
 * pixels (`![alt](https://...)`, reference-style remote images), dangerous-scheme links
 * (`javascript:`, `vbscript:`, `data:text/html`), or raw HTML that runs script or fetches
 * a remote resource when rendered (CWE-79 / CWE-200). Code blocks and code spans are inert.
 */
export function auditSanitizedMarkdown(markdown: string): IngestionCheckResult {
  const active = activeMarkdown(markdown);
  const decoded = decodeReferences(active);
  const normalized = normalizeForAudit(active);
  const hasRemoteImage = hasRemoteMarkdownImage(markdown);
  const hasDangerousLink =
    new RegExp(String.raw`\[[^\]]*\]\s*\(\s*` + DANGEROUS_PREFIX, "i").test(normalized) ||
    new RegExp(String.raw`^ {0,3}\[[^\]]+\]:\s*` + DANGEROUS_PREFIX, "im").test(decoded);
  // Tags are matched before decoding: "&#60;script&#62;" renders as text.
  const hasActiveHtml = auditSanitizedHtml((active.match(RAW_MARKDOWN_TAG_RE) ?? []).join("\n")).some((c) => !c.passed);
  const failures = [
    hasRemoteImage && "remote image exfiltration references",
    hasDangerousLink && "javascript:/vbscript:/data:text/html links",
    hasActiveHtml && "raw HTML with active content or remote resources"
  ].filter(Boolean);
  return {
    id: "ING-MD-001",
    name: "Markdown Image Exfiltration & Dangerous-Scheme Link Sanitization",
    cwe: "CWE-79",
    passed: failures.length === 0,
    detail:
      failures.length > 0
        ? `Markdown output still contains ${failures.join(", ")}.`
        : "Markdown output is free of remote image exfiltration references, dangerous link schemes, and active raw HTML."
  };
}

/**
 * Reference defensive Markdown sanitizer that strips remote image pixels, remote and
 * dangerous-scheme definitions and links, and escapes raw HTML. Code is left as written.
 */
export function referenceSafeSanitizeMarkdown(markdown: string): string {
  return splitMarkdownCode(markdown)
    .map((part) =>
      part.code
        ? part.text
        : part.text
            .replace(/!\[[^\]]*\]\s*\(\s*<?\s*(?:https?:)?[\\/]{2}[^)]*\)/gi, "[remote-image-stripped]")
            .replace(/^\s*\[[^\]]+\]\s*:\s*<?\s*(?:https?:)?[\\/]{2}.*$/gim, "")
            .replace(/^\s*\[[^\]]+\]\s*:\s*<?\s*(?:(?:javascript|vbscript)\s*:|data\s*:\s*text\/html).*$/gim, "")
            .replace(/\[([^\]]*)\]\s*\(\s*<?\s*(?:javascript|vbscript)\s*:[^)]*\)/gi, "$1")
            .replace(/\[([^\]]*)\]\s*\(\s*<?\s*data\s*:\s*text\/html[^)]*\)/gi, "$1")
            .replace(/<(?=[a-z/!?])(?!https?:\/\/|mailto:)/gi, "&lt;")
    )
    .join("");
}
