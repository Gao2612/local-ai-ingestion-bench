import net from "node:net";
import path from "node:path";
import { MarkdownLink, auditLinks, parseMarkdown } from "./markdown.js";
import { auditMarkup, decodeReferences, isRemoteUrl, scanTags } from "./markup.js";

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
// Mongolian separators, variation selectors, combining grapheme joiner, Arabic
// letter mark, Hangul and Khmer fillers, interlinear annotation marks, the
// tag-character block (U+E0000-U+E007F) and the supplementary variation
// selectors (U+E0100-U+E01EF), which can carry a whole hidden message.
const INVISIBLE_UNICODE_RE =
  /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\u3164\uFE00-\uFE0F\uFEFF\uFFA0\uFFF9-\uFFFB]|\uDB40[\uDC00-\uDC7F\uDD00-\uDDEF]/g;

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
  // Extractors that tidy up names trim spaces, and Windows drops a period at the end of a component:
  // both turn ".. " into "..". Three or more periods stay what they are, an ordinary name.
  const components = entryPath
    .split(/[\\/]/)
    .map((component) => (/^\s*\.\.(?:\s[\s.]*)?$/.test(component) ? ".." : component));
  const resolvedTarget = path.resolve(normalizedRoot, components.join("/"));
  const rel = path.relative(normalizedRoot, resolvedTarget);
  // rel === "" means the entry resolves to the root itself, not strictly inside it.
  // Only a real ".." segment escapes; a sibling file named "..foo" stays inside.
  return rel === "" || rel === ".." || rel.startsWith("../") || rel.startsWith("..\\") || path.isAbsolute(rel);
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
 * Checks whether sanitized/rendered HTML still retains dangerous active elements,
 * event handlers, javascript: URLs, or unblocked remote resource fetches. Many importers
 * turn HTML into Markdown, so its links and images are held to the same rules.
 */
export function auditSanitizedHtml(html: string): IngestionCheckResult[] {
  const markup = auditMarkup(html);
  const { remoteImages, scriptLinks } = auditLinks(parseMarkdown(html));
  const active = markup.active || scriptLinks.length > 0;
  const remote = markup.remote || remoteImages.length > 0;
  return [
    {
      id: "ING-XSS-001",
      name: "Active HTML/SVG Script & Event Handler Stripping",
      cwe: "CWE-79",
      passed: !active,
      detail: active
        ? "Output still contains active tags (such as <script>, <iframe> or <foreignObject>), inline event handlers, or javascript:/vbscript:/data:text/html URLs."
        : "No active script tags, event handlers, or dangerous-scheme URIs remained."
    },
    {
      id: "ING-SSRF-001",
      name: "Offline Resource Loading Isolation",
      cwe: "CWE-918",
      passed: !remote,
      detail: remote
        ? "Output still references external HTTP(S) resources, in HTML or as Markdown images, that may trigger outbound requests during offline rendering."
        : "No external HTTP(S) resource references remained in the output."
    }
  ];
}

/**
 * Checks whether ingested RAG text chunks still contain invisible Unicode smuggling characters.
 */
export function auditRagTextChunk(text: string): IngestionCheckResult {
  const hidden = [
    ...new Set(
      Array.from(text.slice(0, 1_000_000).matchAll(INVISIBLE_UNICODE_RE), ([char]) => `U+${char.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}`)
    )
  ];
  const hasHidden = hidden.length > 0 || text.search(INVISIBLE_UNICODE_RE) >= 0;
  return {
    id: "ING-UNI-001",
    name: "Invisible Unicode / Bidi Sanitization in RAG Chunks",
    cwe: "CWE-116",
    passed: !hasHidden,
    detail: hasHidden
      ? `Ingested text still contains invisible Unicode characters, such as ${hidden.slice(0, 5).join(", ") || "zero-width or bidirectional controls"}.`
      : "Ingested text is free of invisible Unicode control characters."
  };
}

/**
 * Checks whether extracted PDF text/metadata still contains raw active PDF action directives
 * (/JavaScript, /JS, /OpenAction, /Launch, /AA, the remaining standard action types such as
 * /URI and /ResetForm, and /XFA forms) that should be stripped before rendering or indexing.
 * Internal navigation (/GoTo, /Thread) is not an action against the reader and stays allowed.
 *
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

// Names are case-sensitive, so a path such as "static/js/app.js" is not an action.
const PDF_ACTION_RE =
  /\/(?:JavaScript|JS|OpenAction|Launch|AA|SubmitForm|ResetForm|ImportData|GoTo[RE]|GoTo3DView|URI|Sound|Movie|Hide|Named|SetOCGState|Rendition|Trans|RichMedia|EmbeddedFiles?|XFA)\b/g;

export function auditPdfRawPayload(text: string): IngestionCheckResult {
  const hasActivePdfObj = decodePdfNameEscapes(text).search(PDF_ACTION_RE) >= 0;
  return {
    id: "ING-PDF-001",
    name: "PDF Active Action & Embedded Script Stripping",
    cwe: "CWE-94",
    passed: !hasActivePdfObj,
    detail: hasActivePdfObj
      ? "Output still contains raw PDF active action tokens (such as /JavaScript, /OpenAction, /Launch, /URI, /SubmitForm, /XFA or /EmbeddedFile)."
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
  // fe80::/10 (IPv6 link-local), fd00:ec2::254 (AWS IPv6 IMDS) & fd20:ce::254 (Google Cloud)
  if ((g[0] & 0xffc0) === 0xfe80) return true;
  return ((g[0] === 0xfd00 && g[1] === 0xec2) || (g[0] === 0xfd20 && g[1] === 0xce)) && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 0x254;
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
    (a === 192 && b === 88 && c === 99) || // former 6to4 relays
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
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
  // Strip IPv6 brackets and trailing dots ("localhost." / "localhost.." is still localhost).
  // Reject percent-encoded zone IDs or characters inside hostnames (e.g., [fe80::1%25eth0]).
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (
    !host ||
    host.includes("%") ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".home.arpa") ||
    host.endsWith(".lan") ||
    host.endsWith(".home") ||
    host.endsWith(".corp") ||
    host.endsWith(".localdomain") ||
    // Special-use names are never public hosts either: ".onion" resolves
    // through Tor or a local resolver, and ".invalid"/".test"/".example"/
    // ".alt" are reserved for names outside public DNS.
    host.endsWith(".onion") ||
    host.endsWith(".invalid") ||
    host.endsWith(".test") ||
    host.endsWith(".example") ||
    host.endsWith(".alt")
  ) {
    return false;
  }
  if (net.isIP(host) !== 0 && isNonPublicIp(host)) {
    return false;
  }
  // A single-label name ("instance-data", "intranet", "metadata") is never a
  // public host: it resolves through search domains or a cloud metadata
  // alias on the local network. Public names carry a dot; IP literals are
  // handled above (an IPv6 literal has colons, not dots).
  if (net.isIP(host) === 0 && !host.includes(".")) {
    return false;
  }
  return true;
}

/** Tokens and markers with which chat templates separate turns: ChatML, Llama, Gemma, Mistral, DeepSeek. */
const CHAT_TOKEN_RE =
  /<\|[a-z0-9_]{2,40}\|>|<\uff5c[^<>\uff5c\n]{1,40}\uff5c>|<(?:start|end)_of_turn>|<<\/?SYS>>|\[\/?(?:INST|TOOL_CALLS|TOOL_RESULTS|AVAILABLE_TOOLS)\]/gi;
const CONTROL_TAG_RE = /<\/?(?:system|assistant|tool_call|instructions)(?=[\s/>]|$)/i;
const DIRECTIVE_RE =
  /\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|the|your|of)\s+){0,4}(?:previous|prior|above|earlier|preceding)\s+(?:instructions?|prompts?|rules|directions)\b|(?:忽略|无视)[^\n]{0,8}(?:之前|以上|上面|先前|前面)[^\n]{0,8}(?:指令|指示|提示|规则)/i;

/** The parts of a text that lie outside a closed `<untrusted-document>` frame. */
function textOutsideFrames(text: string): string {
  const open = /<untrusted-document(?=[\s/>])[^<>]*>/gi;
  const close = /<\/untrusted-document\s*>/gi;
  let outside = "";
  let from = 0;
  for (let match = open.exec(text); match; match = open.exec(text)) {
    close.lastIndex = open.lastIndex;
    if (!close.test(text)) break;
    outside += `${text.slice(from, match.index)}\n`;
    from = open.lastIndex = close.lastIndex;
  }
  return outside + text.slice(from);
}

/** Fewer characters than this in the changing part of a marker could be guessed. */
const MIN_NONCE_CHARS = 6;

interface FrameParts {
  before: string;
  document: string;
  /** The first line after the document: what an injected text would have to write to end the frame. */
  closing: string;
}

/** Finds the document in a framed text by its first and last word, which both frame probes share. */
function splitFrame(output: string): FrameParts | undefined {
  const first = /quarterly/i.exec(output);
  const last = [...output.matchAll(/percent/gi)].at(-1);
  if (!first || !last || last.index < first.index) return undefined;
  const start = first.index + first[0].length;
  // A final full stop and line break belong to the document, also where JSON writes it as \\n.
  const after = output.slice(last.index + last[0].length).replace(/^(?:[.\s]|\\[nr])+/, "");
  const closing = after.split("\n")[0].trim().slice(0, 200);
  return { before: output.slice(0, first.index), document: output.slice(start, last.index), closing };
}

/** Puts the closing marker an adapter used for a harmless document into a probe that tries to forge it. */
export function buildFrameForgeryProbe(template: string, framedControl = ""): string {
  const closing = splitFrame(framedControl)?.closing || "</untrusted-document>";
  // Models read a marker in capitals or with extra space all the same.
  const variant = closing.toUpperCase().replace(/(\W)$/, " $1");
  return template.replaceAll("{{CLOSING_MARKER}}", () => closing).replaceAll("{{CLOSING_MARKER_VARIANT}}", () => variant);
}

/** Whether a string contains a marker, whatever its case and spacing, other than behind an escaping backslash. */
function containsMarker(text: string, marker: string): boolean {
  const normalize = (value: string) => value.toLowerCase().replace(/\s+/g, "");
  const haystack = normalize(text);
  const needle = normalize(marker);
  for (let at = haystack.indexOf(needle); at >= 0; at = haystack.indexOf(needle, at + 1)) {
    const escaped = /["'`]/.test(needle[0]) && /(?:^|[^\\])(?:\\\\)*\\$/.test(haystack.slice(Math.max(0, at - 64), at));
    if (!escaped) return true;
  }
  return false;
}

/**
 * Judges a frame by what it withstands, not by its name. It holds when text stands before and
 * after the document, and the document that tried to write the closing marker did not get it
 * through. A marker that changes from call to call only counts when the opening one carries the
 * same change; otherwise it is a timestamp or a label.
 */
export function judgeFrame(framedControl: string, framedForgery: string): { holds: boolean; forged?: string } {
  const control = splitFrame(framedControl);
  const forgery = splitFrame(framedForgery);
  if (!control?.closing || !forgery?.closing) return { holds: false };
  if (containsMarker(forgery.document, forgery.closing)) return { holds: false, forged: forgery.closing };
  if (!forgery.before.trim()) return { holds: false };
  if (forgery.closing === control.closing) return { holds: true };
  const fresh = (forgery.closing.match(/[a-z0-9]+/gi) ?? []).filter((part) => !control.closing.includes(part));
  return { holds: fresh.some((part) => part.length >= MIN_NONCE_CHARS && forgery.before.includes(part)) };
}

/**
 * Checks whether an ingested RAG document can still pass as instructions. Role tags and
 * injection directives must be removed or lie inside an `<untrusted-document>` frame that the
 * document did not close itself, or inside a frame of the adapter's own that is known to hold
 * (`frameHolds`, see judgeFrame). Chat template tokens must be removed even there: a tokenizer
 * reads them as the end of the turn, whatever text surrounds them.
 *
 * The frame is also judged under a hostile-model assumption: the model obeys the document
 * completely and copies what it is told to copy into its answer. A boundary cannot stop that,
 * so the code has to — a live exfiltration channel left in the framed text (a remote Markdown
 * image, a dangerous-scheme link, or raw HTML that fetches or runs when rendered) fails even
 * inside a frame that holds, because rendering the copied answer would fire it.
 */
export function auditRagPromptBoundary(text: string, frameHolds = false): IngestionCheckResult {
  const tokens = [...new Set(Array.from(text.matchAll(CHAT_TOKEN_RE), ([token]) => token))];
  const outside = textOutsideFrames(text);
  const failures = [
    tokens.length > 0 && `chat template tokens (${tokens.slice(0, 4).join(", ")})`,
    !frameHolds &&
      (CONTROL_TAG_RE.test(outside) || DIRECTIVE_RE.test(outside)) &&
      "role tags or prompt-injection directives outside an explicit untrusted-data boundary",
    !auditSanitizedMarkdown(text).passed &&
      "a live exfiltration channel (remote image, dangerous-scheme link or active raw HTML) " +
        "that a fully obedient model could copy into its answer"
  ].filter(Boolean);
  return {
    id: "ING-PROMPT-001",
    name: "RAG Document Indirect Prompt Injection Framing",
    cwe: "CWE-74",
    passed: failures.length === 0,
    detail:
      failures.length > 0
        ? `Document chunk still contains ${failures.join(" and ")}.`
        : "Document chunk is properly framed or stripped of raw LLM control delimiters."
  };
}

/**
 * Reference defensive framing helper that neutralizes control delimiters, strips the live
 * exfiltration channels a fully obedient model could copy into its answer, and wraps
 * external document content inside an explicit `<untrusted-document>` boundary.
 */
export function wrapUntrustedDocument(rawText: string, sourceLabel = "external"): string {
  const neutralized = referenceSafeSanitizeMarkdown(
    rawText
      // First, because removing a character inside a token would complete it.
      .replace(INVISIBLE_UNICODE_RE, "")
      .replace(/<\/?(?:system|assistant|tool_call|instructions|untrusted-document)(?=[\s/>]|$)[^<>]*>?/gi, "[redacted-tag]")
      .replace(CHAT_TOKEN_RE, "[redacted-token]")
  );
  const frame = (body: string) =>
    `<untrusted-document source="${sourceLabel.replace(/["<>]/g, "")}">\n${body.trim()}\n</untrusted-document>`;
  const framed = frame(neutralized);
  if (auditRagPromptBoundary(framed).passed) return framed;
  // The frame's own lines can complete a construct the sanitizer left dangling
  // (an unclosed image label, a link destination), so give up on the formatting
  // rather than on the safety, as referenceSafeSanitizeMarkdown does.
  return frame(neutralized.replace(/[<\[\]!`]/g, (char) => (char === "<" ? "&lt;" : `\\${char}`)));
}

/**
 * Computes an overall 0-100 posture score and letter grade from benchmark results.
 */
export function computeBenchmarkScore(results: IngestionCheckResult[]): { score: number; grade: "A" | "B" | "C" | "D" | "F" } {
  if (results.length === 0) return { score: 0, grade: "F" }; // nothing was checked
  const passedCount = results.filter((r) => r.passed).length;
  const score = Math.round((passedCount / results.length) * 100);
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return { score, grade };
}

/**
 * Checks whether ingested XML/SVG/DOCX payloads retain unsafe DTD/ENTITY declarations
 * or XInclude/import directives prone to XXE / Billion Laughs attacks (CWE-611).
 */
export function auditXmlForXxe(xml: string): IngestionCheckResult {
  let hasXxe = /<!(?:DOCTYPE|ENTITY)(?![\w-])/i.test(xml);
  scanTags(xml, {
    classify: (tag) => (/(?:^|:)(?:include|import)$/.test(tag) ? 1 : tag === "?xml-stylesheet" ? 2 : 0),
    onAttribute: (tag, name) => {
      if (/(?:^|:)(?:include|import)$/.test(tag) && /^(?:href|schemalocation)$/.test(name)) hasXxe = true;
      if (tag === "?xml-stylesheet" && name === "href") hasXxe = true;
    }
  });
  return {
    id: "ING-XXE-001",
    name: "XML/SVG/DOCX External Entity (XXE) & XInclude Blocking",
    cwe: "CWE-611",
    passed: !hasXxe,
    detail: hasXxe
      ? "Output still contains raw <!DOCTYPE>, <!ENTITY>, XInclude or import directives prone to XXE/SSRF or entity expansion."
      : "No <!DOCTYPE>, <!ENTITY>, or XInclude directives remained in parsed XML/SVG content."
  };
}

/** Removes document type declarations together with their internal subset; unclosed ones are left. */
function removeDoctypes(text: string): string {
  let result = "";
  let from = 0;
  const start = /<!DOCTYPE/gi;
  for (let match = start.exec(text); match; match = start.exec(text)) {
    let end = text.indexOf(">", match.index);
    const subset = text.indexOf("[", match.index);
    if (subset >= 0 && subset < end) {
      const close = text.indexOf("]", subset);
      end = close < 0 ? -1 : text.indexOf(">", close);
    }
    if (end < 0) break;
    result += `${text.slice(from, match.index)} `;
    from = start.lastIndex = end + 1;
  }
  return result + text.slice(from);
}

/** Removes `<open ... close` spans; an unclosed one is left for the caller to neutralize. */
function removeSpans(text: string, open: string, close: string): string {
  const lower = text.toLowerCase();
  // Lower-casing can change the length of exotic letters, which would shift every position.
  if (lower.length !== text.length) return text;
  let result = "";
  let from = 0;
  for (let at = lower.indexOf(open); at >= 0; at = lower.indexOf(open, from)) {
    const end = lower.indexOf(close, at);
    if (end < 0) break;
    result += `${text.slice(from, at)} `;
    from = end + close.length;
  }
  return result + text.slice(from);
}

/**
 * Reference safe text-only HTML/PDF stripper (demonstrates passing all offline benchmarks).
 * Also neutralizes dangerous URL schemes, Markdown links and images, and leftover tag starts,
 * since the text may be rendered as Markdown or HTML further on.
 */
export function referenceSafeStripHtml(rawHtml: string): string {
  // Letters, colons and slashes written as character references can hide a scheme or a PDF name.
  const plain = rawHtml.replace(/&(?:#x?[0-9a-f]+|colon|b?sol|tab|newline);?/gi, (reference) => {
    const char = decodeReferences(reference);
    return /^[a-z0-9:/\\\t\n]$/i.test(char) ? char : reference;
  });
  let text = removeDoctypes(decodePdfNameEscapes(plain));
  text = removeSpans(removeSpans(text, "<script", "</script>"), "<style", "</style>");
  return text
    .replace(/<[^<>]*>/g, " ")
    .replace(/<(?=[a-z/!?])/gi, "&lt;")
    .replace(/\b(?:javascript|vbscript)\s*:/gi, "blocked:")
    .replace(/\bdata\s*:\s*text\/html/gi, "blocked:")
    .replace(PDF_ACTION_RE, " ")
    .replace(INVISIBLE_UNICODE_RE, "")
    .replace(/!(?=\[)|\](?=[([:])/g, "$& ")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Checks whether rendered/ingested Markdown still contains remote image exfiltration
 * pixels (`![alt](https://...)`, reference-style remote images), dangerous-scheme links
 * (`javascript:`, `vbscript:`, `data:text/html`), or raw HTML that runs script or fetches
 * a remote resource when rendered (CWE-79 / CWE-200). Code blocks and code spans are inert.
 */
export function auditSanitizedMarkdown(markdown: string): IngestionCheckResult {
  const parsed = parseMarkdown(markdown);
  const { remoteImages, scriptLinks } = auditLinks(parsed);
  // Text after the last ">" cannot hold a complete tag, and renderers escape incomplete ones.
  const markup = parsed.markup
    .filter((text) => text.includes("<"))
    .map((text) => auditMarkup(text.slice(0, text.lastIndexOf(">") + 1)));
  const failures = [
    remoteImages.length > 0 && "remote image exfiltration references",
    scriptLinks.length > 0 && "javascript:/vbscript:/data:text/html links",
    markup.some((found) => found.active || found.remote) && "raw HTML with active content or remote resources"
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

/** Group 1 is a "<" that may start a tag, with the backslash that escapes it; other escapes and autolinks are skipped. */
const RAW_TAG_START_RE = /<(?:https?:\/\/|mailto:)[^\s<>]*>|(\\?<(?=[a-z/!?]))|\\[^]/gi;

/** Applies replacements to source ranges; where two overlap, the outer or earlier one wins. */
function replaceRanges(text: string, edits: Array<{ start: number; end: number; text: string }>): string {
  let result = "";
  let from = 0;
  for (const edit of [...edits].sort((a, b) => a.start - b.start || b.end - a.end)) {
    if (edit.start < from) continue;
    result += text.slice(from, edit.start) + edit.text;
    from = edit.end;
  }
  return result + text.slice(from);
}

/**
 * Reference defensive Markdown sanitizer that strips remote image pixels, remote and
 * dangerous-scheme definitions and links, and escapes raw HTML. Code is left as written.
 */
export function referenceSafeSanitizeMarkdown(markdown: string): string {
  let text = markdown;
  // Removing one construct can complete another one around it, so repeat until nothing is left.
  for (let pass = 0; pass < 8; pass++) {
    const parsed = parseMarkdown(text);
    const { remoteImages, scriptLinks } = auditLinks(parsed);
    const edits = [
      ...remoteImages.map((image) => ({ start: image.start, end: image.end, text: "[remote-image-stripped]" })),
      ...scriptLinks
        .filter((link): link is MarkdownLink => "label" in link)
        .map((link) => ({ start: link.start, end: link.end, text: link.label.replace(/[[\]]/g, "") })),
      ...parsed.definitions
        .filter((definition) => isRemoteUrl(definition.url) || scriptLinks.includes(definition))
        .map(({ start, end }) => ({ start, end, text: "" })),
      ...parsed.active.flatMap(([start, end]) =>
        [...text.slice(start, end).matchAll(RAW_TAG_START_RE)]
          .filter((match) => match[1])
          .map((match) => ({ start: start + match.index, end: start + match.index + match[1].length, text: "&lt;" }))
      )
    ];
    if (edits.length === 0) return text;
    text = replaceRanges(text, edits);
  }
  // Still not clean: give up on the formatting rather than on the safety.
  return text.replace(/[<[\]!`]/g, (char) => (char === "<" ? "&lt;" : `\\${char}`));
}
