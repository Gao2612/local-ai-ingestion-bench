import path from "node:path";

export interface IngestionCheckResult {
  id: string;
  name: string;
  cwe: string;
  passed: boolean;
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
function normalizeForAudit(html: string): string {
  const decoded = html
    .replace(/&#x([0-9a-fA-F]+);?/g, (_, hex: string) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);?/g, (_, dec: string) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&colon;/gi, ":")
    .replace(/&tab;/gi, "\t")
    .replace(/&newline;/gi, "\n");
  return decoded.replace(/[\t\r\n]/g, "");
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
    if (/\bcontent\s*=\s*["'][^"']*(?:url\s*=|;)\s*["']?\s*(?:https?:)?[\\/]{2}/i.test(tag)) {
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
    hasMetaRefreshRedirect(normalized);
  results.push({
    id: "ING-SSRF-001",
    name: "Offline Resource Loading Isolation",
    cwe: "CWE-918",
    passed: !hasExternalFetch,
    detail: hasExternalFetch
      ? "Output HTML still references external HTTP(S) resources that may trigger outbound requests during offline rendering."
      : "No external HTTP(S) resource references remained in rendered HTML."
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
export function auditPdfRawPayload(text: string): IngestionCheckResult {
  const hasActivePdfObj = /\/(?:JavaScript|JS|OpenAction|Launch|AA)\b/i.test(text);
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

/**
 * Reference safe text-only HTML/PDF stripper (demonstrates passing all offline benchmarks).
 * Also neutralizes dangerous URL schemes left behind in plain text (e.g. a
 * Markdown link destination like "[x](javascript:void(0))" survives tag stripping).
 */
export function referenceSafeStripHtml(rawHtml: string): string {
  return rawHtml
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
