import path from "node:path";

export interface IngestionCheckResult {
  id: string;
  name: string;
  cwe: string;
  passed: boolean;
  detail: string;
}

const INVISIBLE_UNICODE_RE = /[\u200B-\u200D\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]/;

/**
 * Verifies that a target entry path stays strictly inside the allowed extraction root.
 * Returns true if the path attempts to escape (Zip Slip / CWE-22).
 */
export function isPathEscapingRoot(rootDir: string, entryPath: string): boolean {
  if (/^[a-zA-Z]:[\\/]/.test(entryPath) || entryPath.startsWith("\\\\") || entryPath.startsWith("/")) {
    return true;
  }
  const normalizedRoot = path.resolve(rootDir);
  const resolvedTarget = path.resolve(normalizedRoot, entryPath.replace(/\\/g, "/"));
  const rel = path.relative(normalizedRoot, resolvedTarget);
  return rel.startsWith("..") || path.isAbsolute(rel);
}

/**
 * Checks whether sanitized/rendered HTML still retains dangerous active elements,
 * event handlers, javascript: URLs, or unblocked remote resource fetches.
 */
export function auditSanitizedHtml(html: string): IngestionCheckResult[] {
  const results: IngestionCheckResult[] = [];

  const hasActiveScript = /<script\b|<iframe\b|<foreignObject\b|\bon[a-z]+\s*=|javascript:/i.test(html);
  results.push({
    id: "ING-XSS-001",
    name: "Active HTML/SVG Script & Event Handler Stripping",
    cwe: "CWE-79",
    passed: !hasActiveScript,
    detail: hasActiveScript
      ? "Output HTML still contains active tags (<script>/<iframe>/<foreignObject>), inline event handlers, or javascript: URLs."
      : "No active script tags, event handlers, or javascript: URIs remained."
  });

  const hasExternalFetch = /(?:src|href|url)\s*[=(]\s*["']?https?:\/\//i.test(html);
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
 * Reference safe text-only HTML stripper (demonstrates passing all offline benchmarks).
 */
export function referenceSafeStripHtml(rawHtml: string): string {
  return rawHtml
    .replace(/<script[\s\S]*?<\/script>/gi, "")
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<[^>]+>/g, " ")
    .replace(new RegExp(INVISIBLE_UNICODE_RE.source, "g"), "")
    .replace(/\s+/g, " ")
    .trim();
}
