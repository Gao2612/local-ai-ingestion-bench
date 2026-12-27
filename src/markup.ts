/**
 * Reads HTML/SVG/XML tags and URLs the way a browser does, in linear time, for the audits in
 * validators.ts. It is deliberately suspicious: every "<name" counts as a tag, also inside
 * comments, attribute values and raw text, because a later parser may read those differently.
 */

const NAMED_REFERENCES: Record<string, string> = {
  colon: ":", sol: "/", bsol: "\\", tab: "\t", newline: "\n", period: ".", lpar: "(", rpar: ")",
  quot: '"', apos: "'", lt: "<", gt: ">", amp: "&", lsqb: "[", lbrack: "[", rsqb: "]", rbrack: "]", excl: "!", num: "#"
};
const NAMED_REFERENCE_RE = new RegExp(`&(${Object.keys(NAMED_REFERENCES).join("|")});`, "gi");

function decodeCodePoint(value: number): string {
  // Out-of-range references such as "&#99999999;" would make String.fromCodePoint throw;
  // browsers substitute U+FFFD for them.
  return value <= 0x10ffff ? String.fromCodePoint(value) : "\ufffd";
}

/** Decodes numeric character references and the named ones that can hide part of a URL or tag. */
export function decodeReferences(text: string): string {
  if (!text.includes("&")) return text;
  return text
    .replace(/&#x([0-9a-f]+);?/gi, (_, hex: string) => decodeCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);?/g, (_, dec: string) => decodeCodePoint(parseInt(dec, 10)))
    .replace(NAMED_REFERENCE_RE, (_, name: string) => NAMED_REFERENCES[name.toLowerCase()]);
}

/** Only the start of a URL decides where it points; this much leaves room for encoded padding. */
const URL_HEAD_CHARS = 2_048;

/** A URL as a browser reads it: references decoded, tabs and newlines dropped, leading controls trimmed. */
function normalizeUrl(raw: string): string {
  return decodeReferences(raw.slice(0, URL_HEAD_CHARS))
    .replace(/[\t\r\n]/g, "")
    .replace(/^[\u0000-\u0020]+/, "");
}

// Browsers accept backslashes for slashes, and "https:host" without any. A file: URL with a
// host opens a network share.
const REMOTE_URL_RE = /^(?:(?:https?|wss?|ftp):|[\\/]{2}|file:[\\/]{2}[^\\/])/i;
const SCRIPT_SCHEME = String.raw`(?:javascript|vbscript)\s*:`;
const SCRIPT_URL_RE = new RegExp(
  String.raw`^(?:${SCRIPT_SCHEME}|data\s*:\s*(?:text\/html|text\/xml|application\/xml|application\/xhtml\+xml))`,
  "i"
);

export const isRemoteUrl = (raw: string): boolean => REMOTE_URL_RE.test(normalizeUrl(raw));
/** Whether opening the URL runs script: javascript:, vbscript:, or a data: document. */
export const isScriptUrl = (raw: string): boolean => SCRIPT_URL_RE.test(normalizeUrl(raw));

/** Finds the next match of a character class from a position; amortized linear over rising positions. */
function nextFinder(text: string, stop: RegExp): (from: number) => number {
  const re = new RegExp(stop.source, "g");
  let from = 0;
  let found = -1;
  return (pos) => {
    if (found < pos || pos < from) {
      re.lastIndex = from = pos;
      found = re.exec(text)?.index ?? text.length;
    }
    return found;
  };
}

const isSpace = (code: number) => code === 32 || (code >= 9 && code <= 13 && code !== 11);
/** Unquoted values overlap when tags are nested, so only this much of each is read. */
const UNQUOTED_CHARS = 512;
const NAME_CHARS = 64;

export interface TagVisitor {
  onTag?: (name: string) => void;
  onAttribute?: (tag: string, name: string, value: string) => void;
  /** Tags whose attributes mean the same get the same number (0-7); it keeps nested tags linear. */
  classify?: (tag: string) => number;
}

/** Reports every tag start and its attributes, lower-cased, with values as written. */
export function scanTags(text: string, visitor: TagVisitor): void {
  const nameEnd = nextFinder(text, /[\s/>]/);
  const attributeEnd = nextFinder(text, /[\s/>=]/);
  const valueEnd = nextFinder(text, /[\s>]/);
  const doubleQuote = nextFinder(text, /"/);
  const singleQuote = nextFinder(text, /'/);
  // Two tag starts that arrive at the same attribute read everything after it the same way.
  const seen = new Set<number>();
  for (let start = text.indexOf("<"); start >= 0; start = text.indexOf("<", start + 1)) {
    if (!/[a-z?]/i.test(text[start + 1] ?? "")) continue;
    let pos = nameEnd(start + 1);
    const tag = text.slice(start + 1, Math.min(pos, start + 1 + NAME_CHARS)).toLowerCase();
    visitor.onTag?.(tag);
    if (!visitor.onAttribute) continue;
    const kind = visitor.classify?.(tag) ?? 0;
    for (;;) {
      while (pos < text.length && (isSpace(text.charCodeAt(pos)) || text[pos] === "/")) pos += 1;
      if (pos >= text.length || text[pos] === ">") break;
      if (seen.has(pos * 8 + kind)) break;
      seen.add(pos * 8 + kind);
      // A leading "=" belongs to the name.
      const end = attributeEnd(pos + 1);
      const name = text.slice(pos, Math.min(end, pos + NAME_CHARS)).toLowerCase();
      pos = end;
      while (pos < text.length && isSpace(text.charCodeAt(pos))) pos += 1;
      let value = "";
      if (text[pos] === "=") {
        pos += 1;
        while (pos < text.length && isSpace(text.charCodeAt(pos))) pos += 1;
        const quote = text[pos];
        if (quote === '"' || quote === "'") {
          const close = (quote === '"' ? doubleQuote : singleQuote)(pos + 1);
          value = text.slice(pos + 1, close);
          pos = close + 1;
        } else {
          const close = valueEnd(pos);
          value = text.slice(pos, Math.min(close, pos + UNQUOTED_CHARS));
          pos = close;
        }
      }
      visitor.onAttribute(tag, name, value);
    }
  }
}

/** The part after the last prefix: "xlink:href", "data-src" and "v-bind:src" all end up in a fetch. */
const localName = (name: string): string => name.slice(name.search(/[^:-]*$/));

const ACTIVE_TAGS = new Set(["script", "iframe", "frame", "foreignobject", "object", "embed", "applet"]);
const FETCHING_ATTRIBUTES = new Set([
  "src", "srcset", "imagesrcset", "href", "action", "formaction", "poster", "background", "data", "ping",
  "lowsrc", "dynsrc", "manifest", "codebase", "classid", "archive",
  // Placeholders that lazy-loading scripts turn into requests once the page is shown.
  "original", "lazy", "bg", "image", "img", "url"
]);
/** Attributes shown to the reader or used as labels; a URL in them is only text. */
const INERT_ATTRIBUTES = /^(?:title|alt|label|placeholder|summary|class|id|name|lang|aria-.*)$/;
const IMAGE_TAGS = new Set(["img", "image", "feimage", "source", "picture", "input", "video", "link"]);

/** Any candidate of a srcset can be remote, not just the first. */
const hasRemoteCandidate = (value: string): boolean =>
  decodeReferences(value).split(/[,\s]+/).some((part) => part !== "" && isRemoteUrl(part));

/** Whether CSS loads a remote resource through url(), image-set() or @import. */
export function hasRemoteCssUrl(css: string): boolean {
  if (!/[(@\\]/.test(css)) return false;
  const plain = css
    .replace(/\/\*[^*]*\*+(?:[^/*][^*]*\*+)*\//g, "")
    .replace(/\\(?:([0-9a-f]{1,6})\s?|([^\n]))/gi, (_, hex?: string, char?: string) =>
      hex ? decodeCodePoint(parseInt(hex, 16)) : /[\\/]/.test(char!) ? `\\${char}` : char!
    );
  for (const match of plain.matchAll(/(?:\burl\(|@import(?![\w-])|\bimage-set\(|["',]\s*["'])\s*["']?/gi)) {
    if (isRemoteUrl(plain.slice(match.index + match[0].length, match.index + match[0].length + 256))) return true;
  }
  return false;
}

export interface MarkupFindings {
  /** Script-capable elements, event handlers, or URLs that run script. */
  active: boolean;
  /** Attributes or CSS that load something from another host. */
  remote: boolean;
}

export function auditMarkup(text: string): MarkupFindings {
  const found: MarkupFindings = { active: false, remote: false };
  scanTags(text, {
    onTag: (tag) => {
      const name = tag.slice(tag.lastIndexOf(":") + 1);
      if (ACTIVE_TAGS.has(name) || /^(?:javascript|vbscript):/.test(tag)) found.active = true;
    },
    classify: (tag) => (tag === "a" || tag === "area" ? 1 : tag === "meta" ? 2 : IMAGE_TAGS.has(tag) ? 3 : 0),
    onAttribute: (tag, name, value) => {
      if (/^on[a-z]/.test(name)) found.active = true;
      if (value === "" || INERT_ATTRIBUTES.test(name)) return;
      const local = localName(name);
      if (isScriptUrl(value)) found.active = true;
      // SVG animations assign these to an attribute such as href, one after the other.
      if (/^(?:values|to|from|by)$/.test(name) && decodeReferences(value).split(";").some(isScriptUrl)) found.active = true;
      // An SVG document runs its scripts wherever it is not loaded as an image.
      if (!IMAGE_TAGS.has(tag) && /^data\s*:\s*image\/svg/i.test(normalizeUrl(value))) found.active = true;

      if (tag === "meta") {
        // Only a refresh starts with a number of seconds followed by a URL.
        const refresh = /^\s*[\d.]*\s*[;,\s]\s*(?:url\s*=\s*)?["']?([^]*)/i.exec(decodeReferences(value));
        if (name === "content" && refresh) {
          if (isRemoteUrl(refresh[1])) found.remote = true;
          if (isScriptUrl(refresh[1])) found.active = true;
        }
      } else if (local === "srcset" || local === "imagesrcset" || local === "ping" || local === "archive") {
        if (hasRemoteCandidate(value)) found.remote = true;
      } else if (FETCHING_ATTRIBUTES.has(local) && isRemoteUrl(value)) {
        // Following a link takes a click; everything else here loads by itself.
        if (!(local === "href" && (tag === "a" || tag === "area"))) found.remote = true;
      }
      // style="" as well as SVG attributes such as fill="url(...)".
      if (hasRemoteCssUrl(decodeReferences(value))) found.remote = true;
    }
  });
  if (!found.remote) {
    const lower = text.toLowerCase();
    for (let at = lower.indexOf("<style"); at >= 0 && !found.remote; ) {
      const end = lower.indexOf("</style", at);
      const stop = end < 0 ? text.length : end;
      found.remote = hasRemoteCssUrl(text.slice(at, stop)) || hasRemoteCssUrl(decodeReferences(text.slice(at, stop)));
      at = lower.indexOf("<style", stop);
    }
  }
  return found;
}
