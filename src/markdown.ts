/**
 * Finds the parts of a Markdown text that render as links, images or raw HTML. Block structure and
 * code follow CommonMark, because a parser that misplaces one backtick either hides a remote image
 * behind "code" or reports code as an image. Where renderers differ, text counts as rendered.
 */
import { isRemoteUrl, isScriptUrl } from "./markup.js";

interface Block {
  /** Raw HTML, in which Markdown syntax is plain text. */
  html: boolean;
  /** Source ranges of the lines, without container markers such as ">" or "-". */
  lines: Array<[start: number, end: number]>;
}

const HTML_BLOCK_STARTS: Array<[start: RegExp, end: RegExp | null]> = [
  [/^<(?:script|pre|style|textarea)(?:[\s>]|$)/i, /<\/(?:script|pre|style|textarea)>/i],
  [/^<!--/, /-->/],
  [/^<\?/, /\?>/],
  [/^<![a-z]/i, />/],
  [/^<!\[CDATA\[/, /\]\]>/],
  [
    /^<\/?(?:address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|dd|details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset|h[1-6]|head|header|hr|html|iframe|legend|li|link|main|menu|menuitem|meta|nav|noframes|ol|optgroup|option|p|param|search|section|source|summary|table|tbody|td|tfoot|th|thead|title|tr|track|ul)(?:\s|\/?>|$)/i,
    null
  ]
];
const ATTRIBUTE = String.raw`\s+[a-z_:][\w.:-]*(?:\s*=\s*(?:[^\s"'=<>${"`"}]+|'[^']*'|"[^"]*"))?`;
const OPEN_TAG = String.raw`<[a-z][a-z0-9-]*(?:${ATTRIBUTE})*\s*\/?>`;
const CLOSE_TAG = String.raw`<\/[a-z][a-z0-9-]*\s*>`;
const LONE_TAG_RE = new RegExp(`^(?:${OPEN_TAG}|${CLOSE_TAG})\\s*$`, "i");
const INLINE_TAG_RE = new RegExp(String.raw`${OPEN_TAG}|${CLOSE_TAG}|<[a-z][a-z0-9+.-]{1,31}:[^\s<>]*>`, "iy");

/** Deeper quotes and lists than any document has; the rest of such a line is read as text. */
const MAX_NESTING = 200;

function splitBlocks(source: string): Block[] {
  const blocks: Block[] = [];
  /** Open block quotes (0) and list items (columns their content is indented by). */
  const containers: number[] = [];
  /** Whether the innermost item has had no content yet; a blank line then ends it. */
  let emptyItem = false;
  let paragraph: Block | null = null;
  let fence: { mark: string; length: number; body: Block | null } | null = null;
  let html: { block: Block; body: Block | null; end: RegExp | null } | null = null;

  for (const line of source.matchAll(/([^\r\n]*)(\r\n|\n|\r|$)/g)) {
    if (line[0] === "" && line.index === source.length && source !== "") break;
    const end = line.index + line[1].length;
    let pos = line.index;
    let column = 0;
    /** Columns of a tab that was only partly used up by a container. */
    let spare = 0;
    const indentation = () => {
      let at = pos;
      let to = column + spare;
      for (; at < end && (source[at] === " " || source[at] === "\t"); at++) to += source[at] === " " ? 1 : 4 - (to % 4);
      return { width: to - column, at, blank: at === end };
    };
    const consume = (columns: number) => {
      const target = column + columns;
      let at = column + spare;
      while (at < target && pos < end) {
        at += source[pos] === "\t" ? 4 - (at % 4) : 1;
        pos += 1;
      }
      column = target;
      spare = Math.max(0, at - target);
    };
    const add = (block: Block | null, isHtml = false): Block => {
      if (!block) blocks.push((block = { html: isHtml, lines: [] }));
      block.lines.push([pos, end]);
      return block;
    };
    const quoteMark = (indent: ReturnType<typeof indentation>) => {
      consume(indent.width + 1);
      if (spare > 0) spare -= 1, (column += 1);
      else if (source[pos] === " " || source[pos] === "\t") consume(1);
    };

    let matched = 0;
    for (; matched < containers.length; matched++) {
      const indent = indentation();
      if (containers[matched] === 0) {
        if (indent.width > 3 || source[indent.at] !== ">" || indent.blank) break;
        quoteMark(indent);
      } else if (indent.blank) {
        if (emptyItem && matched === containers.length - 1) break;
        pos = end;
      } else if (indent.width >= containers[matched]) {
        consume(containers[matched]);
      } else {
        break;
      }
    }
    const inside = matched === containers.length;
    emptyItem = false;
    if (!inside) fence = html = null;
    if (fence) {
      const indent = indentation();
      const close = /^(`+|~+)[ \t]*$/.exec(source.slice(indent.at, end));
      if (close && indent.width <= 3 && close[1][0] === fence.mark && close[1].length >= fence.length) fence = null;
      else if (fence.body) add(fence.body);
      continue;
    }
    if (html) {
      const blank = indentation().blank;
      if (html.end || !blank) add(html.block);
      if (html.body && !blank) add(html.body);
      if (html.end ? html.end.test(source.slice(pos, end)) : blank) html = null;
      continue;
    }

    /** Some renderers take whatever follows a bare "[label]:" line for its destination, not for a new block. */
    const afterLabel = () => {
      const [start, stop] = paragraph?.lines.at(-1) ?? [0, 0];
      return /\]:[ \t]*$/.test(source.slice(start, stop));
    };
    let opened = false;
    const open = (width: number) => {
      if (!opened) containers.length = matched;
      containers.push(width);
      opened = true;
      paragraph = null;
    };
    let indent = indentation();
    while (!indent.blank && indent.width < 4 && containers.length < MAX_NESTING) {
      const rest = source.slice(indent.at, Math.min(end, indent.at + 1_000));
      if (rest[0] === ">") {
        quoteMark(indent);
        open(0);
      } else {
        const marker = /^(?:[-+*]|\d{1,9}[.)])(?=[ \t]|$)/.exec(rest)?.[0];
        if (!marker || /^(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,})$/.test(rest)) break;
        const empty = rest.slice(marker.length).trim() === "";
        if (paragraph && inside && !opened && (empty || /^(?!1[.)])\d/.test(marker))) break;
        consume(indent.width + marker.length);
        const gap = indentation();
        const padding = gap.blank || gap.width > 4 ? 1 : gap.width;
        consume(padding);
        open(indent.width + marker.length + padding);
        emptyItem = gap.blank;
      }
      indent = indentation();
    }

    const rest = source.slice(indent.at, end);
    const flush = indent.width < 4;
    const backticks = flush ? /^(`{3,})[^`]*$|^(~{3,})/.exec(rest) : null;
    const heading = flush && /^#{1,6}(?=[ \t]|$)/.test(rest);
    const continues = paragraph !== null && !opened;
    const underline = continues && inside && /^(?:=+|-+)[ \t]*$/.test(rest);
    const rule = flush && (underline || /^(?:(?:\*[ \t]*){3,}|(?:_[ \t]*){3,}|(?:-[ \t]*){3,})$/.test(rest));
    const htmlStart = flush
      ? (HTML_BLOCK_STARTS.find(([start]) => start.test(rest)) ??
        (!continues && LONE_TAG_RE.test(rest) ? ([null, null] as const) : undefined))
      : undefined;
    const interrupts = indent.blank || backticks || heading || rule || htmlStart;
    if (!inside && !opened) {
      if (continues && !interrupts) {
        add(paragraph); // a lazy continuation line
        continue;
      }
      containers.length = matched;
      paragraph = null;
    }
    if (indent.blank) {
      paragraph = null;
    } else if (backticks) {
      // The same goes for a line that could also be the header of a table.
      const body = afterLabel() || rest.includes("|") ? add(null) : null;
      paragraph = null;
      const mark = backticks[1] ?? backticks[2];
      fence = { mark: mark[0], length: mark.length, body };
    } else if (heading) {
      paragraph = null;
      add(null);
    } else if (rule) {
      paragraph = null;
    } else if (htmlStart) {
      const body = afterLabel() ? add(null) : null;
      paragraph = null;
      const block = add(null, true);
      const stop = htmlStart[1];
      if (!stop?.test(rest)) html = { block, body, end: stop };
    } else if (!flush && !continues) {
      add(null); // indented code, unless the renderer counts the indentation differently
    } else {
      paragraph = add(continues ? paragraph : null);
    }
  }
  return blocks;
}

export interface MarkdownLink {
  image: boolean;
  /** Source range of the whole construct, as far as it could be read. */
  start: number;
  end: number;
  label: string;
  /** Destination of an inline link; undefined when it points to a definition. */
  url?: string;
  /** What follows the opening parenthesis as written, for renderers that tolerate line breaks in a URL. */
  raw?: string;
  /** Normalized label of the definition a reference points to. */
  reference?: string;
}

export interface MarkdownDefinition {
  start: number;
  end: number;
  reference: string;
  url: string;
}

export interface ParsedMarkdown {
  links: MarkdownLink[];
  definitions: MarkdownDefinition[];
  /** Rendered text of each block; code spans and escaped "<" are blanked out. */
  markup: string[];
  /** Source ranges that render, i.e. everything but code. */
  active: Array<[start: number, end: number]>;
}

const normalizeLabel = (label: string) => label.trim().replace(/\s+/g, " ").toLowerCase().toUpperCase();
const unescapeMarkdown = (text: string) => text.replace(/\\([!-/:-@[-`{-~])/g, "$1");
/** Renderers accept an unusual amount of space here, newlines included. */
const DESTINATION_RE = /^\s*(?:<([^<>\n]*)>|([^\s)]*(?:\([^\s)]*\)[^\s)]*)*))/;
const LINK_TAIL_RE = /^\s*(?:"[^"]*"|'[^']*'|\([^)]*\))?\s*\)/;
/** How much of a link destination and title is read; it bounds the work on text full of "](". */
const LINK_CHARS = 2_048;

/** Reads a destination at a position; `end` is where it stops. */
function readDestination(text: string, at: number): { url: string; end: number } {
  const match = DESTINATION_RE.exec(text.slice(at, at + LINK_CHARS))!;
  return { url: unescapeMarkdown(match[1] ?? match[2]), end: at + match[0].length };
}

const DEFINITION_RE = /^[ \t]*\[((?:\\[^]|[^\\[\]]){1,999})\]:/;

const BARE_URL_RE = /(?:https?:\/\/|ftp:\/\/|www\.)[^\s<]*/iy;

export function parseMarkdown(source: string): ParsedMarkdown {
  const parsed: ParsedMarkdown = { links: [], definitions: [], markup: [], active: [] };
  for (const block of splitBlocks(source)) {
    if (block.html) {
      parsed.markup.push(block.lines.map(([start, end]) => source.slice(start, end)).join("\n"));
      parsed.active.push(...block.lines);
      continue;
    }
    // Definitions at the start of a paragraph are taken out before the rest is read.
    let lead = 0;
    block.lines.forEach(([start, end], i) => {
      const match = DEFINITION_RE.exec(source.slice(start, end));
      if (!match) return;
      const text = block.lines.slice(i, i + 3).map(([a, b]) => source.slice(a, b)).join("\n");
      const target = readDestination(text, match[0].length);
      const lines = text.slice(0, target.end).split("\n");
      parsed.definitions.push({
        start,
        end: block.lines[i + lines.length - 1][0] + lines.at(-1)!.length,
        reference: normalizeLabel(match[1]),
        url: target.url
      });
      if (lead === i) lead = i + lines.length;
    });
    // Where renderers disagree on what a backtick belongs to, whatever renders in any reading counts.
    const readings = lead > 0 && lead < block.lines.length ? [block.lines, block.lines.slice(lead)] : [block.lines];
    for (const lines of readings) {
      const text = lines.map(([start, end]) => source.slice(start, end)).join("\n");
      readInlines(text, lines, {}, parsed);
      if (!/[`\\]/.test(text)) continue;
      // A backtick in a link destination belongs to the link, not to a code span. In a bare URL
      // it belongs to the URL for some renderers.
      if (text.includes("](")) readInlines(text, lines, { destinations: true }, parsed);
      if (/https?:\/\/|ftp:\/\/|www\./i.test(text)) readInlines(text, lines, { destinations: true, urls: true }, parsed);
    }
  }
  return parsed;
}

/** Adds the links and rendered text of one paragraph, heading or table to `parsed`, passing over what `skip` names. */
function readInlines(
  text: string,
  lines: Block["lines"],
  skip: { destinations?: boolean; urls?: boolean },
  parsed: ParsedMarkdown
): void {
  /** Offsets in `text` at which each line starts, to get back to source positions. */
  const starts: number[] = [];
  let offset = 0;
  for (const [start, end] of lines) {
    starts.push(offset);
    offset += end - start + 1;
  }
  const lineOf = (at: number) => {
    let low = 0;
    let high = starts.length - 1;
    while (low < high) {
      const middle = (low + high + 1) >> 1;
      if (starts[middle] <= at) low = middle;
      else high = middle - 1;
    }
    return low;
  };
  const toSource = (at: number) => {
    const line = lineOf(at);
    return Math.min(lines[line][0] + at - starts[line], lines[line][1]);
  };

  // Rows of a table are cut into cells before code spans are read.
  const table = text.includes("|") && text.split("\n").some((line) => line.includes("-") && /^[ \t|:-]+$/.test(line));
  /** Positions of backtick runs by length, and how many of each have been passed. */
  const runs = new Map<number, { at: number[]; next: number }>();
  for (const run of text.matchAll(/`+/g)) {
    const list = runs.get(run[0].length) ?? { at: [], next: 0 };
    list.at.push(run.index);
    runs.set(run[0].length, list);
  }
  const blanks: Array<[number, number]> = [];
  const codeSpans: Array<[number, number]> = [];
  const brackets: Array<{ image: boolean; at: number }> = [];
  let commentEnds = true;
  for (let i = 0; i < text.length; ) {
    const char = text[i];
    if (char === "\\") {
      if (text[i + 1] === "<") blanks.push([i, i + 2]);
      i += 2;
    } else if (char === "`") {
      let end = i;
      while (text[end] === "`") end += 1;
      const list = runs.get(end - i);
      while (list && list.next < list.at.length && list.at[list.next] < end) list.next += 1;
      const close = list?.at[list.next];
      const span = close === undefined ? "" : text.slice(i, close);
      if (close !== undefined && !(table && /[|\n]/.test(span))) {
        codeSpans.push([i, close + end - i]);
        i = close + end - i;
      } else {
        i = end;
      }
    } else if (char === "<") {
      if (commentEnds && text.startsWith("<!--", i)) {
        const close = text.indexOf("-->", i + 2);
        commentEnds = close >= 0;
        i = commentEnds ? close + 3 : i + 1;
        continue;
      }
      INLINE_TAG_RE.lastIndex = i;
      const tag = INLINE_TAG_RE.exec(text)?.[0] ?? "<";
      if (/^<[^\s>]*:/.test(tag) && !isScriptUrl(tag.slice(1))) blanks.push([i, i + tag.length]); // autolink
      i += tag.length;
    } else if (char === "!" && text[i + 1] === "[") {
      brackets.push({ image: true, at: i });
      i += 2;
    } else if (char === "[") {
      brackets.push({ image: false, at: i });
      i += 1;
    } else if (char === "]") {
      const opener = brackets.pop();
      i += 1;
      if (!opener) continue;
      const label = text.slice(opener.at + (opener.image ? 2 : 1), i - 1);
      const link = { image: opener.image, start: toSource(opener.at), label: label.slice(0, 1_000) };
      const paren = /[ \t\n]*\(/y;
      paren.lastIndex = i;
      if (paren.test(text)) {
        const { url, end } = readDestination(text, paren.lastIndex);
        const tail = LINK_TAIL_RE.exec(text.slice(end, end + LINK_CHARS))?.[0].length ?? 0;
        const next = tail > 0 && skip.destinations ? end + tail : i;
        const raw = text.slice(paren.lastIndex, paren.lastIndex + 256).replace(/^\s*<?/, "");
        parsed.links.push({ ...link, end: toSource(end + tail), url, raw });
        if (next > i) {
          i = next;
          continue;
        }
      }
      const full = /[ \t]*\n?[ \t]*\[((?:\\[^]|[^\\[\]]){0,999})\]/y;
      full.lastIndex = i;
      const named = full.exec(text);
      for (const reference of new Set([named?.[1].trim() ? named[1] : label, label])) {
        if (reference.length < 1_000) {
          parsed.links.push({ ...link, end: toSource(named ? full.lastIndex : i), reference: normalizeLabel(reference) });
        }
      }
    } else if (skip.urls && /[hfw]/i.test(char)) {
      BARE_URL_RE.lastIndex = i;
      i += BARE_URL_RE.exec(text)?.[0].length ?? 1;
    } else {
      i += 1;
    }
  }

  let from = 0;
  let markup = "";
  for (const [start, end] of [...blanks, ...codeSpans].sort((a, b) => a[0] - b[0])) {
    markup += `${text.slice(from, start)}  `;
    from = end;
  }
  parsed.markup.push(markup + text.slice(from));

  // Active ranges are whole lines minus the code spans in them.
  let cursor = 0;
  const activate = (start: number, end: number) => {
    for (let line = lineOf(start); line < starts.length && starts[line] < end; line++) {
      const [a, b] = lines[line];
      const low = Math.max(start - starts[line], 0);
      const high = Math.min(end - starts[line], b - a);
      if (high > low) parsed.active.push([a + low, a + high]);
    }
  };
  for (const [start, end] of codeSpans) {
    activate(cursor, start);
    cursor = end;
  }
  activate(cursor, text.length);
}

const inline = (link: MarkdownLink, test: (url: string) => boolean): boolean =>
  link.url !== undefined && (test(link.url) || test(link.raw!));

export interface MarkdownFindings {
  remoteImages: MarkdownLink[];
  scriptLinks: Array<MarkdownLink | MarkdownDefinition>;
}

/** Links that run script when opened, and images that are fetched from another host when shown. */
export function auditLinks({ links, definitions }: ParsedMarkdown): MarkdownFindings {
  const remote = new Set(definitions.filter((d) => isRemoteUrl(d.url)).map((d) => d.reference));
  return {
    remoteImages: links.filter(
      (link) => link.image && (inline(link, isRemoteUrl) || (link.reference !== undefined && remote.has(link.reference)))
    ),
    scriptLinks: [
      ...links.filter((link) => inline(link, isScriptUrl)),
      ...definitions.filter((definition) => isScriptUrl(definition.url))
    ]
  };
}
