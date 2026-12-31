/** Writes EPUB books and OpenDocument files: ZIP archives of XML that start with their own media type. */
import { ArchiveEntry, buildStoreZip } from "./archives.js";

type Part = string | ArchiveEntry;
const DECLARATION = '<?xml version="1.0" encoding="UTF-8"?>\n';
const entry = (name: string, part: Part): ArchiveEntry => (typeof part === "string" ? { name, content: Buffer.from(part, "utf8") } : part);

export const CHAPTER = "OEBPS/chapter.xhtml";
/** A chapter of a book; `body` goes inside a paragraph. */
export const chapter = (body: string, doctype = "") =>
  `${DECLARATION}${doctype}<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Chapter</title></head><body><p>${body}</p></body></html>`;

interface Book {
  chapter: Part;
  /** Where the chapters after the first one are, as the package file says; most books here have none. */
  more?: string[];
  title?: string;
  /** The document type of the package file. */
  doctype?: string;
}

/** A book: the container names the package file, and that one the chapters in their order. */
export function buildEpub({ chapter: first, more = [], title = "Report", doctype = "" }: Book): Buffer {
  const chapters = ["chapter.xhtml", ...more];
  const items = chapters.map((href, i) => `<item id="c${i}" href="${href}" media-type="application/xhtml+xml"/>`).join("");
  return buildStoreZip([
    entry("mimetype", "application/epub+zip"),
    entry(
      "META-INF/container.xml",
      `${DECLARATION}<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles></container>`
    ),
    entry(
      "OEBPS/content.opf",
      `${DECLARATION}${doctype}<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="id"><metadata xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:identifier id="id">urn:uuid:00000000-0000-4000-8000-000000000000</dc:identifier><dc:title>${title}</dc:title><dc:language>en</dc:language><meta property="dcterms:modified">2026-01-01T00:00:00Z</meta></metadata><manifest><item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>${items}</manifest><spine>${chapters.map((_, i) => `<itemref idref="c${i}"/>`).join("")}</spine></package>`
    ),
    entry(
      "OEBPS/nav.xhtml",
      `${DECLARATION}<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops"><head><title>Contents</title></head><body><nav epub:type="toc"><ol><li><a href="chapter.xhtml">Chapter</a></li></ol></nav></body></html>`
    ),
    entry(CHAPTER, first)
  ]);
}

export const OPEN_CONTENT = "content.xml";
export type OpenDocument = "odt" | "ods" | "odp";
const openKinds = {
  odt: { type: "text", around: ["<office:text><text:p>", "</text:p></office:text>"] },
  ods: {
    type: "spreadsheet",
    around: ['<office:spreadsheet><table:table table:name="Sheet1"><table:table-row><table:table-cell office:value-type="string"><text:p>', "</text:p></table:table-cell></table:table-row></table:table></office:spreadsheet>"]
  },
  odp: {
    type: "presentation",
    around: [
      '<office:presentation><draw:page draw:name="Slide1"><draw:frame svg:width="20cm" svg:height="5cm" svg:x="1cm" svg:y="1cm"><draw:text-box><text:p>',
      "</text:p></draw:text-box></draw:frame></draw:page></office:presentation>"
    ]
  }
};
/** What ends one paragraph and starts the next, in any of the three. */
export const NEXT_PARAGRAPH = "</text:p><text:p>";

/** The content of a text, a sheet with one cell or a presentation with one slide; `body` goes inside a paragraph. */
export function openContent(kind: OpenDocument, body: string, doctype = ""): string {
  const names = ["office", "text", "table", "drawing", "presentation"].map((name) => ` xmlns:${name === "drawing" ? "draw" : name}="urn:oasis:names:tc:opendocument:xmlns:${name}:1.0"`);
  const [before, after] = openKinds[kind].around;
  return `${DECLARATION}${doctype}<office:document-content${names.join("")} xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:xlink="http://www.w3.org/1999/xlink" office:version="1.3"><office:body>${before}${body}${after}</office:body></office:document-content>`;
}

export function buildOpenDocument(kind: OpenDocument, content: Part): Buffer {
  const type = `application/vnd.oasis.opendocument.${openKinds[kind].type}`;
  return buildStoreZip([
    entry("mimetype", type),
    entry(
      "META-INF/manifest.xml",
      `${DECLARATION}<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.3"><manifest:file-entry manifest:full-path="/" manifest:media-type="${type}"/><manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/><manifest:file-entry manifest:full-path="styles.xml" manifest:media-type="text/xml"/></manifest:manifest>`
    ),
    // Empty, but some importers refuse a document without it.
    entry(
      "styles.xml",
      `${DECLARATION}<office:document-styles xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" office:version="1.3"><office:styles/></office:document-styles>`
    ),
    entry(OPEN_CONTENT, content)
  ]);
}
