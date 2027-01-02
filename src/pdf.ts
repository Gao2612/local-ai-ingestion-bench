/** Writes PDF files: pages of text, attached files, and the XML that forms and metadata are kept in. */
import zlib from "node:zlib";
import type { ArchiveEntry } from "./archives.js";

/** An attached file. */
export interface PdfAttachment extends ArchiveEntry {
  /** Compressed, and then compressed again. */
  packedTwice?: boolean;
}

export interface PdfOptions {
  /** One line for the page. */
  text?: string;
  /** What to draw instead of the line, in the language of PDF pages. */
  drawing?: string;
  /** How many pages show the same. */
  pages?: number;
  /** Drawings that a page, or another one of them, can use as /X0, /X1 and so on. */
  forms?: string[];
  attachments?: PdfAttachment[];
  /** Where the last attachment has its name; the other places have a harmless one then. */
  nameIn?: "everywhere" | "list" | "unicode" | "old" | "page";
  /** Attachments that are not in the file: it only says where they are, on this machine or on a server. */
  elsewhere?: Array<{ path: string } | { url: string }>;
  /** An attachment in the file whose content is to be read from another one. */
  contentFrom?: string;
  /** The XML of an interactive form (XFA). */
  form?: string;
  /** The XML of the metadata (XMP). */
  metadata?: string;
  /** An address to open along with the file. */
  opens?: string;
}

const literal = (value: string) => `(${value.replace(/[\\()]/g, "\\$&")})`;
/** A text that can hold every character: UTF-16, with its mark in front. */
const unicode = (value: string) => `<feff${Buffer.from(value, "utf16le").swap16().toString("hex")}>`;

class PdfFile {
  private readonly objects: Buffer[] = [];
  /** Returns the reference to a new object. The content can follow later, for objects that name each other. */
  add(content: string | Buffer = ""): string {
    this.objects.push(Buffer.from(content as string, "latin1"));
    return `${this.objects.length} 0 R`;
  }
  set(reference: string, content: string): void {
    this.objects[parseInt(reference, 10) - 1] = Buffer.from(content, "latin1");
  }
  stream(content: Buffer, entries = "", packed = 1): string {
    let data = content;
    for (let i = 0; i < packed; i++) data = zlib.deflateSync(data, { level: 9 });
    const filter = packed > 0 ? ` /Filter [${" /FlateDecode".repeat(packed)} ]` : "";
    return this.add(Buffer.concat([Buffer.from(`<< ${entries}${filter} /Length ${data.length} >>\nstream\n`, "latin1"), data, Buffer.from("\nendstream", "latin1")]));
  }
  end(root: string): Buffer {
    const parts = [Buffer.from("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n", "latin1")];
    let at = parts[0].length;
    const places = this.objects.map((content, i) => {
      const place = at;
      const object = Buffer.concat([Buffer.from(`${i + 1} 0 obj\n`, "latin1"), content, Buffer.from("\nendobj\n", "latin1")]);
      parts.push(object);
      at += object.length;
      return `${String(place).padStart(10, "0")} 00000 n \n`;
    });
    const size = this.objects.length + 1;
    parts.push(Buffer.from(`xref\n0 ${size}\n0000000000 65535 f \n${places.join("")}trailer\n<< /Size ${size} /Root ${root} >>\nstartxref\n${at}\n%%EOF\n`, "latin1"));
    return Buffer.concat(parts);
  }
}

/** Lines of text below each other, from the top of a page. */
export const pdfLines = (lines: string[]) => `BT /F1 11 Tf 12 TL 50 780 Td ${lines.map((line) => `${literal(line)} Tj`).join(" T* ")} ET`;

export function buildPdf(options: PdfOptions): Buffer {
  const { text = "See the attached files.", drawing = pdfLines([text]), pages = 1, forms = [], attachments = [], nameIn = "everywhere", elsewhere = [], contentFrom, form, metadata, opens } = options;
  const file = new PdfFile();
  const font = file.add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>");
  const resources = file.add();
  const box = "/MediaBox [0 0 595 842]";
  const drawn = forms.map((one) => file.stream(Buffer.from(one, "latin1"), `/Type /XObject /Subtype /Form /BBox [0 0 595 842] /Resources ${resources}`));
  file.set(resources, `<< /Font << /F1 ${font} >> /XObject << ${drawn.map((one, i) => `/X${i} ${one}`).join(" ")} >> >>`);

  // The same content is in the file only once, however many attachments have it.
  const contents = new Map<Buffer, string>();
  const embedded = ({ content, deflate, claimedSize, packedTwice }: PdfAttachment): string => {
    const known = contents.get(content);
    if (known) return known;
    const made = file.stream(content, `/Type /EmbeddedFile /Params << /Size ${claimedSize ?? content.length} >>`, packedTwice ? 2 : deflate ? 1 : 0);
    contents.set(content, made);
    return made;
  };
  /** Attachments in the list of the whole file, in the order of their names there. */
  const listed: Array<[name: string, specification: string]> = [];
  const notes: string[] = [];
  const specification = (old: string, name: string, more: string) => file.add(`<< /Type /Filespec /F ${literal(old)} /UF ${unicode(name)} ${more} >>`);
  attachments.forEach((attachment, i) => {
    const { name } = attachment;
    const where = i === attachments.length - 1 ? nameIn : "everywhere";
    const at = (place: typeof where) => (where === place || where === "everywhere" || where === "page" ? name : `attached-${i}.txt`);
    const made = specification(at("old"), at("unicode"), `/EF << /F ${embedded(attachment)} >>`);
    if (where === "page") notes.push(file.add(`<< /Type /Annot /Subtype /FileAttachment /Rect [50 700 70 720] /Contents (Attachment) /FS ${made} >>`));
    else listed.push([at("list"), made]);
  });
  elsewhere.forEach((one, i) => {
    const place = "path" in one ? one.path : one.url;
    listed.push([`elsewhere-${i}.txt`, file.add(`<< /Type /Filespec ${"url" in one ? "/FS /URL " : ""}/F ${literal(place)}${"url" in one ? "" : ` /UF ${unicode(place)}`} >>`)]);
  });
  if (contentFrom !== undefined) {
    const made = file.stream(Buffer.alloc(0), `/Type /EmbeddedFile /F ${literal(contentFrom)}`, 0);
    listed.push(["figures.txt", specification("figures.txt", "figures.txt", `/EF << /F ${made} >>`)]);
  }

  const tree = file.add();
  const content = file.stream(Buffer.from(drawing, "latin1"));
  const kids = Array.from({ length: pages }, (_, i) =>
    file.add(`<< /Type /Page /Parent ${tree} ${box} /Resources ${resources} /Contents ${content}${i === 0 && notes.length > 0 ? ` /Annots [${notes.join(" ")}]` : ""} >>`)
  );
  file.set(tree, `<< /Type /Pages /Count ${pages} /Kids [${kids.join(" ")}] >>`);
  const catalog = [`/Type /Catalog /Pages ${tree}`];
  if (listed.length > 0) {
    const order = [...listed].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    catalog.push(`/Names << /EmbeddedFiles << /Names [${order.map(([name, one]) => `${literal(name)} ${one}`).join(" ")}] >> >>`);
  }
  if (form !== undefined) catalog.push(`/AcroForm << /Fields [] /XFA ${file.stream(Buffer.from(form, "utf8"))} >>`);
  // Metadata is left uncompressed, so that programs find it without reading the whole file.
  if (metadata !== undefined) catalog.push(`/Metadata ${file.stream(Buffer.from(metadata, "utf8"), "/Type /Metadata /Subtype /XML", 0)}`);
  if (opens !== undefined) catalog.push(`/OpenAction << /Type /Action /S /URI /URI ${literal(opens)} >>`);
  return file.end(file.add(`<< ${catalog.join(" ")} >>`));
}

/** The XML of a form (XFA) with one field. */
export const pdfForm = (text: string, doctype = "") =>
  `<?xml version="1.0" encoding="UTF-8"?>\n${doctype}<xdp:xdp xmlns:xdp="http://ns.adobe.com/xdp/"><template xmlns="http://www.xfa.org/schema/xfa-template/3.0/"><subform name="form1" layout="tb"><pageSet><pageArea name="Page1"><contentArea h="10in" w="8in"/><medium stock="a4"/></pageArea></pageSet><field name="note" h="1in" w="6in"><ui><textEdit/></ui><value><text>${text}</text></value></field></subform></template><xfa:datasets xmlns:xfa="http://www.xfa.org/schema/xfa-data/1.0/"><xfa:data><form1><note>${text}</note></form1></xfa:data></xfa:datasets></xdp:xdp>\n`;

/** The XML of metadata (XMP) with a title. */
export const pdfMetadata = (title: string, doctype = "") =>
  `<?xml version="1.0" encoding="UTF-8"?>\n${doctype}<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"><rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title><rdf:Alt><rdf:li xml:lang="x-default">${title}</rdf:li></rdf:Alt></dc:title></rdf:Description></rdf:RDF></x:xmpmeta>\n`;
