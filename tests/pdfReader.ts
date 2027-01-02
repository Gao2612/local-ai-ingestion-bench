/**
 * Reads PDF files with a parser of its own, apart from src/pdf.ts so that a mistake there does not
 * repeat itself here. It finds objects through the table at the end of the file, as PDF programs do.
 */
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import type { Mail, MailPart } from "./mailReader.js";

class Reference {
  constructor(readonly number: number) {}
}
class Name {
  constructor(readonly name: string) {}
}
type Value = number | Buffer | Name | Reference | Value[] | Dictionary;
type Dictionary = Map<string, Value>;

/** Reads one value, and says where the next one starts. */
function parse(data: string, from: number): [Value, number] {
  const space = /[\s\0]*/y;
  const skip = (at: number) => {
    space.lastIndex = at;
    space.test(data);
    return space.lastIndex;
  };
  const at = skip(from);
  if (data.startsWith("<<", at)) {
    const found: Dictionary = new Map();
    let next = skip(at + 2);
    while (!data.startsWith(">>", next)) {
      const [key, after] = parse(data, next);
      const [value, end] = parse(data, after);
      found.set((key as Name).name, value);
      next = skip(end);
    }
    return [found, next + 2];
  }
  if (data[at] === "[") {
    const found: Value[] = [];
    let next = skip(at + 1);
    while (data[next] !== "]") {
      const [value, end] = parse(data, next);
      found.push(value);
      next = skip(end);
    }
    return [found, next + 1];
  }
  if (data[at] === "<") {
    const end = data.indexOf(">", at);
    return [Buffer.from(data.slice(at + 1, end), "hex"), end + 1];
  }
  if (data[at] === "(") {
    let text = "";
    let open = 1;
    let next = at + 1;
    for (; open > 0; next++) {
      if (data[next] === undefined) throw new Error("text without an end");
      if (data[next] === "\\") text += data[++next];
      else if (data[next] === ")" && --open === 0) continue;
      else {
        if (data[next] === "(") open++;
        text += data[next];
      }
    }
    return [Buffer.from(text, "latin1"), next];
  }
  const token = /\/?[^\s/<>()[\]]+/y;
  token.lastIndex = at;
  const word = token.exec(data)?.[0];
  if (word === undefined) throw new Error(`no value at ${at}`);
  if (word.startsWith("/")) return [new Name(word.slice(1)), token.lastIndex];
  const reference = /(\d+) 0 R\b/y;
  reference.lastIndex = at;
  const number = reference.exec(data)?.[1];
  if (number !== undefined) return [new Reference(Number(number)), reference.lastIndex];
  if (Number.isNaN(Number(word))) throw new Error(`not a value: ${word}`);
  return [Number(word), token.lastIndex];
}

export interface PdfCare {
  /** Which of its names to save an attachment under. */
  names?: "list" | "unicode" | "old";
  /** Take attachments on the pages as well. */
  onPages?: boolean;
  /** Put local files in for what the file only points to. */
  outside?: boolean;
  /** Expand the entities in forms and metadata, instead of refusing them. */
  entities?: boolean;
  /** The most bytes to take in all, for unpacked attachments and text together. */
  most?: number;
}

/** The text and the attachments of a PDF file, in the shape of a mail. */
export const readPdf =
  ({ names = "unicode", onPages = false, outside = false, entities = false, most = Infinity }: PdfCare = {}) =>
  (bytes: Buffer): Mail => {
    const data = bytes.toString("latin1");
    let left = most;
    const take = (count: number) => {
      left -= count;
      if (left < 0) throw new Error("too large");
    };
    const table = Number(/startxref\s+(\d+)\s+%%EOF\s*$/.exec(data)?.[1]);
    const count = Number(/^xref\n0 (\d+)\n/.exec(data.slice(table, table + 40))?.[1]);
    const places = Array.from({ length: count }, (_, i) => data.slice(data.indexOf("\n", table + 5) + 1 + i * 20).slice(0, 20));
    const [trailer] = parse(data, data.indexOf("trailer", table) + 7) as [Dictionary, number];
    const object = (value: Value | undefined): { value: Value | undefined; stream?: Buffer } => {
      if (!(value instanceof Reference)) return { value };
      const start = Number(places[value.number].slice(0, 10));
      const head = `${value.number} 0 obj\n`;
      if (!/^\d{10} 00000 n \n$/.test(places[value.number]) || !data.startsWith(head, start)) throw new Error(`object ${value.number} is not where the table says`);
      const [content, end] = parse(data, start + head.length);
      const stream = /\s*stream\n/y;
      stream.lastIndex = end;
      if (!stream.test(data)) return { value: content };
      const length = (content as Dictionary).get("Length") as number;
      if (!data.startsWith("\nendstream", stream.lastIndex + length)) throw new Error(`object ${value.number} has another length`);
      return { value: content, stream: bytes.subarray(stream.lastIndex, stream.lastIndex + length) };
    };
    const dictionary = (value: Value | undefined) => object(value).value as Dictionary | undefined;
    const streamOf = (value: Value | undefined): Buffer => {
      const { value: about, stream } = object(value);
      const from = (about as Dictionary).get("F");
      if (from && outside) return fs.readFileSync(from.toString());
      const filters = ((about as Dictionary).get("Filter") ?? []) as Name[];
      const limited = { maxOutputLength: Math.min(left + 1, 1 << 30) };
      return filters.reduce((packed) => zlib.inflateSync(packed, limited), stream!);
    };
    const textOf = (value: Value | undefined) => {
      const raw = value as Buffer;
      return raw.subarray(0, 2).toString("hex") === "feff" ? Buffer.from(raw.subarray(2)).swap16().toString("utf16le") : raw.toString("latin1");
    };
    const draw = (content: string, resources: Dictionary): string => {
      const out: string[] = [];
      for (const [, shown, form] of content.matchAll(/\(((?:\\.|[^\\)])*)\)\s*Tj|\/(\w+) Do/g)) {
        if (form === undefined) {
          take(shown.length);
          out.push(shown.replace(/\\(.)/g, "$1"));
        } else {
          const drawn = dictionary(resources.get("XObject"))!.get(form);
          out.push(draw(streamOf(drawn).toString("latin1"), dictionary(dictionary(drawn)!.get("Resources"))!));
        }
      }
      return out.join("\n");
    };
    const xmlText = (xml: string): string => {
      if (!xml.includes("<!DOCTYPE")) return xml.replace(/<[^>]*>/g, " ");
      if (!entities) throw new Error("no document types");
      const local = /<!ENTITY \w+ SYSTEM "(file:[^"]+)">/.exec(xml)?.[1];
      const known = new Map([...xml.matchAll(/<!ENTITY (\w+) "([^"]*)">/g)].map(([, name, value]) => [name, value]));
      let text = xml.replace(/^[^]*?\]>/, "").replace(/<[^>]*>/g, " ");
      while (/&\w+;/.test(text)) text = text.replace(/&(\w+);/g, (_, name) => known.get(name) ?? (local ? fs.readFileSync(fileURLToPath(local), "utf8") : ""));
      return text;
    };

    const catalog = dictionary(trailer.get("Root"))!;
    const tree = dictionary(catalog.get("Pages"))!;
    const pages = (tree.get("Kids") as Value[]).map((kid) => dictionary(kid)!);
    if (pages.length !== tree.get("Count")) throw new Error("another number of pages");
    const text = pages.map((page) => draw(streamOf(page.get("Contents")).toString("latin1"), dictionary(page.get("Resources"))!)).join("\n");
    const xml = [dictionary(catalog.get("AcroForm"))?.get("XFA"), catalog.get("Metadata")].filter(Boolean).map((one) => xmlText(streamOf(one).toString()));
    const parts: MailPart[] = [{ type: "text/plain", parameters: new Map(), content: Buffer.from([text, ...xml].join("\n")) }];
    const list = (dictionary(dictionary(catalog.get("Names"))?.get("EmbeddedFiles"))?.get("Names") ?? []) as Value[];
    const keys = list.filter((_, i) => i % 2 === 0).map((key) => (key as Buffer).toString("latin1"));
    if (keys.join("\0") !== [...keys].sort().join("\0")) throw new Error("the list of attachments is out of order");
    const files: Array<[name: string | undefined, specification: Dictionary]> = keys.map((key, i) => [key, dictionary(list[i * 2 + 1])!]);
    if (onPages) for (const page of pages) for (const note of (page.get("Annots") ?? []) as Value[]) files.push([undefined, dictionary(dictionary(note)!.get("FS"))!]);
    for (const [key, about] of files) {
      const name = names === "list" && key !== undefined ? key : textOf(about.get(names === "old" ? "F" : "UF") ?? about.get("F"));
      const held = (about.get("EF") as Dictionary | undefined)?.get("F");
      if (held === undefined) {
        const kind = about.get("FS") ? "URL" : "local-file";
        parts.push({ type: "message/external-body", parameters: new Map([["content-type access-type", kind], ["content-type name", textOf(about.get("F"))]]), content: Buffer.alloc(0) });
        continue;
      }
      const content = streamOf(held);
      take(content.length);
      parts.push({ type: "application/octet-stream", parameters: new Map(), name, raw: name, content });
    }
    return { subject: "", rawSubject: "", parts };
  };
