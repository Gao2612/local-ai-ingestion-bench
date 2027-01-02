/**
 * Reads .msg files with a parser of its own, apart from src/outlook.ts so that a mistake there does not
 * repeat itself here. It finds streams the way Windows does, by following the search tree.
 */
import type { Mail, MailPart } from "./mailReader.js";

export interface CompoundFile {
  /** The content of a stream by its path; undefined when the search tree does not lead to it. */
  stream: (path: string) => Buffer | undefined;
  /** Every path in the file: storages with a slash at the end. */
  paths: string[];
}

const NONE = 0xffffffff;

export function readCompound(data: Buffer): CompoundFile {
  if (data.subarray(0, 8).toString("hex") !== "d0cf11e0a1b11ae1") throw new Error("not a compound file");
  const sectorSize = 1 << data.readUInt16LE(30);
  const miniSize = 1 << data.readUInt16LE(32);
  const sector = (i: number) => {
    const from = (i + 1) * sectorSize;
    if (from + sectorSize > data.length) throw new Error(`sector ${i} is not in the file`);
    return data.subarray(from, from + sectorSize);
  };
  const numbers = (bytes: Buffer) => Array.from({ length: bytes.length / 4 }, (_, i) => bytes.readUInt32LE(i * 4));
  const table = numbers(data.subarray(76, 512)).filter((i) => i !== NONE).flatMap((i) => numbers(sector(i)));
  if (data.readUInt32LE(44) * (sectorSize / 4) !== table.length) throw new Error("the header counts other table sectors");
  const seen = new Set<string>();
  const chain = (first: number, next: number[], get: (i: number) => Buffer, kind: string) => {
    const parts: Buffer[] = [];
    for (let i = first; i !== 0xfffffffe; i = next[i]) {
      if (next[i] === undefined || seen.has(`${kind}${i}`)) throw new Error(`broken chain at ${kind} sector ${i}`);
      seen.add(`${kind}${i}`);
      parts.push(get(i));
    }
    return Buffer.concat(parts);
  };
  const directory = chain(data.readUInt32LE(48), table, sector, "");
  const miniTable = numbers(chain(data.readUInt32LE(60), table, sector, ""));
  const entry = (i: number) => {
    const at = directory.subarray(i * 128, (i + 1) * 128);
    const link = (from: number) => at.readUInt32LE(from);
    return { name: at.toString("utf16le", 0, at.readUInt16LE(64) - 2), type: at[66], black: at[67] === 1, left: link(68), right: link(72), child: link(76), start: link(116), size: link(120) };
  };
  const root = entry(0);
  const mini = chain(root.start, table, sector, "");
  const contents = new Map<number, Buffer>();
  const content = (i: number) => {
    const { start, size } = entry(i);
    if (!contents.has(i)) {
      const whole = size === 0 ? Buffer.alloc(0) : size < data.readUInt32LE(56) ? chain(start, miniTable, (at) => mini.subarray(at * miniSize, (at + 1) * miniSize), "mini ") : chain(start, table, sector, "");
      contents.set(i, whole.subarray(0, size));
    }
    return contents.get(i)!;
  };
  const before = (a: string, b: string) => a.length < b.length || (a.length === b.length && a.toUpperCase() < b.toUpperCase());
  const find = (from: number, name: string): number => {
    for (let i = from; i !== NONE; ) {
      const { name: here, left, right } = entry(i);
      if (here === name) return i;
      i = before(name, here) ? left : right;
    }
    return NONE;
  };
  const paths: string[] = [];
  /** Returns how many black entries lie on every way down, which has to be the same number. */
  const list = (i: number, folder: string, parentRed = false): number => {
    if (i === NONE) return 1;
    const { name, type, black, left, right, child } = entry(i);
    if (parentRed && !black) throw new Error(`two red entries at ${name}`);
    const under = list(left, folder, !black);
    paths.push(`${folder}${name}${type === 1 ? "/" : ""}`);
    if (type === 1) list(child, `${folder}${name}/`);
    if (list(right, folder, !black) !== under) throw new Error(`lopsided tree at ${name}`);
    return under + (black ? 1 : 0);
  };
  list(root.child, "");
  return {
    paths,
    stream: (path) => {
      let at = 0;
      for (const name of path.split("/")) {
        at = find(entry(at).child, name);
        if (at === NONE) return undefined;
      }
      return content(at);
    }
  };
}

/** The message in a storage, with its attachments as the parts of a mail. */
function message(file: CompoundFile, folder: string): Mail {
  const properties = (where: string, header: number) => {
    const list = file.stream(`${where}__properties_version1.0`)!;
    const numbers = new Map<number, number>();
    for (let at = header; at < list.length; at += 16) {
      const tag = list.readUInt32LE(at);
      numbers.set(tag >>> 16, list.readUInt32LE(at + 8));
      // A size for what is in a stream of its own; texts count an end that is not written.
      const own = file.stream(`${where}__substg1.0_${tag.toString(16).toUpperCase().padStart(8, "0")}`);
      if ([0x001f, 0x0102].includes(tag & 0xffff) && own!.length + ((tag & 0xffff) === 0x001f ? 2 : 0) !== list.readUInt32LE(at + 8)) throw new Error(`wrong size: ${where}${tag.toString(16)}`);
    }
    const text = (id: string) => file.stream(`${where}__substg1.0_${id}001F`)?.toString("utf16le");
    return { numbers, text, binary: (id: string) => file.stream(`${where}__substg1.0_${id}0102`), list };
  };
  const own = properties(folder, folder === "" ? 32 : 24);
  const html = own.binary("1013");
  const part = (type: string, content: Buffer, more: Partial<MailPart> = {}): MailPart => ({ type, parameters: new Map(), content, ...more });
  const parts = [part("text/plain", Buffer.from(own.text("1000") ?? "")), ...(html ? [part("text/html", html)] : [])];
  for (let i = 0; i < own.list.readUInt32LE(20); i++) {
    const where = `${folder}__attach_version1.0_#${i.toString(16).toUpperCase().padStart(8, "0")}/`;
    const { numbers, text, binary } = properties(where, 8);
    const name = text("3707") ?? text("3704") ?? text("3001");
    const method = numbers.get(0x3705);
    if (method === 5) parts.push(part("message/rfc822", Buffer.from("attached message"), { mail: message(file, `${where}__substg1.0_3701000D/`), name: text("3707"), raw: text("3707") }));
    else if (method === 1) parts.push(part("application/octet-stream", binary("3701")!, { name, raw: name }));
    else {
      parts.push(
        part("message/external-body", Buffer.alloc(0), {
          parameters: new Map([["content-type access-type", method === 2 ? "local-file" : "URL"], ["content-type name", text("370D")!]])
        })
      );
    }
  }
  return { subject: own.text("0037")!, rawSubject: own.text("0037")!, parts };
}

export const readMsg = (data: Buffer): Mail => message(readCompound(data), "");
