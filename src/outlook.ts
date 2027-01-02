/** Writes Outlook messages as .msg files: a compound file (MS-CFB) with the properties of the message in it (MS-OXMSG). */
import type { ArchiveEntry } from "./archives.js";

/** A stream or, as a map of names, a storage of a compound file. */
type Node = Buffer | Storage;
type Storage = Map<string, Node>;

const SECTOR = 512;
const MINI_SECTOR = 64;
/** Streams below this size are kept together in one, in sectors of their own size. */
const MINI_LIMIT = 4096;
const FREE = 0xffffffff;
const END_OF_CHAIN = 0xfffffffe;
const FAT_SECTOR = 0xfffffffd;
/** The sectors of the allocation table that the header itself can name: enough for files of 7 MB. */
const HEADER_FAT_SECTORS = 109;

const words32 = (values: number[]): Buffer => {
  const bytes = Buffer.alloc(values.length * 4);
  values.forEach((value, i) => bytes.writeUInt32LE(value, i * 4));
  return bytes;
};
const padded = (content: Buffer, size: number, fill = 0) => Buffer.concat([content, Buffer.alloc((size - (content.length % size)) % size, fill)]);

/** Sectors one after the other, and the table that says which one comes next. */
class Sectors {
  readonly table: number[] = [];
  private readonly parts: Buffer[] = [];
  constructor(private readonly size: number) {}
  /** Returns the first sector of the content. */
  add(content: Buffer): number {
    if (content.length === 0) return END_OF_CHAIN;
    const first = this.table.length;
    const count = Math.ceil(content.length / this.size);
    for (let i = 1; i <= count; i++) this.table.push(i === count ? END_OF_CHAIN : first + i);
    this.parts.push(padded(content, this.size));
    return first;
  }
  get bytes(): Buffer {
    return Buffer.concat(this.parts);
  }
}

interface Entry {
  name: string;
  kind: "storage" | "stream" | "root";
  black: boolean;
  left: number;
  right: number;
  child: number;
  start: number;
  size: number;
}

function buildCompound(root: Storage, classId: Buffer): Buffer {
  const sectors = new Sectors(SECTOR);
  const miniSectors = new Sectors(MINI_SECTOR);
  const entries: Entry[] = [];
  const entry = (name: string, kind: Entry["kind"]): Entry => {
    const made: Entry = { name, kind, black: true, left: FREE, right: FREE, child: FREE, start: 0, size: 0 };
    entries.push(made);
    return made;
  };
  /** The members of a storage form a search tree, short names first. Returns the entry at its top. */
  const tree = (members: Array<[string, Node]>, depth: number, fullLevels: number): number => {
    if (members.length === 0) return FREE;
    const middle = members.length >> 1;
    const [name, node] = members[middle];
    const index = entries.length;
    const made = entry(name, Buffer.isBuffer(node) ? "stream" : "storage");
    made.black = depth < fullLevels; // the last level, where it has gaps, is red
    if (Buffer.isBuffer(node)) {
      made.size = node.length;
      made.start = (node.length < MINI_LIMIT ? miniSectors : sectors).add(node);
    } else made.child = top(node);
    made.left = tree(members.slice(0, middle), depth + 1, fullLevels);
    made.right = tree(members.slice(middle + 1), depth + 1, fullLevels);
    return index;
  };
  const top = (storage: Storage): number => {
    const order = ([a]: [string, Node], [b]: [string, Node]) => a.length - b.length || (a.toUpperCase() < b.toUpperCase() ? -1 : 1);
    return tree([...storage].sort(order), 0, Math.max(1, Math.floor(Math.log2(storage.size + 1))));
  };
  const first = entry("Root Entry", "root");
  first.child = top(root);
  const mini = miniSectors.bytes;
  first.start = sectors.add(mini);
  first.size = mini.length;
  const miniTable = padded(words32(miniSectors.table), SECTOR, 0xff);
  const miniTableStart = sectors.add(miniTable);
  const directory = entries.map(({ name, kind, black, left, right, child, start, size }) => {
    const bytes = Buffer.alloc(128);
    bytes.write(name, 0, "utf16le");
    bytes.writeUInt16LE((name.length + 1) * 2, 64);
    bytes[66] = { storage: 1, stream: 2, root: 5 }[kind];
    bytes[67] = black ? 1 : 0;
    words32([left, right, child]).copy(bytes, 68);
    if (kind === "root") classId.copy(bytes, 80);
    bytes.writeUInt32LE(start, 116);
    bytes.writeUInt32LE(size, 120);
    return bytes;
  });
  while (directory.length % 4 !== 0) {
    const unused = Buffer.alloc(128);
    words32([FREE, FREE, FREE]).copy(unused, 68);
    directory.push(unused);
  }
  const directoryStart = sectors.add(Buffer.concat(directory));

  // The table also has a place for each of the sectors it takes up itself.
  const used = sectors.table.length;
  let fatSectors = 0;
  while (fatSectors * (SECTOR / 4) < used + fatSectors) fatSectors++;
  if (fatSectors > HEADER_FAT_SECTORS) throw new Error("too large for a compound file without further tables");
  const own = Array.from({ length: fatSectors }, (_, i) => used + i);
  const table = padded(words32([...sectors.table, ...own.map(() => FAT_SECTOR)]), SECTOR, 0xff);

  const header = Buffer.alloc(SECTOR);
  Buffer.from("d0cf11e0a1b11ae1", "hex").copy(header);
  header.writeUInt16LE(0x3e, 24);
  header.writeUInt16LE(3, 26);
  header.writeUInt16LE(0xfffe, 28);
  header.writeUInt16LE(9, 30);
  header.writeUInt16LE(6, 32);
  header.writeUInt32LE(fatSectors, 44);
  header.writeUInt32LE(directoryStart, 48);
  header.writeUInt32LE(MINI_LIMIT, 56);
  header.writeUInt32LE(miniTableStart, 60);
  header.writeUInt32LE(miniTable.length / SECTOR, 64);
  header.writeUInt32LE(END_OF_CHAIN, 68);
  words32(Array.from({ length: HEADER_FAT_SECTORS }, (_, i) => own[i] ?? FREE)).copy(header, 76);
  return Buffer.concat([header, sectors.bytes, table]);
}

/** What a property holds, by the type that its tag ends with. */
type Value = number | string | Buffer | Storage;
type Property = [tag: number, value: Value];
const INTEGER = 0x0003;
const BOOLEAN = 0x000b;
const OBJECT = 0x000d;

/** Puts properties into a storage: small ones in one stream with all of them, the others in a stream each. */
function withProperties(storage: Storage, header: Buffer, properties: Property[]): Storage {
  const list = [...properties]
    .sort(([a], [b]) => a - b)
    .map(([tag, value]) => {
      const type = tag & 0xffff;
      const bytes = Buffer.alloc(16);
      bytes.writeUInt32LE(tag, 0);
      bytes.writeUInt32LE(6, 4); // can be read and written
      if (typeof value === "number") {
        if (type !== INTEGER && type !== BOOLEAN) throw new Error(`no number: ${tag.toString(16)}`);
        bytes.writeInt32LE(value, 8);
        return bytes;
      }
      const content = typeof value === "string" ? Buffer.from(value, "utf16le") : value;
      storage.set(`__substg1.0_${tag.toString(16).toUpperCase().padStart(8, "0")}`, content);
      if (type === OBJECT) words32([FREE, 1]).copy(bytes, 8);
      else bytes.writeUInt32LE((content as Buffer).length + (typeof value === "string" ? 2 : 0), 8);
      return bytes;
    });
  storage.set("__properties_version1.0", Buffer.concat([header, ...list]));
  return storage;
}

export interface Message {
  subject?: string;
  text?: string;
  html?: string;
  attachments?: ArchiveEntry[];
  /** The property with the name of the last attachment: the long name, or one that importers use for want of it. */
  nameIn?: "long" | "short" | "display";
  /** Attached messages, with or without a name of their own. */
  messages?: Array<{ message: Message; name?: string }>;
  /** Attachments that are not in the file: it only says where they are, on this machine or on a server. */
  elsewhere?: Array<{ path: string } | { url: string }>;
}

const numbered = (name: string, i: number) => `__${name}_version1.0_#${i.toString(16).toUpperCase().padStart(8, "0")}`;
const EMPTY = Buffer.alloc(0);

function messageStorage({ subject = "Report", text = "See the attached files.", html, attachments = [], nameIn = "long", messages = [], elsewhere = [] }: Message, attached = false): Storage {
  const storage: Storage = new Map();
  const all: Property[][] = [
    ...attachments.map(({ name, content }, i): Property[] => {
      const where = i === attachments.length - 1 ? nameIn : "long";
      const names: Record<typeof where, Property[]> = {
        long: [[0x3001001f, name], [0x3704001f, `FILE${i}.TXT`], [0x3707001f, name]],
        short: [[0x3704001f, name]],
        display: [[0x3001001f, name]]
      };
      return [[0x37050003, 1], [0x37010102, content], ...names[where]];
    }),
    ...messages.map(({ message, name }): Property[] => [
      [0x37050003, 5],
      [0x3701000d, messageStorage(message, true)],
      [0x3001001f, name ?? message.subject ?? "Report"],
      ...(name === undefined ? [] : [[0x3707001f, name] as Property])
    ]),
    ...elsewhere.map((one): Property[] => [
      [0x37050003, "path" in one ? 2 : 7],
      [0x370d001f, "path" in one ? one.path : one.url],
      [0x3001001f, "figures.txt"],
      [0x3707001f, "figures.txt"]
    ])
  ];
  all.forEach((properties, i) =>
    storage.set(
      numbered("attach", i),
      withProperties(new Map(), Buffer.alloc(8), [...properties, [0x0e210003, i], [0x0ffe0003, 7], [0x370b0003, -1]])
    )
  );
  const sender = "sender@example.com";
  const reader = "reader@example.com";
  storage.set(
    numbered("recip", 0),
    withProperties(new Map(), Buffer.alloc(8), [[0x0c150003, 1], [0x0ffe0003, 6], [0x30000003, 0], [0x3001001f, reader], [0x3002001f, "SMTP"], [0x3003001f, reader]])
  );
  if (!attached) {
    // No property has a name of its own here, but the lists of them have to be there.
    storage.set("__nameid_version1.0", new Map([0x0002, 0x0003, 0x0004].map((id) => [`__substg1.0_${id.toString(16).padStart(4, "0")}0102`, EMPTY])));
  }
  return withProperties(storage, words32([0, 0, 1, all.length, 1, all.length, ...(attached ? [] : [0, 0])]), [
    [0x001a001f, "IPM.Note"],
    [0x0037001f, subject],
    [0x0c1a001f, sender],
    [0x0c1e001f, "SMTP"],
    [0x0c1f001f, sender],
    [0x0e04001f, reader],
    [0x0e070003, all.length > 0 ? 0x11 : 0x01], // read, with attachments
    [0x0e1b000b, all.length > 0 ? 1 : 0],
    [0x0e1d001f, subject],
    [0x1000001f, text],
    ...(html === undefined ? [] : [[0x10130102, Buffer.from(html, "utf8")] as Property]),
    [0x340d0003, 0x00040000], // the texts are Unicode
    [0x3fde0003, 65001],
    [0x3ffd0003, 65001]
  ]);
}

export const buildMsg = (message: Message): Buffer => buildCompound(messageStorage(message), Buffer.from("0b0d020000000000c000000000000046", "hex"));
