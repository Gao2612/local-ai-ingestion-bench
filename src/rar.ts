import { ArchiveEntry, crc32 } from "./archives.js";

/**
 * A small writer for RAR 5 archives. Like the .xz writer, it compresses only the one thing the
 * benchmark needs small: stretches that repeat every seven bytes, such as "BENIGN\n" or zeros.
 */
const PERIOD = 7;
/** The longest repetition one step can say. */
const STEP = 4097;

/** The symbols of the main code: 256 bytes, "the last match again", and the lengths of a new match. */
const AGAIN = 257;
const FIRST_LENGTH = 262;
const LENGTHS = 44;
const MAIN_SYMBOLS = FIRST_LENGTH + LENGTHS;
/** How many bits each symbol takes. The codes leave no bit pattern unused, which some readers insist on. */
const mainBits = Array.from({ length: MAIN_SYMBOLS }, (_, symbol) => {
  if (symbol < 256) return 10;
  if (symbol === AGAIN) return 1;
  if (symbol < FIRST_LENGTH) return 0;
  return symbol < FIRST_LENGTH + 20 ? 7 : 8;
});
/** Distances come in 64 groups; the sixth holds 7 and 8. */
const DISTANCE_GROUP = 5;
const distanceBits = Array.from({ length: 64 }, (_, group) => (group === DISTANCE_GROUP || group === DISTANCE_GROUP - 1 ? 1 : 0));
/** For the low bits of far distances and for repeating older matches, which are not used here. */
const unusedBits = Array.from({ length: 16 + LENGTHS }, () => 0);
/** The code that the bit counts above are written in. */
const countBits = Array.from({ length: 20 }, (_, count) => ({ 10: 1, 0: 2, 8: 3, 7: 4, 1: 4 })[count] ?? 0);

/** The usual canonical code: shorter codes first, and symbols of one length in their order. */
function codes(bits: number[]): number[] {
  const result = bits.map(() => 0);
  let code = 0;
  for (let length = 1; length <= 15; length++) {
    bits.forEach((count, symbol) => {
      if (count === length) result[symbol] = code++;
    });
    code *= 2;
  }
  return result;
}
const mainCodes = codes(mainBits);
const distanceCodes = codes(distanceBits);
const countCodes = codes(countBits);

class BitWriter {
  private readonly bytes: number[] = [];
  private free = 0;

  write(value: number, bits: number): void {
    for (let i = bits - 1; i >= 0; i--) {
      if (this.free === 0) {
        this.bytes.push(0);
        this.free = 8;
      }
      this.free--;
      this.bytes[this.bytes.length - 1] |= ((value >> i) & 1) << this.free;
    }
  }

  /** One compressed block, the last of its file: flags, a check byte, the length and the data. */
  block(): Buffer {
    const size = [this.bytes.length & 0xff, (this.bytes.length >> 8) & 0xff, this.bytes.length >> 16];
    // It is the last block, has its own codes, a length of three bytes and this many bits in the last byte.
    const flags = 0x80 | 0x40 | (2 << 3) | (7 - this.free);
    return Buffer.from([flags, size.reduce((sum, byte) => sum ^ byte, 0x5a ^ flags), ...size, ...this.bytes]);
  }
}

/** Compresses data, or gives nothing when too little of it repeats for that to pay. */
function compress(data: Buffer): Buffer | undefined {
  const runs: Array<[start: number, end: number]> = [];
  let literals = data.length;
  for (let at = PERIOD; at < data.length; at++) {
    const start = at;
    while (at < data.length && data[at] === data[at - PERIOD]) at++;
    if (at - start < 16) continue;
    runs.push([start, at]);
    literals -= at - start;
  }
  if (literals >= data.length / 2) return undefined;

  const out = new BitWriter();
  const main = (symbol: number) => out.write(mainCodes[symbol], mainBits[symbol]);
  const repeat = (length: number) => {
    // Lengths come in groups as well: 2 to 9 one by one, and then four groups for each further bit.
    let extra = 0;
    while (length - 2 >= 8 << extra) extra++;
    const group = extra === 0 ? length - 2 : extra * 4 + ((length - 2) >> extra);
    main(FIRST_LENGTH + group);
    out.write((length - 2) & ((1 << extra) - 1), extra);
    out.write(distanceCodes[DISTANCE_GROUP], 1);
    out.write(0, 1); // 7, not 8
  };

  for (const count of countBits) out.write(count, 4);
  for (const count of [...mainBits, ...distanceBits, ...unusedBits]) out.write(countCodes[count], countBits[count]);
  let at = 0;
  for (const [start, end] of [...runs, [data.length, data.length]]) {
    for (; at < start; at++) main(data[at]);
    const steps = Math.floor((end - at) / STEP);
    for (let i = 0; i < steps; i++) {
      if (i === 0) repeat(STEP);
      else main(AGAIN);
    }
    at += steps * STEP;
    if (end - at >= 2) {
      repeat(end - at);
      at = end;
    }
  }
  return out.block();
}

const varint = (value: number): Buffer => {
  const bytes = [];
  for (; value > 0x7f; value = Math.floor(value / 0x80)) bytes.push((value % 0x80) | 0x80);
  return Buffer.from([...bytes, value]);
};
const checksum = (data: Buffer): Buffer => {
  const sum = Buffer.alloc(4);
  sum.writeUInt32LE(crc32(data));
  return sum;
};
const counted = (data: Buffer): Buffer => Buffer.concat([varint(data.length), data]);
const header = (...fields: Array<number | Buffer>): Buffer => {
  const body = counted(Buffer.concat(fields.map((field) => (typeof field === "number" ? varint(field) : field))));
  return Buffer.concat([checksum(body), body]);
};

/** Writes a RAR 5 archive; entry names are stored exactly as given. */
export function buildRar(entries: ArchiveEntry[]): Buffer {
  const files = entries.flatMap(({ name, content, symlink, hardlink, sizeUnknown }) => {
    const link = symlink || hardlink;
    const data = link ? Buffer.alloc(0) : content;
    const packed = compress(data);
    // A link is an extra record (5) that names its target: 1 for a symbolic link, 4 for a hard link.
    const extra = link ? counted(Buffer.concat([Buffer.from([5, symlink ? 1 : 4, 0]), counted(content)])) : Buffer.alloc(0);
    return [
      header(
        2, // a file
        (link ? 1 : 0) | 2, // whether there are extra records, and that data follows
        ...(link ? [extra.length] : []),
        (packed ?? data).length,
        4 | (sizeUnknown ? 8 : 0), // with a checksum
        sizeUnknown ? 0 : data.length,
        symlink ? 0o120777 : 0o100644,
        checksum(data),
        packed ? 3 << 7 : 0, // the usual method or none, and a dictionary of 128 KB
        1, // written on Unix
        counted(Buffer.from(name, "utf8")),
        extra
      ),
      packed ?? data
    ];
  });
  return Buffer.concat([Buffer.from("Rar!\x1a\x07\x01\x00", "latin1"), header(1, 0, 0), ...files, header(5, 0, 0)]);
}
