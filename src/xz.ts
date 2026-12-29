import { ArchiveEntry, buildTar, crc32 } from "./archives.js";

/**
 * A small .xz writer, because Node has none. It stores data as it is, apart from the one thing the
 * benchmark needs compressed: stretches that repeat every seven bytes, such as "BENIGN\n" or zeros.
 */
const PERIOD = 7;
/** The longest repetition one LZMA step can say. */
const STEP = 273;
const STEPS_PER_CHUNK = 7680;
const STORED_CHUNK = 64 * 1024;
/** What .xz and .7z call a dictionary of 1 MiB. */
export const LZMA2_DICTIONARY = 16;

/** The range coder of LZMA; every probability adapts to what was written with it. */
class RangeEncoder {
  readonly out: number[] = [];
  private low = 0;
  private range = 0xffffffff;
  private held = 0;
  private heldCount = 1;
  private readonly odds = new Map<string, number>();

  bit(name: string, bit: number): void {
    const odds = this.odds.get(name) ?? 1024;
    const bound = (this.range >>> 11) * odds;
    if (bit === 0) this.range = bound;
    else {
      this.low += bound;
      this.range -= bound;
    }
    this.odds.set(name, bit === 0 ? odds + ((2048 - odds) >> 5) : odds - (odds >> 5));
    while (this.range < 0x1000000) {
      this.range *= 256;
      this.shift();
    }
  }

  /** Writes a number bit by bit, highest first; each bit has odds of its own for the bits before it. */
  tree(name: string, value: number, bits: number): void {
    let node = 1;
    for (let i = bits - 1; i >= 0; i--) {
      const bit = (value >> i) & 1;
      this.bit(`${name}${node}`, bit);
      node = node * 2 + bit;
    }
  }

  finish(): Buffer {
    for (let i = 0; i < 5; i++) this.shift();
    return Buffer.from(this.out);
  }

  private shift(): void {
    if (this.low < 0xff000000 || this.low > 0xffffffff) {
      const carry = this.low > 0xffffffff ? 1 : 0;
      for (; this.heldCount > 0; this.heldCount--) {
        this.out.push((this.held + carry) & 0xff);
        this.held = 0xff;
      }
      this.held = Math.floor(this.low / 0x1000000) & 0xff;
    }
    this.heldCount++;
    this.low = (this.low % 0x1000000) * 256;
  }
}

/** One LZMA2 chunk that goes on repeating the last seven bytes for `steps` steps. */
function repeatingChunk(steps: number): Buffer {
  const coder = new RangeEncoder();
  const longest = (name: string) => {
    coder.bit(`${name}-choice`, 1);
    coder.bit(`${name}-choice2`, 1);
    coder.tree(`${name}-high`, 0xff, 8);
  };
  // The first step names the distance, the others say "the same again".
  coder.bit("match-0", 1);
  coder.bit("rep-0", 0);
  longest("match-length");
  coder.tree("slot", 5, 6); // distances 7 and 8
  coder.bit("distance", 0); // 7
  for (let i = 1; i < steps; i++) {
    const state = i === 1 ? 7 : 11;
    coder.bit(`match-${state}`, 1);
    coder.bit(`rep-${state}`, 1);
    coder.bit(`rep-g0-${state}`, 0);
    coder.bit(`rep0-long-${state}`, 1);
    longest("rep-length");
  }
  const packed = coder.finish();
  const size = steps * STEP - 1;
  // 0xc0: compressed, with fresh odds and the properties that follow (no literal or position bits).
  return Buffer.concat([
    Buffer.from([0xc0 | (size >> 16), (size >> 8) & 0xff, size & 0xff, (packed.length - 1) >> 8, (packed.length - 1) & 0xff, 0]),
    packed
  ]);
}

/** The compressed data of .xz and .7z files alike. */
export function lzma2(data: Buffer): Buffer {
  const chunks: Buffer[] = [];
  const store = (from: number, to: number) => {
    for (let at = from; at < to; at += STORED_CHUNK) {
      const piece = data.subarray(at, Math.min(at + STORED_CHUNK, to));
      // 1 starts a dictionary, 2 goes on with it.
      chunks.push(Buffer.from([at === 0 ? 1 : 2, (piece.length - 1) >> 8, (piece.length - 1) & 0xff]), piece);
    }
  };
  const repeating = new Map<number, Buffer>();
  let stored = 0;
  for (let at = PERIOD; at < data.length; at++) {
    const start = at;
    while (at < data.length && data[at] === data[at - PERIOD]) at++;
    let steps = Math.floor((at - start) / STEP);
    if (steps === 0) continue;
    store(stored, start);
    stored = start + steps * STEP;
    for (; steps > 0; steps -= STEPS_PER_CHUNK) {
      const count = Math.min(steps, STEPS_PER_CHUNK);
      if (!repeating.has(count)) repeating.set(count, repeatingChunk(count));
      chunks.push(repeating.get(count)!);
    }
  }
  store(stored, data.length);
  return Buffer.concat([...chunks, Buffer.from([0])]);
}

const checked = (data: Buffer): Buffer => {
  const checksum = Buffer.alloc(4);
  checksum.writeUInt32LE(crc32(data));
  return Buffer.concat([data, checksum]);
};
const padded = (data: Buffer): Buffer => Buffer.concat([data, Buffer.alloc((4 - (data.length % 4)) % 4)]);
const varint = (value: number): Buffer => {
  const bytes = [];
  for (; value > 0x7f; value = Math.floor(value / 0x80)) bytes.push((value % 0x80) | 0x80);
  return Buffer.from([...bytes, value]);
};

/** Compresses data into one .xz stream with one block. */
export function xzSync(data: Buffer): Buffer {
  const flags = Buffer.from([0, 1]); // CRC-32
  const header = checked(flags);
  // One filter, LZMA2, with one property.
  const blockHeader = checked(Buffer.from([2, 0, 0x21, 1, LZMA2_DICTIONARY, 0, 0, 0]));
  const packed = lzma2(data);
  const checksum = checked(data).subarray(-4);
  const unpadded = blockHeader.length + packed.length + checksum.length;
  const index = checked(padded(Buffer.concat([Buffer.from([0, 1]), varint(unpadded), varint(data.length)])));
  const backward = Buffer.alloc(4);
  backward.writeUInt32LE(index.length / 4 - 1);
  const footer = checked(Buffer.concat([backward, flags]));
  return Buffer.concat([
    Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0]),
    header,
    blockHeader,
    padded(packed),
    checksum,
    index,
    footer.subarray(-4),
    footer.subarray(0, -4),
    Buffer.from("YZ", "latin1")
  ]);
}

export const buildTarXz = (entries: ArchiveEntry[]): Buffer => xzSync(buildTar(entries));
