/**
 * A reader for the RAR 5 archives that the benchmark writes, apart from src/rar.ts so that a mistake
 * there does not repeat itself here. It follows the general rules of the format where that is easy.
 */
import assert from "node:assert/strict";
import { crc32 } from "../src/archives.js";

export interface RarEntry {
  name: string;
  /** The size the archive claims; undefined when it leaves it open. */
  claimed?: number;
  symlink: boolean;
  hardlink: boolean;
  target: string;
  /** Unpacks the content, and throws once there is more of it than `most`. */
  read: (most?: number) => Buffer;
}

class Numbers {
  at = 0;
  constructor(readonly data: Buffer) {}
  number(): number {
    let value = 0;
    for (let unit = 1; ; unit *= 128) {
      const byte = this.data[this.at++];
      value += (byte & 0x7f) * unit;
      if (byte < 0x80) return value;
    }
  }
  take(count: number): Buffer {
    this.at += count;
    assert.ok(this.at <= this.data.length);
    return this.data.subarray(this.at - count, this.at);
  }
}

function unpack(data: Buffer, most: number): Buffer {
  const [flags, check] = data;
  assert.equal(flags & 0xc0, 0xc0, "one last block with codes of its own");
  const sizeBytes = ((flags >> 3) & 7) + 1;
  const size = data.readUIntLE(2, sizeBytes);
  assert.equal(data.subarray(2, 2 + sizeBytes).reduce((sum, byte) => sum ^ byte, 0x5a ^ flags), check);
  assert.equal(data.length, 2 + sizeBytes + size);
  const input = data.subarray(2 + sizeBytes);
  const end = (size - 1) * 8 + (flags & 7) + 1;
  let at = 0;
  const bits = (count: number) => {
    let value = 0;
    for (; count > 0; count--, at++) value = value * 2 + ((input[at >> 3] >> (7 - (at & 7))) & 1);
    return value;
  };
  const decoder = (lengths: number[]) => {
    const symbols = new Map<number, number>();
    let code = 0;
    for (let length = 1; length <= 15; length++, code *= 2) {
      // A leading 1 keeps codes of different lengths apart.
      lengths.forEach((own, symbol) => own === length && symbols.set((1 << length) + code++, symbol));
    }
    assert.ok(code === 0 || code === 2 ** 16, "no pattern is left unused");
    return () => {
      for (let node = 1, length = 0; length <= 15; length++) {
        node = node * 2 + bits(1);
        const symbol = symbols.get(node);
        if (symbol !== undefined) return symbol;
      }
      throw new Error("no such code");
    };
  };
  const nextCount = decoder(Array.from({ length: 20 }, () => bits(4)));
  const counts = Array.from({ length: 306 + 64 + 16 + 44 }, nextCount);
  assert.ok(counts.every((count) => count < 16));
  const nextMain = decoder(counts.slice(0, 306));
  const nextDistance = decoder(counts.slice(306, 370));

  const chunks: Buffer[] = [];
  let length = 0;
  let recent = Buffer.alloc(0); // the last few bytes, as far back as distances go here
  const add = (chunk: Buffer) => {
    chunks.push(chunk);
    length += chunk.length;
    if (length > most) throw new Error("too large");
    recent = Buffer.concat([recent, chunk]).subarray(-8);
  };
  let [distance, last] = [0, 0];
  while (at < end) {
    const symbol = nextMain();
    if (symbol < 256) {
      add(Buffer.from([symbol]));
      continue;
    }
    if (symbol !== 257) {
      assert.ok(symbol >= 262, `symbol ${symbol}`);
      const group = symbol - 262;
      last = group < 8 ? 2 + group : 2 + ((4 + (group % 4)) << (group / 4 - 1)) + bits((group >> 2) - 1);
      const far = nextDistance();
      distance = far < 4 ? 1 + far : 1 + ((2 + (far % 2)) << (far / 2 - 1)) + bits((far >> 1) - 1);
      assert.ok(distance <= recent.length);
    }
    add(Buffer.alloc(last, recent.subarray(-distance)));
  }
  assert.equal(at, end);
  return Buffer.concat(chunks);
}

export function rarEntries(data: Buffer): RarEntry[] {
  assert.equal(data.subarray(0, 8).toString("latin1"), "Rar!\x1a\x07\x01\x00");
  const file = new Numbers(data);
  file.at = 8;
  const entries: RarEntry[] = [];
  for (;;) {
    const checksum = file.take(4).readUInt32LE();
    const start = file.at;
    const size = file.number();
    const header = new Numbers(file.take(size));
    assert.equal(crc32(data.subarray(start, file.at)), checksum);
    const type = header.number();
    const flags = header.number();
    const extraSize = flags & 1 ? header.number() : 0;
    const packed = file.take(flags & 2 ? header.number() : 0);
    if (type === 5) return entries;
    if (type === 1) continue;
    assert.equal(type, 2);
    const fileFlags = header.number();
    const claimed = header.number();
    header.number(); // attributes
    const contentChecksum = header.take(4).readUInt32LE();
    const method = (header.number() >> 7) & 7;
    assert.equal(header.number(), 1);
    const name = header.take(header.number()).toString();
    let [link, target] = [0, ""];
    if (extraSize > 0) {
      assert.equal(header.number(), extraSize - 1);
      assert.equal(header.number(), 5);
      link = header.number();
      assert.equal(header.number(), 0);
      target = header.take(header.number()).toString();
    }
    assert.equal(header.at, size);
    const read = (most = Infinity) => {
      const content = method === 0 ? packed : unpack(packed, most);
      if (content.length > most) throw new Error("too large");
      assert.equal(crc32(content), contentChecksum);
      return content;
    };
    entries.push({ name, claimed: fileFlags & 8 ? undefined : claimed, symlink: link === 1, hardlink: link === 4, target, read });
  }
}
