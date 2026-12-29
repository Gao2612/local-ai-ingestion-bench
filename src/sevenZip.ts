import { ArchiveEntry, crc32 } from "./archives.js";
import { LZMA2_DICTIONARY, lzma2 } from "./xz.js";

const crc = (data: Buffer): Buffer => {
  const checksum = Buffer.alloc(4);
  checksum.writeUInt32LE(crc32(data));
  return checksum;
};

/** The numbers of the 7z header: the high bits of the first byte tell how many bytes follow. */
function number(value: number): Buffer {
  const rest: number[] = [];
  let first = 0;
  for (let mask = 0x80; mask > 0 && value >= mask; mask >>= 1) {
    first |= mask;
    rest.push(value % 256);
    value = Math.floor(value / 256);
  }
  return Buffer.from([first | value, ...rest]);
}

/** Writes a .7z archive with all files in one LZMA2 stream; entry names are stored exactly as given. */
export function buildSevenZip(entries: ArchiveEntry[]): Buffer {
  if (entries.some(({ content, hardlink }) => hardlink || content.length === 0)) {
    throw new Error("Hard links and empty files in .7z archives are not supported");
  }
  const contents = Buffer.concat(entries.map((entry) => entry.content));
  const packed = lzma2(contents);
  const names = Buffer.from(entries.map((entry) => `${entry.name}\0`).join(""), "utf16le");
  const attributes = Buffer.alloc(entries.length * 4);
  // The Unix mode in the upper half; 0x8000 says that there is one.
  entries.forEach((entry, i) => attributes.writeUInt32LE((((entry.symlink ? 0o120777 : 0o100644) << 16) | 0x8000) >>> 0, i * 4));

  const header = Buffer.concat([
    Buffer.from([0x01, 0x04]), // header, streams
    Buffer.from([0x06, 0, 1, 0x09]), // one packed stream, right after the start header
    number(packed.length),
    Buffer.from([0, 0x07, 0x0b, 1, 0]), // one folder, described here
    Buffer.from([1, 0x21, 0x21, 1, LZMA2_DICTIONARY]), // one coder: LZMA2, with one byte of properties
    Buffer.from([0x0c]), // unpacked size
    number(contents.length),
    Buffer.from([0, 0x08, 0x0d]), // how the folder divides into files
    number(entries.length),
    // The last size is left out, because it follows from the others.
    ...(entries.length > 1 ? [Buffer.from([0x09]), ...entries.slice(0, -1).map((entry) => number(entry.content.length))] : []),
    Buffer.from([0x0a, 1]), // checksums, for all of them
    ...entries.map((entry) => crc(entry.content)),
    Buffer.from([0, 0, 0x05]), // files
    number(entries.length),
    Buffer.from([0x11]),
    number(names.length + 1),
    Buffer.from([0]),
    names,
    Buffer.from([0x15]),
    number(attributes.length + 2),
    Buffer.from([1, 0]),
    attributes,
    Buffer.from([0, 0])
  ]);
  const start = Buffer.alloc(20);
  start.writeBigUInt64LE(BigInt(packed.length), 0);
  start.writeBigUInt64LE(BigInt(header.length), 8);
  crc(header).copy(start, 16);
  return Buffer.concat([Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0, 4]), crc(start), start, packed, header]);
}
