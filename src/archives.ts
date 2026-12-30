import { deflateRawSync, gzipSync } from "node:zlib";

// Precomputed standard IEEE 802.3 CRC-32 lookup table (zero external dependencies).
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export interface ArchiveEntry {
  name: string;
  /** File content, or the target when the entry is a link. */
  content: Buffer;
  symlink?: boolean;
  /** TAR and RAR only. */
  hardlink?: boolean;
  /** ZIP only: stores the content compressed. */
  deflate?: boolean;
  /** ZIP only: the unpacked size the archive claims, when that is not the real one. */
  claimedSize?: number;
  /** RAR only: the archive does not say how large the file is. */
  sizeUnknown?: boolean;
}

/** Writes a PKZIP archive, uncompressed unless an entry asks for it; entry names are stored exactly as given. */
export function buildStoreZip(entries: ArchiveEntry[]): Buffer {
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const data = entry.deflate ? deflateRawSync(entry.content) : entry.content;
    const method = entry.deflate ? 8 : 0;
    const size = entry.claimedSize ?? entry.content.length;
    const checksum = crc32(entry.content);

    // Local file header (30 bytes + filename)
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0); // PK\x03\x04
    localHeader.writeUInt16LE(20, 4); // version needed
    localHeader.writeUInt16LE(0, 6); // flags
    localHeader.writeUInt16LE(method, 8); // compression: 0 store, 8 deflate
    localHeader.writeUInt16LE(0, 10); // mod time
    localHeader.writeUInt16LE(0, 12); // mod date
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(data.length, 18);
    localHeader.writeUInt32LE(size, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28); // extra length

    localChunks.push(localHeader, nameBuf, data);

    // Central directory header (46 bytes + filename)
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0); // PK\x01\x02
    // Unix as the origin (3) is what gives the mode bits below a meaning.
    centralHeader.writeUInt16LE(entry.symlink ? (3 << 8) | 20 : 20, 4); // version made by
    centralHeader.writeUInt16LE(20, 6); // version needed
    centralHeader.writeUInt16LE(0, 8); // flags
    centralHeader.writeUInt16LE(method, 10); // compression
    centralHeader.writeUInt16LE(0, 12); // mod time
    centralHeader.writeUInt16LE(0, 14); // mod date
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(data.length, 20);
    centralHeader.writeUInt32LE(size, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30); // extra length
    centralHeader.writeUInt16LE(0, 32); // comment length
    centralHeader.writeUInt16LE(0, 34); // disk start
    centralHeader.writeUInt16LE(0, 36); // internal attrs
    centralHeader.writeUInt32LE(entry.symlink ? (0o120777 << 16) >>> 0 : 0, 38); // external attrs
    centralHeader.writeUInt32LE(offset, 42); // relative offset

    centralChunks.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + data.length;
  }

  const centralDir = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // PK\x05\x06
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDir, eocd]);
}

/** Writes a ustar archive; entry names are stored exactly as given. */
export function buildTar(entries: ArchiveEntry[]): Buffer {
  const blocks: Buffer[] = [];
  for (const entry of entries) {
    let name = Buffer.from(entry.name, "utf8");
    let prefix = Buffer.alloc(0);
    if (name.length > 100) {
      // ustar keeps the front of a long name in a field of its own, split at a slash.
      const split = name.indexOf("/", name.length - 101);
      if (split > 0) [prefix, name] = [name.subarray(0, split), name.subarray(split + 1)];
    }
    const isLink = entry.symlink || entry.hardlink;
    if (name.length === 0 || name.length > 100 || prefix.length > 155 || (isLink && entry.content.length > 100)) {
      throw new Error("Tar entry names are limited to 255 bytes, parts of them and link targets to 100");
    }
    const size = isLink ? 0 : entry.content.length;
    const header = Buffer.alloc(512);
    name.copy(header, 0);
    prefix.copy(header, 345);
    header.write("0000644\0", 100, "latin1"); // mode
    header.write("0000000\0", 108, "latin1"); // uid
    header.write("0000000\0", 116, "latin1"); // gid
    header.write(`${size.toString(8).padStart(11, "0")}\0`, 124, "latin1");
    header.write("00000000000\0", 136, "latin1"); // mtime
    header.write("        ", 148, "latin1"); // checksum, counted as spaces
    header.write(entry.symlink ? "2" : entry.hardlink ? "1" : "0", 156, "latin1");
    if (isLink) entry.content.copy(header, 157);
    header.write("ustar\u000000", 257, "latin1");
    const checksum = header.reduce((sum, byte) => sum + byte, 0);
    header.write(`${checksum.toString(8).padStart(6, "0")}\0 `, 148, "latin1");
    blocks.push(header);
    if (size > 0) blocks.push(entry.content, Buffer.alloc((512 - (size % 512)) % 512));
  }
  return Buffer.concat([...blocks, Buffer.alloc(1024)]);
}

/** Writes a compressed TAR archive. `claimedSize` replaces the unpacked size that gzip notes at the end. */
export function buildTarGz(entries: ArchiveEntry[], claimedSize?: number): Buffer {
  const packed = gzipSync(buildTar(entries));
  if (claimedSize !== undefined) packed.writeUInt32LE(claimedSize, packed.length - 4);
  return packed;
}
