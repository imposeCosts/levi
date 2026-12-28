import { gunzipSync, inflateRawSync } from "node:zlib";

/**
 * Read a package archive into memory. Nothing is written to disk, so entry names cannot escape a
 * directory and links are not followed; sizes are capped against decompression bombs.
 */
const MAX_UNPACKED = 200 * 1024 * 1024;
const MAX_FILES = 50_000;

const str = (b: Buffer) => {
  const end = b.indexOf(0);
  return b.toString("utf8", 0, end < 0 ? b.length : end);
};

export function readTarGz(data: Buffer): Map<string, Buffer> {
  const tar = gunzipSync(data, { maxOutputLength: MAX_UNPACKED });
  const files = new Map<string, Buffer>();
  let longName: string | null = null;
  for (let off = 0; off + 512 <= tar.length; ) {
    const h = tar.subarray(off, off + 512);
    if (h[0] === 0) break;
    const size = Number.parseInt(str(h.subarray(124, 136)).trim() || "0", 8);
    if (!Number.isSafeInteger(size) || size < 0 || off + 512 + size > tar.length) throw new Error("damaged tar archive");
    const body = tar.subarray(off + 512, off + 512 + size);
    const type = String.fromCharCode(h[156]!);
    if (type === "L") longName = str(body);
    else if (type === "x") longName = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(body.toString("utf8"))?.[1] ?? longName;
    else if (type !== "g") {
      const prefix = h.toString("latin1", 257, 262) === "ustar" ? str(h.subarray(345, 500)) : "";
      const name = longName ?? (prefix ? `${prefix}/` : "") + str(h.subarray(0, 100));
      if (type === "0" || type === "\0") files.set(name, body);
      longName = null;
    }
    if (files.size > MAX_FILES) throw new Error("too many files in the archive");
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

export function readZip(data: Buffer): Map<string, Buffer> {
  const eocd = data.lastIndexOf(Buffer.from([0x50, 0x4b, 5, 6]));
  if (eocd < 0 || eocd + 22 > data.length) throw new Error("damaged zip archive");
  const count = data.readUInt16LE(eocd + 10);
  let p = data.readUInt32LE(eocd + 16);
  const files = new Map<string, Buffer>();
  let total = 0;
  for (let i = 0; i < count; i++) {
    if (data.readUInt32LE(p) !== 0x02014b50) throw new Error("damaged zip archive");
    const method = data.readUInt16LE(p + 10);
    const packed = data.readUInt32LE(p + 20);
    const nameLen = data.readUInt16LE(p + 28);
    const local = data.readUInt32LE(p + 42);
    const name = data.toString("utf8", p + 46, p + 46 + nameLen);
    p += 46 + nameLen + data.readUInt16LE(p + 30) + data.readUInt16LE(p + 32);
    if (name.endsWith("/")) continue;
    const start = local + 30 + data.readUInt16LE(local + 26) + data.readUInt16LE(local + 28);
    const raw = data.subarray(start, start + packed);
    if (method !== 0 && method !== 8) throw new Error(`zip compression method ${method} is not supported`);
    const body = method === 0 ? raw : inflateRawSync(raw, { maxOutputLength: MAX_UNPACKED - total });
    total += body.length;
    if (total > MAX_UNPACKED) throw new Error("archive is too large when unpacked");
    files.set(name, body);
  }
  return files;
}
