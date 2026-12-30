import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { stubFetch } from "./support.js";

/** Public registries where every npm package has the versions 1.0.0, 1.0.1, 1.1.0 and 2.0.0. */
export function registries(o: { malicious?: string[]; fresh?: string[]; scripts?: string[]; missing?: string[] } = {}, more: Parameters<typeof stubFetch>[0] = []): string[] {
  const nameOf = (url: string) => decodeURIComponent(new URL(url).pathname.slice(1));
  return stubFetch([
    ...more,
    [/api\.osv\.dev/, (_u: string, init: RequestInit) => ({ vulns: o.malicious?.includes(JSON.parse(String(init.body)).package.name) ? [{ id: "MAL-2026-1" }] : [] })],
    [/api\.deps\.dev/, { publishedAt: "2020-01-01T00:00:00Z" }],
    [
      /registry\.npmjs\.org/,
      (u: string) => {
        const name = nameOf(u);
        if (o.missing?.includes(name)) return 404;
        const at = o.fresh?.includes(name) ? new Date().toISOString() : "2020-01-01T00:00:00Z";
        const vs = ["1.0.0", "1.0.1", "1.1.0", "2.0.0"];
        return {
          time: Object.fromEntries(vs.map((v) => [v, at])),
          versions: Object.fromEntries(vs.map((v) => [v, o.scripts?.includes(name) && v !== "1.0.0" ? { scripts: { postinstall: "x" } } : {}])),
        };
      },
    ],
  ]);
}

export const sha = (b: Buffer) => createHash("sha256").update(b).digest("hex");

export function tarGz(files: Record<string, string | Buffer>): Buffer {
  const out: Buffer[] = [];
  for (const [name, text] of Object.entries(files)) {
    const body = Buffer.from(text);
    const h = Buffer.alloc(512);
    h.write(name, 0);
    h.write("0000644\0", 100);
    h.write(`${body.length.toString(8).padStart(11, "0")}\0`, 124);
    h.write("0", 156);
    h.write("ustar\0", 257);
    h.fill(" ", 148, 156);
    h.write(
      `${h
        .reduce((a, b) => a + b, 0)
        .toString(8)
        .padStart(6, "0")}\0 `,
      148,
    );
    out.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  }
  return gzipSync(Buffer.concat([...out, Buffer.alloc(1024)]));
}

/** A zip archive with uncompressed entries (or another method number, to test refusal). */
export function zip(files: Record<string, string>, method = 0): Buffer {
  const local: Buffer[] = [];
  const central: Buffer[] = [];
  let off = 0;
  for (const [name, text] of Object.entries(files)) {
    const l = Buffer.alloc(30);
    l.writeUInt32LE(0x04034b50, 0);
    l.writeUInt16LE(name.length, 26);
    const c = Buffer.alloc(46);
    c.writeUInt32LE(0x02014b50, 0);
    c.writeUInt16LE(method, 10);
    c.writeUInt32LE(text.length, 20);
    c.writeUInt32LE(text.length, 24);
    c.writeUInt16LE(name.length, 28);
    c.writeUInt32LE(off, 42);
    local.push(l, Buffer.from(name), Buffer.from(text));
    central.push(c, Buffer.from(name));
    off += 30 + name.length + text.length;
  }
  const dir = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(Object.keys(files).length, 10);
  end.writeUInt32LE(dir.length, 12);
  end.writeUInt32LE(off, 16);
  return Buffer.concat([...local, dir, end]);
}
