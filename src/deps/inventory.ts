import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { installFindings } from "../detect/install-checks.js";
import { visibleFiles } from "../util/gitignore.js";
import { IGNORED_DIRS } from "../util/paths.js";
import { listedPackages, lockedPackages, lockKind } from "./lock-sources.js";
import { type Listed, listedKey, purlType, readSbom, sameVersion } from "./sbom.js";

export interface Inventory {
  /** Every file with packages in it, and what it lists. */
  sources: Array<{ file: string; kind: "lockfile" | "sbom"; packages: Listed[] }>;
  /** What could not be looked into: a search that skipped these cannot say "not here". */
  gaps: Array<{ file: string; why: string }>;
}

/** Files of a directory that is not a git repository, without dependency and build directories. */
function walk(root: string, dir = "", out: string[] = []): string[] {
  for (const e of readdirSync(path.join(root, dir), { withFileTypes: true })) {
    const rel = dir ? `${dir}/${e.name}` : e.name;
    if (e.isDirectory()) {
      if (!IGNORED_DIRS.has(e.name)) walk(root, rel, out);
    } else if (e.isFile()) out.push(rel);
  }
  return out;
}

const isSbom = (f: string) => /(^|\/)[^/]*\.(cdx|spdx)\.json$|(^|\/)(bom|sbom)\.json$/i.test(f);

/** All packages that a project's lockfiles, and with `sboms` its SBOMs, name. Offline. */
export function inventory(root: string, o: { sboms?: boolean } = {}): Inventory {
  const files = (visibleFiles(root) ?? walk(root)).filter((f) => !f.split("/").includes("node_modules"));
  const out: Inventory = { sources: [], gaps: [] };
  for (const file of files) {
    const kind = lockKind(file);
    const sbom = !kind && o.sboms && isSbom(file);
    if (!kind && !sbom) continue;
    const abs = path.join(root, file);
    if (!lstatSync(abs, { throwIfNoEntry: false })?.isFile()) out.gaps.push({ file, why: "a link, not followed" });
    else if (kind === "unreadable") out.gaps.push({ file, why: "levi cannot read this kind of lockfile" });
    else {
      try {
        const text = readFileSync(abs, "utf8");
        const packages = sbom
          ? readSbom(text).packages
          : kind === "listed"
            ? listedPackages(file, text)
            : lockedPackages(file, text).map((p) => ({ type: purlType(p.ecosystem), name: p.name, version: p.version }));
        out.sources.push({ file, kind: sbom ? "sbom" : "lockfile", packages });
      } catch (e) {
        out.gaps.push({ file, why: `could not be read: ${(e as Error).message.slice(0, 120)}` });
      }
    }
  }
  for (const f of installFindings(root, files, [])) if (f.ruleId === "ci.packages.no-lockfile") out.gaps.push({ file: f.file!, why: "declares packages but has no lockfile" });
  return out;
}

/** The packages in the lockfiles, each version once. */
export function lockedList(inv: Inventory): Listed[] {
  const m = new Map<string, Listed>();
  for (const s of inv.sources) if (s.kind === "lockfile") for (const p of s.packages) m.set(`${p.type}:${p.name}@${p.version}`, p);
  return [...m.values()];
}

const key = (p: Listed) => `${listedKey(p)}@${sameVersion(p.type, p.version)}`;
export const SBOM_FILE = path.join(".levi", "sbom.cdx.json");

/** How much of what the lockfiles name is in the project's SBOM. Null without an SBOM. */
export function sbomCoverage(root: string): { covered: number; total: number; created?: string; error?: string } | null {
  const file = path.join(root, SBOM_FILE);
  if (!existsSync(file)) return null;
  const locked = lockedList(inventory(root));
  try {
    const sbom = readSbom(readFileSync(file, "utf8"));
    const have = new Set(sbom.packages.map((p) => key(p)));
    return { covered: locked.filter((p) => have.has(key(p))).length, total: locked.length, created: sbom.created };
  } catch (e) {
    return { covered: 0, total: locked.length, error: (e as Error).message.slice(0, 120) };
  }
}
