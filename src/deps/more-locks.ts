import YAML from "yaml";

/** One package as a lockfile records it; see LockedPackage. `local` entries are the project's own. */
export type Entry = { name: string; version: string; source?: string; elsewhere?: string; local?: boolean };

const PUBLIC_HOSTS = new Set(["registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org", "index.crates.io"]);
/** The host only: a URL in a lockfile can carry a token. */
export function elsewhere(url: string | undefined): string | undefined {
  if (!url) return undefined;
  if (/^(git|github|ssh)\b/.test(url) || /^[\w.-]+\/[\w.-]+#/.test(url)) return "git";
  try {
    const h = new URL(url).hostname;
    return PUBLIC_HOSTS.has(h) ? undefined : h || "a local file";
  } catch {
    return "an unrecognised location";
  }
}
export const join = (...x: Array<unknown>) => x.filter(Boolean).join(" ") || undefined;

/** bun.lock is JSON with trailing commas: "key": ["name@version", "registry", {...}, "hash"]. */
export function bun(text: string): Entry[] {
  const j = JSON.parse(text.replace(/("(?:[^"\\]|\\.)*")|,(?=\s*[}\]])/g, (_m, s: string | undefined) => s ?? "")) as { packages?: Record<string, unknown> };
  if (!j.packages || typeof j.packages !== "object") throw new Error("no packages table");
  return Object.values(j.packages).flatMap((v): Entry[] => {
    if (!Array.isArray(v) || typeof v[0] !== "string") throw new Error("unexpected package entry");
    const at = v[0].indexOf("@", 1);
    if (at < 0) throw new Error("unexpected package entry");
    const spec = v[0].slice(at + 1);
    const plain = /^\d/.test(spec);
    // Only registry packages have the registry as second element: "" is the default one.
    const registry = plain && typeof v[1] === "string" ? v[1] : "";
    const hash = v.findLast((x): x is string => typeof x === "string" && /^sha\d+-/.test(x));
    return [
      {
        name: v[0].slice(0, at),
        version: spec,
        source: join(plain ? registry : spec, hash),
        elsewhere: plain ? elsewhere(registry) : elsewhere(spec),
        local: /^(workspace|file|link|root):/.test(spec),
      },
    ];
  });
}

export function pipfile(text: string): Entry[] {
  type P = { version?: string; index?: string; git?: string; ref?: string; path?: string; file?: string };
  const j = JSON.parse(text) as { _meta?: { sources?: Array<{ name?: string; url?: string }> } } & Record<string, Record<string, P>>;
  if (!j._meta) throw new Error("no _meta table");
  const sources = j._meta.sources ?? [];
  return Object.entries(j).flatMap(([group, pkgs]) =>
    group === "_meta"
      ? []
      : Object.entries(pkgs ?? {}).map(([name, p]): Entry => {
          const index = (p.index && sources.find((s) => s.name === p.index)?.url) || sources[0]?.url;
          const from = p.git ? "git" : p.file ? elsewhere(p.file) : elsewhere(index);
          // Hashes are left out, as for uv: a new wheel of a locked version adds one.
          return { name, version: (p.version ?? p.ref ?? "unknown").replace(/^==/, ""), source: join(p.git, p.ref, p.file, !p.git && !p.file && index), elsewhere: from, local: !!p.path };
        }),
  );
}

const str = (block: string, key: string) => new RegExp(`^${key}\\s*=\\s*(["'])(.*?)\\1`, "m").exec(block)?.[2];

export function pdm(text: string): Entry[] {
  return text
    .split(/^\[\[package\]\]\s*$/m)
    .slice(1)
    .flatMap((b) => {
      const [name, version, git, url, path] = ["name", "version", "git", "url", "path"].map((k) => str(b, k));
      if (!name || !version) return [];
      return [{ name, version, source: join(git, str(b, "ref"), str(b, "revision"), url), elsewhere: git ? "git" : elsewhere(url), local: !!path }];
    });
}

/** pylock.toml (PEP 751), written by pip, uv and pdm. */
export function pylock(text: string): Entry[] {
  return text
    .split(/^\[\[packages\]\]\s*$/m)
    .slice(1)
    .flatMap((b) => {
      const name = str(b, "name");
      if (!name) return [];
      const part = (k: string) => new RegExp(`^(\\[packages\\.${k}\\]|${k}\\s*=)`, "m").test(b);
      const urls = [...b.matchAll(/\burl\s*=\s*(["'])(.*?)\1/g)].map((m) => m[2]!);
      const [index, foreign] = [str(b, "index"), urls.map(elsewhere).find(Boolean)];
      return [{ name, version: str(b, "version") ?? "unknown", source: join(index, foreign), elsewhere: part("vcs") ? "git" : (foreign ?? elsewhere(index)), local: part("directory") }];
    });
}

/** "group:artifact:version=configurations". Gradle does not record the repository. */
export function gradle(text: string): Entry[] {
  return text.split(/\r?\n/).flatMap((l) => {
    if (!l.trim() || /^\s*#/.test(l) || l.startsWith("empty=")) return [];
    const m = /^([^\s:=]+:[^\s:=]+):([^\s:=]+)(=|$)/.exec(l);
    if (!m) throw new Error("unexpected line");
    return [{ name: m[1]!, version: m[2]! }];
  });
}

/** As in a purl: host and path, without protocol, login and ".git". */
const swiftName = (url: string) =>
  url
    .replace(/^\w+:\/\//, "")
    .replace(/^[^/@]*@/, "")
    .replace(/^([^/:]+):(?!\d)/, "$1/")
    .replace(/\.git$/, "");

/**
 * Lockfiles of ecosystems that the gate has no sources for. They can be searched, not gated.
 * The keys are file names, `type` is the purl type.
 */
export const LISTED: Record<string, { type: string; parse: (text: string) => Array<{ name: string; version: string }> }> = {
  "pubspec.lock": {
    type: "pub",
    parse: (t) => {
      const y = YAML.parse(t) as { packages?: Record<string, { version?: string; source?: string }> } | null;
      if (!y?.packages) throw new Error("no packages table");
      return Object.entries(y.packages).flatMap(([name, p]) => (p.version && !["path", "sdk"].includes(p.source ?? "") ? [{ name, version: p.version }] : []));
    },
  },
  "mix.lock": {
    type: "hex",
    // The third element of a git entry is the commit.
    parse: (t) => [...t.matchAll(/^\s*"[^"]+":\s*\{:(hex|git),\s*(?::"?([\w.]+)"?|"([^"]*)"),\s*"([^"]+)"/gm)].map((m) => ({ name: m[2] ?? /"([^"]+)"/.exec(m[0])![1]!, version: m[4]! })),
  },
  "Podfile.lock": {
    type: "cocoapods",
    parse: (t) => {
      const pods = /^PODS:\s*\n([\s\S]*?)(?=^\S|(?![\s\S]))/m.exec(t)?.[1];
      if (pods === undefined) throw new Error("no PODS section");
      const m = new Map<string, { name: string; version: string }>();
      // "Pod/Subspec (1.0)": a subspec comes with its pod.
      for (const x of pods.matchAll(/^ {2}- "?([^\s"(/]+)[^\s"(]* \(([^)\s]+)\)/gm)) m.set(`${x[1]}@${x[2]}`, { name: x[1]!, version: x[2]! });
      return [...m.values()];
    },
  },
  "Package.resolved": {
    type: "swift",
    parse: (t) => {
      type Pin = { location?: string; repositoryURL?: string; state?: { version?: string | null; revision?: string } };
      const j = JSON.parse(t) as { pins?: Pin[]; object?: { pins?: Pin[] } };
      const pins = j.pins ?? j.object?.pins;
      if (!pins) throw new Error("no pins");
      return pins.map((p) => ({ name: swiftName(p.location ?? p.repositoryURL ?? ""), version: p.state?.version ?? p.state?.revision ?? "unknown" }));
    },
  },
};

/** The packages of every document in a pnpm-lock.yaml: newer pnpm puts one for pnpm itself before the project's. */
export function pnpmPackages<T>(text: string): Array<[string, T]> {
  return [...YAML.parseAllDocuments(text)].flatMap((d) => {
    if (d.errors[0]) throw d.errors[0];
    return Object.entries((d.toJS() as { packages?: Record<string, T> } | null)?.packages ?? {});
  });
}
