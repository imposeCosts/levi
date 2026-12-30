import path from "node:path";
import type { EcosystemId } from "../config/schema.js";
import { ECOSYSTEMS } from "./ecosystems.js";
import { elsewhere } from "./more-locks.js";
import type { LockedPackage } from "./lock-sources.js";
import { parseRange, satisfies } from "./ranges.js";
import { sameName } from "./sbom.js";

/**
 * `levi deps diff` gates what lockfiles say. A manifest can ask for something no lockfile names, and
 * then the next install decides. This reads what manifests declare and reports what the change adds
 * without a lockfile that covers it. Text only: nothing is resolved or run.
 */
export interface Declared {
  name: string;
  /** As written: a range, a URL, or "" when there is none. */
  spec: string;
}

/** One TOML table, up to the next one. */
const table = (text: string, name: string) => new RegExp(`^\\[${name}\\]\\s*$([\\s\\S]*?)(?=^\\[|(?![\\s\\S]))`, "gm");
const tables = (text: string, name: string) => [...text.matchAll(table(text, name))].map((m) => m[1]!);

/** PEP 508: "name[extra]>=1; marker", "name @ https://...". */
function pep508(s: string): Declared | null {
  const m = /^([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(.*)$/.exec(s.trim());
  if (!m) return null;
  return {
    name: m[1]!,
    spec: m[2]!.startsWith("@")
      ? m[2]!.slice(1).trim()
      : m[2]!
          .replace(/\s*;.*$/, "")
          .replace(/^\((.*)\)$/, "$1")
          .trim(),
  };
}

/** "name = '1.0'" and "name = { version = '1.0', git = '...' }" as in Cargo.toml and Poetry. */
function tomlDeps(body: string): Declared[] {
  return [...body.matchAll(/^["']?([\w.-]+?)["']?(\.\w+)?\s*=\s*(.+)$/gm)].flatMap((m) => {
    const [name, dotted, value] = [m[1]!, m[2], m[3]!];
    if (dotted) return dotted === ".version" ? [{ name, spec: /["'](.*?)["']/.exec(value)?.[1] ?? "" }] : [];
    if (!value.startsWith("{")) return [{ name, spec: /^["'](.*?)["']/.exec(value)?.[1] ?? "" }];
    const get = (k: string) => new RegExp(`\\b${k}\\s*=\\s*["'](.*?)["']`).exec(value)?.[1];
    if (get("path") || /\bworkspace\s*=\s*true/.test(value)) return [{ name, spec: "path:" }];
    return [{ name: get("package") ?? name, spec: get("git") ? `git+${get("git")}` : (get("url") ?? get("version") ?? "") }];
  });
}

const literals = (list: string) => [...list.replace(/^\s*#.*$/gm, "").matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]!);

interface Kind {
  ecosystem: EcosystemId;
  parse: (text: string) => Declared[];
  /** A bare version means "^version". */
  caret?: boolean;
}

function pyproject(text: string): Declared[] {
  const out: Declared[] = [];
  const add = (list: string) =>
    out.push(
      ...literals(list)
        .map(pep508)
        .filter((d): d is Declared => !!d),
    );
  // A list ends at a "]" at the end of a line: extras such as "a[b]" have one inside.
  const list = (body: string, key: string) => new RegExp(`^${key}\\s*=\\s*\\[([\\s\\S]*?)\\]\\s*(?:#.*)?$`, "gm");
  for (const b of tables(text, "project")) for (const m of b.matchAll(list(b, "dependencies"))) add(m[1]!);
  for (const t of ["project\\.optional-dependencies", "dependency-groups"]) for (const b of tables(text, t)) for (const m of b.matchAll(list(b, "[\\w.\"'-]+"))) add(m[1]!.replace(/\{[^}]*\}/g, ""));
  for (const b of tables(text, "build-system")) for (const m of b.matchAll(list(b, "requires"))) add(m[1]!);
  for (const b of tables(text, "tool\\.poetry\\.(?:group\\.[\\w-]+\\.)?(?:dev-)?dependencies")) out.push(...tomlDeps(b).filter((d) => d.name !== "python"));
  return out;
}

const KINDS: Record<string, Kind> = {
  "package.json": {
    ecosystem: "npm",
    parse: (t) => {
      const j = JSON.parse(t) as Record<string, Record<string, unknown> | undefined>;
      return ["dependencies", "devDependencies", "optionalDependencies"].flatMap((k) =>
        Object.entries(j[k] ?? {}).map(([name, spec]) => {
          const alias = /^npm:((?:@[^/@]+\/)?[^@]+)(?:@(.*))?$/.exec(String(spec));
          return alias ? { name: alias[1]!, spec: alias[2] ?? "" } : { name, spec: String(spec) };
        }),
      );
    },
  },
  "pyproject.toml": { ecosystem: "pypi", parse: pyproject },
  "Cargo.toml": { ecosystem: "cargo", caret: true, parse: (t) => tables(t, "(?:workspace\\.|target\\..+\\.)?(?:dev-|build-)?dependencies").flatMap(tomlDeps) },
  "go.mod": { ecosystem: "go", parse: (t) => [...t.matchAll(/^\s*(?:require\s+)?([\w.-]+\.[\w-]+\/\S+)\s+(v\d\S*)(?=\s|$)(?!\s*=>)/gm)].map((m) => ({ name: m[1]!, spec: m[2]! })) },
  Gemfile: {
    ecosystem: "rubygems",
    parse: (t) =>
      [...t.matchAll(/^\s*gem\s+["']([^"']+)["'](.*)$/gm)].map((m) => ({
        name: m[1]!,
        spec: /\b(?:git|github)\s*(?:=>|:)/.test(m[2]!) ? "git" : /\bpath\s*(?:=>|:)/.test(m[2]!) ? "path:" : literals(m[2]!.replace(/\b\w+\s*(?:=>|:).*$/, "")).join(", "),
      })),
  },
  "composer.json": {
    ecosystem: "packagist",
    parse: (t) => {
      const j = JSON.parse(t) as Record<string, Record<string, string> | undefined>;
      // "php" and "ext-*" are the platform, not packages.
      return ["require", "require-dev"].flatMap((k) =>
        Object.entries(j[k] ?? {})
          .filter(([n]) => n.includes("/"))
          .map(([name, spec]) => ({ name, spec })),
      );
    },
  },
  "pom.xml": {
    ecosystem: "maven",
    parse: (t) => {
      const xml = t.replace(/<!--[\s\S]*?-->/g, "");
      const get = (b: string, k: string) => new RegExp(`<${k}>\\s*([^<]*?)\\s*</${k}>`).exec(b)?.[1];
      const props = xml.match(/<properties>[\s\S]*?<\/properties>/g)?.join("") ?? "";
      return [...xml.matchAll(/<(dependency|plugin|parent|extension)>([\s\S]*?)<\/\1>/g)].flatMap((m) => {
        const body = m[2]!.replace(/<(exclusions|configuration|dependencies|executions)>[\s\S]*?<\/\1>/g, "");
        const [g, a] = [get(body, "groupId") ?? (m[1] === "plugin" ? "org.apache.maven.plugins" : undefined), get(body, "artifactId")];
        const version = (get(body, "version") ?? "").replace(/\$\{([\w.-]+)\}/g, (all, k: string) => get(props, k.replace(/\./g, "\\.")) ?? all);
        return g && a && !g.startsWith("${") ? [{ name: `${g}:${a}`, spec: version }] : [];
      });
    },
  },
  gradle: {
    ecosystem: "maven",
    parse: (t) => [...t.replace(/^\s*\/\/.*$/gm, "").matchAll(/["']([\w.-]+:[\w.-]+):([\w.+-]+|\$\{?[\w.]+\}?)(?:@\w+)?["']/g)].map((m) => ({ name: m[1]!, spec: m[2]! })),
  },
  requirements: { ecosystem: "pypi", parse: requirements },
};

/** Lines of a requirements file, except pins with ==, which are gated like lockfile entries. */
function requirements(text: string): Declared[] {
  return text
    .replace(/\\\r?\n/g, " ")
    .split(/\r?\n/)
    .flatMap((l) => {
      const line = l.replace(/(^|\s)#.*$/, "").trim();
      if (!line) return [];
      // The value can hold a password, so only the option's name is kept; the change shows by its hash.
      const option = /^(--?[\w-]+)[\s=]*(.*)$/.exec(line);
      if (option) return /^(-e|--editable)$/.test(option[1]!) && /^\.{0,2}(\/|$)/.test(option[2]!) ? [] : [{ name: option[1]!, spec: option[2]! }];
      if (/^[\w+]+:\/\//.test(line)) return [{ name: "a package from a URL", spec: line }];
      const d = pep508(line.replace(/\s--hash.*$/, ""));
      return !d ? [{ name: "a line levi cannot read", spec: line }] : /^={2,3}\s*[^\s*,]+$/.test(d.spec) ? [] : [d];
    });
}

export function manifestKind(file: string): Kind | null {
  const b = path.posix.basename(file);
  if (/^requirements[\w.-]*\.txt$/.test(b)) return KINDS.requirements!;
  if (/\.gradle(\.kts)?$/.test(b)) return KINDS.gradle!;
  return b !== "gradle" && b !== "requirements" && Object.hasOwn(KINDS, b) ? KINDS[b]! : null;
}

/** Every package a manifest names itself. Empty when it cannot be read: that is reported elsewhere. */
export function declaredNames(file: string, text: string): string[] {
  const kind = manifestKind(file);
  try {
    if (kind === KINDS.requirements) return text.split(/\r?\n/).flatMap((l) => (/^\s*[A-Za-z0-9]/.test(l) ? (pep508(l.replace(/(^|\s)#.*$/, ""))?.name ?? []) : []));
    return (kind?.parse(text) ?? []).map((d) => d.name);
  } catch {
    return [];
  }
}

export interface ManifestChange {
  /** Dependencies without a covering lockfile. `what` names file and package, never a URL. */
  held: Array<{ what: string; why: string }>;
  /** Exact versions in manifests of builds that have no lockfile (Maven, Gradle): to be gated. */
  packages: Array<LockedPackage & { from?: string }>;
}

const LOCAL = /^(workspace|file|link|portal|path|catalog):|^\.{1,2}\//;

/**
 * What one changed manifest declares anew. `before` is null for a new file. `locks` are the
 * lockfiles after the change; `unreadable` those levi could not read (held already); `local` the
 * names that lockfiles link to the project's own directories.
 */
export function manifestChange(file: string, before: string | null, after: string, locks: Map<string, LockedPackage[]>, unreadable: string[], local: Set<string> = new Set()): ManifestChange {
  const kind = manifestKind(file)!;
  const out: ManifestChange = { held: [], packages: [] };
  let old: Declared[] = [];
  try {
    old = before === null ? [] : kind.parse(before);
  } catch {
    /* it was broken before: everything it says now is new */
  }
  let now: Declared[];
  try {
    now = kind.parse(after);
  } catch (e) {
    out.held.push({ what: file, why: `changed, and levi cannot read it: ${(e as Error).message.slice(0, 100)}` });
    return out;
  }
  const had = new Set(old.map((d) => `${d.name}\0${d.spec}`));
  const changed = now.filter((d) => !had.has(`${d.name}\0${d.spec}`) && !LOCAL.test(d.spec) && !local.has(d.name));
  if (!changed.length) return out;

  const eco = kind.ecosystem;
  const type = ECOSYSTEMS[eco].purl;
  if (kind === KINDS.requirements) {
    for (const d of changed) {
      const why = !d.name.startsWith("-")
        ? "not pinned to one version with ==, so the next install decides"
        : /index|find-links|trusted-host/.test(d.name) || d.name === "-i" || d.name === "-f"
          ? "changes where packages come from"
          : /^(-r|-c|--requirement|--constraint)$/.test(d.name)
            ? ""
            : "an option that changes what gets installed";
      if (why) out.held.push({ what: `${file}: ${d.name}`, why });
    }
    return out;
  }

  // The nearest lockfile upwards counts, as for the package managers: a workspace has one at its root.
  const dirs: string[] = [];
  for (let d = path.posix.dirname(file); ; d = path.posix.dirname(d)) {
    dirs.push(d);
    if (d === "." || d === "/") break;
  }
  const isReq = (f: string) => path.posix.basename(f).startsWith("requirements");
  const near = dirs
    .map((d) => [...locks].filter(([f, p]) => path.posix.dirname(f) === d && !isReq(f) && (p.length ? p[0]!.ecosystem === eco : LOCK_OF[eco]?.test(path.posix.basename(f)))))
    .find((l) => l.length);
  if (!near) {
    // That one is held already, and its packages are to be checked by hand.
    if (unreadable.some((f) => dirs.includes(path.posix.dirname(f)) && LOCK_OF[eco]?.test(path.posix.basename(f)))) return out;
    for (const d of changed) {
      if (eco === "maven" && /^\d[\w.+-]*$/.test(d.spec) && !d.spec.endsWith("+"))
        out.packages.push({ ecosystem: eco, name: d.name, version: d.spec, from: old.find((o) => o.name === d.name)?.spec || undefined });
      // Without a version it comes from a parent or a BOM, whose own version is gated.
      else if (!(eco === "maven" && d.spec === "")) out.held.push({ what: `${file}: ${d.name}`, why: "declared, but no lockfile fixes its version, so the next install decides" });
    }
    return out;
  }
  const locked = near.flatMap(([, p]) => p).filter((p) => p.ecosystem === eco);
  for (const d of changed) {
    const versions = locked.filter((p) => sameName(type, p.name) === sameName(type, d.name));
    const what = `${file}: ${d.name}`;
    const lock = near.map(([f]) => f).join(", ");
    if (!versions.length) {
      out.held.push({ what, why: `declared, but not in ${lock}: the lockfile was not updated` });
      continue;
    }
    const url = /^(git|github|gitlab|bitbucket|ssh|https?)\b.*[:/]|^git$|^[\w.-]+\/[\w.-]+(#.*)?$/.test(d.spec);
    if (url) {
      // The lockfile must say so too, and then its entry is held or gated like any other.
      if (!versions.some((p) => p.elsewhere) && (/^(git|ssh|github|gitlab|bitbucket)/.test(d.spec) || elsewhere(d.spec)))
        out.held.push({ what, why: `declared from another place than in ${lock}: the lockfile was not updated` });
      continue;
    }
    let ok: boolean | null = null;
    try {
      const spec = kind.caret && /^\d/.test(d.spec) ? `^${d.spec}` : d.spec;
      ok = spec === "" || versions.some((p) => satisfies(type, p.version, parseRange(spec)) !== false);
    } catch {
      /* a tag, a branch or an unusual range: the name is in the lockfile, and what it names is gated */
    }
    if (ok === false)
      out.held.push({ what, why: `asks for ${d.spec.slice(0, 60)}, but ${lock} has ${[...new Set(versions.map((p) => p.version))].slice(0, 3).join(", ")}: the lockfile was not updated` });
  }
  return out;
}

/** Lockfile names per ecosystem, for one that holds no packages (yet) or cannot be read. */
const LOCK_OF: Partial<Record<EcosystemId, RegExp>> = {
  npm: /^(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?)$/,
  pypi: /^(uv\.lock|poetry\.lock|pdm\.lock|Pipfile\.lock|pylock(\..+)?\.toml)$/,
  cargo: /^Cargo\.lock$/,
  go: /^go\.sum$/,
  rubygems: /^Gemfile\.lock$/,
  packagist: /^composer\.lock$/,
  maven: /gradle\.lockfile$/,
};
