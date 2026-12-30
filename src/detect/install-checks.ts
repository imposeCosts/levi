import { readFileSync } from "node:fs";
import path from "node:path";
import type { Finding, Severity } from "../config/schema.js";
import { lockedPackages } from "../deps/lock-sources.js";
import { fingerprint } from "../scanners/normalize.js";
import { confine, IGNORED_DIRS } from "../util/paths.js";

/**
 * Does every install give the packages that were reviewed? Offline checks for missing lockfiles,
 * installs that ignore them, pins without hashes, package sources that can be confused, and
 * container images named by a tag that can move. Index addresses can hold a token: never repeat them.
 */

const NOT_SHIPPED = /(^|\/)(tests?|__tests__|fixtures?|examples?|testdata)\//;
const REQUIREMENTS = /^requirements[\w.-]*\.txt$/;
const DOCKERFILE = /^(Dockerfile|Containerfile)([.-].*)?$|\.(dockerfile|containerfile)$/i;
const NPM_LOCKS = ["package-lock.json", "npm-shrinkwrap.json"];

const someKeys = (text: string, keys: string[]) => {
  try {
    const j = JSON.parse(text) as Record<string, unknown>;
    return keys.some((k) => !!j[k] && Object.keys(j[k] as object).some((n) => n !== "php" && !n.startsWith("ext-")));
  } catch {
    return false;
  }
};
/** One TOML table, up to the next one. */
const table = (text: string, name: string) => new RegExp(`^\\[${name.replace(/\./g, "\\.")}\\]\\s*$([\\s\\S]*?)(?=^\\[|(?![\\s\\S]))`, "m").exec(text)?.[1] ?? "";

const MANIFESTS: Record<string, { locks: string[]; hasDeps: (text: string) => boolean }> = {
  "package.json": {
    locks: [...NPM_LOCKS, "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"],
    hasDeps: (t) => someKeys(t, ["dependencies", "devDependencies", "optionalDependencies"]),
  },
  "pyproject.toml": {
    locks: ["uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml"],
    hasDeps: (t) => /^dependencies\s*=\s*\[\s*(#.*\s*)*["']/m.test(table(t, "project")) || /^(?!python\b)[\w.-]+\s*=/m.test(table(t, "tool.poetry.dependencies")),
  },
  "Cargo.toml": { locks: ["Cargo.lock"], hasDeps: (t) => /^[\w-]+(\.\w+)?\s*=/m.test(table(t, "dependencies")) },
  Gemfile: { locks: ["Gemfile.lock"], hasDeps: (t) => /^\s*gem\s+["']/m.test(t) },
  "composer.json": { locks: ["composer.lock"], hasDeps: (t) => someKeys(t, ["require", "require-dev"]) },
};

export function mk(ruleId: string, severity: Severity, file: string, line: number, title: string, message: string, cwe: string, anchor = ruleId): Finding {
  return {
    fingerprint: fingerprint({ tool: "levi-ci", ruleId, file, snippet: anchor }),
    tool: "levi-ci",
    ruleId,
    category: ruleId,
    title,
    message,
    severity,
    scannerSeverity: severity,
    file,
    line,
    fixedVersions: [],
    cwe: [cwe],
    owaspTop10: ["A03"],
    asvs: ["V15"],
    absorbed: [],
  };
}

/** `files`: visible files of the repository. `pipelines`: the CI definitions among them. */
export function installFindings(root: string, files: string[], pipelines: string[]): Finding[] {
  const shipped = files.filter((f) => !NOT_SHIPPED.test(f) && !f.split("/").some((d) => IGNORED_DIRS.has(d)));
  const read = (f: string): string => {
    try {
      return readFileSync(confine(root, f), "utf8");
    } catch {
      return ""; // deleted, or a link that leaves the repository
    }
  };
  const base = (f: string) => path.posix.basename(f);
  const present = new Set(shipped);
  const requirements = shipped.filter((f) => REQUIREMENTS.test(base(f)));
  const dockerfiles = shipped.filter((f) => DOCKERFILE.test(base(f)));
  const out: Finding[] = [];

  // Manifests without a lockfile, here or in a directory above (workspaces share one).
  for (const f of shipped) {
    const m = MANIFESTS[base(f)];
    if (!m || !m.hasDeps(read(f))) continue;
    const dirs: string[] = [];
    for (let d = path.posix.dirname(f); ; d = path.posix.dirname(d)) {
      dirs.push(d);
      if (d === ".") break;
    }
    if (dirs.some((d) => m.locks.some((l) => present.has(path.posix.join(d, l))))) continue;
    if (base(f) === "pyproject.toml" && requirements.some((r) => dirs.includes(path.posix.dirname(r)) && /==/.test(read(r)))) continue;
    out.push(
      mk(
        "ci.packages.no-lockfile",
        "medium",
        f,
        1,
        `No committed lockfile for ${base(f)}`,
        `Every install can pick other versions than the ones you tested, including a malicious release from an hour ago, and levi cannot check transitive packages. Create the lockfile (${m.locks[0]} or your package manager's own) and commit it. A library should commit one too: it does not affect its users.`,
        "CWE-1357",
      ),
    );
  }

  for (const f of requirements) {
    const t = read(f);
    if (/^[A-Za-z0-9][\w.-]*(\[[^\]]*\])?\s*==/m.test(t) && !/--hash[= ]/.test(t))
      out.push(
        mk(
          "ci.packages.no-hashes",
          "low",
          f,
          1,
          "Pinned Python packages without hashes",
          "A version pin does not notice a replaced file. Generate hashes (pip-compile --generate-hashes, or uv pip compile --generate-hashes); pip then refuses anything else.",
          "CWE-494",
        ),
      );
  }

  // Package sources
  const unsafeUv = /\bindex-strategy\s*[=\s]\s*["']?unsafe-|\bUV_INDEX_STRATEGY\s*[:=]\s*["']?unsafe-/;
  const extraIndex = /--extra-index-url\b|^\s*extra-index-url\s*=|\bPIP_EXTRA_INDEX_URL\b/;
  const configs = shipped.filter((f) => ["pip.conf", "pip.ini", "uv.toml", "pyproject.toml", "Makefile"].includes(base(f)));
  for (const f of new Set([...requirements, ...configs, ...dockerfiles, ...pipelines])) {
    const lines = read(f).split("\n");
    const hit = (re: RegExp) => lines.findIndex((l) => !/^\s*#/.test(l) && re.test(l)) + 1;
    const extra = hit(extraIndex);
    if (extra)
      out.push(
        mk(
          "ci.packages.index-confusion",
          "medium",
          f,
          extra,
          "pip may take a private package from the public index",
          "With an extra index, pip looks in both places and installs the highest version. Anyone can publish your private package's name on PyPI with a higher number (dependency confusion). Use one index that proxies PyPI, or uv with an explicit index per package.",
          "CWE-427",
          "extra-index-url",
        ),
      );
    const uv = hit(unsafeUv);
    if (uv)
      out.push(
        mk(
          "ci.packages.index-confusion",
          "medium",
          f,
          uv,
          "uv may take a private package from the public index",
          "An unsafe-* index strategy turns off uv's protection against dependency confusion. Remove it, and assign private packages to their index with tool.uv.sources.",
          "CWE-427",
          "uv-index-strategy",
        ),
      );
  }
  for (const f of shipped.filter((x) => [...NPM_LOCKS, "yarn.lock", "pnpm-lock.yaml"].includes(base(x)))) {
    let pkgs: ReturnType<typeof lockedPackages>;
    try {
      pkgs = lockedPackages(f, read(f));
    } catch {
      continue; // `levi deps diff` holds lockfiles it cannot read
    }
    // Registry downloads have /-/ in their address; a tarball someone links to directly cannot be confused.
    const fromPrivate = pkgs.filter((p) => p.elsewhere && p.elsewhere !== "git" && /\/-\//.test(p.source ?? ""));
    // When everything comes from one other host, that host is a proxy and decides for all names.
    if (!fromPrivate.length || !pkgs.some((p) => !p.elsewhere && /\/-\//.test(p.source ?? ""))) continue;
    const names = [...new Set(fromPrivate.filter((p) => !p.name.startsWith("@")).map((p) => p.name))].sort();
    if (names.length)
      out.push(
        mk(
          "ci.packages.index-confusion",
          "medium",
          f,
          1,
          "Private npm packages without a scope",
          `${names.slice(0, 5).join(", ")}${names.length > 5 ? ` and ${names.length - 5} more` : ""} come from a private registry, others from the public one. Without a scope nothing ties a name to your registry, so the same name on npmjs.org can take its place (dependency confusion). Move them into a scope you own and map it in .npmrc (@scope:registry=...).`,
          "CWE-427",
          "npm-unscoped",
        ),
      );
  }

  // Installs that may change what the lockfile says
  const has = (names: string[]) => shipped.filter((f) => names.includes(base(f)));
  const npm = has(NPM_LOCKS).length > 0;
  const yarn1 = has(["yarn.lock"]).some((f) => !/^__metadata:/m.test(read(f)));
  const uv = has(["uv.lock"]).length > 0;
  const START = String.raw`(?:^|[\s;&|"'(\[])`;
  const flagsOnly = (rest: string) =>
    rest
      .split(/\s+/)
      .filter(Boolean)
      .every((a) => a.startsWith("-"));
  for (const f of new Set([...pipelines, ...dockerfiles])) {
    const text = read(f);
    text.split("\n").forEach((l, i) => {
      if (/^\s*#|^\s*(-\s+)?name\s*:/.test(l)) return;
      const line = l.replace(/\s#.*$/, "");
      const cmd = (re: string) => new RegExp(`${START}${re}([^;&|"')\\]]*)`).exec(line)?.[1];
      const add = (what: string, fix: string) =>
        out.push(
          mk(
            "ci.unfrozen-install",
            "medium",
            f,
            i + 1,
            `${what} can change the locked versions`,
            `This install may resolve new versions instead of failing when the lockfile does not match, so the build can contain packages nobody reviewed. Use \`${fix}\`.`,
            "CWE-1357",
            l.trim(),
          ),
        );
      const n = npm ? cmd("npm\\s+(?:install|i)(?=$|[\\s;&|\"')\\]])") : undefined;
      if (n !== undefined && flagsOnly(n) && !/\s(-g|--global)\b/.test(n)) add("npm install", "npm ci");
      // Bare "yarn" installs too, but only as a command: "cache: yarn" and "npm i -g yarn" do not.
      const y = yarn1 ? (cmd("yarn\\s+install(?=$|[\\s;&|\"')\\]])") ?? /(?:^\s*(?:-\s+)?(?:run:\s*)?|^\s*RUN\s+|&&\s*|;\s*)yarn(\s*|\s+-[^;&|]*)(?=$|[;&|])/.exec(line)?.[1]) : undefined;
      if (y !== undefined && flagsOnly(y) && !/--(frozen-lockfile|immutable|version)\b/.test(y)) add("yarn install", "yarn install --frozen-lockfile");
      const u = uv ? cmd("uv\\s+sync(?=$|[\\s;&|\"')\\]])") : undefined;
      if (u !== undefined && !/--(locked|frozen)\b/.test(u) && !/\bUV_(LOCKED|FROZEN)\b/.test(text)) add("uv sync", "uv sync --locked");
      if (/\bpnpm\b.*--no-frozen-lockfile\b/.test(line)) add("pnpm install --no-frozen-lockfile", "pnpm install --frozen-lockfile");
    });
  }

  // Base images
  for (const f of dockerfiles) {
    const stages = new Set<string>();
    read(f)
      .split("\n")
      .forEach((l, i) => {
        const m = /^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i.exec(l);
        if (!m) return;
        const image = m[1]!;
        // A variable's value is only known at build time.
        const skip = image === "scratch" || stages.has(image.toLowerCase()) || image.includes("$") || /@sha256:[0-9a-f]{64}$/.test(image);
        if (m[2]) stages.add(m[2].toLowerCase());
        if (!skip)
          out.push(
            mk(
              "ci.image-unpinned",
              "low",
              f,
              i + 1,
              "Base image not pinned to a digest",
              "A tag can be moved to another image, so a rebuild may contain something else than you tested. Pin it as name:tag@sha256:..., and let Dependabot or Renovate update the digest.",
              "CWE-829",
              l.trim(),
            ),
          );
      });
  }
  return out;
}
