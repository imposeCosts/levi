import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import YAML from "yaml";
import type { Finding, Severity } from "../config/schema.js";
import { fingerprint } from "../scanners/normalize.js";
import { visibleFiles } from "../util/gitignore.js";
import { IGNORED_DIRS } from "../util/paths.js";

/**
 * Package-manager hardening, offline: does the project wait before installing new releases, stop
 * install scripts, and refuse git/URL dependencies? Safe defaults of recent versions count only
 * when the project pins such a version ("packageManager" in package.json), because a colleague or
 * CI may run an older one. Settings in someone's home directory do not count here; `levi doctor --package-settings` shows yours.
 */

type Area = "release-age" | "install-scripts" | "git-dependencies";
const TITLE: Record<Area, string> = {
  "release-age": "Package manager installs releases without a waiting period",
  "install-scripts": "Dependency install scripts can run",
  "git-dependencies": "Dependencies from git or URLs are not restricted",
};
const FIREWALL = "An install firewall (Aikido Safe Chain, Socket Firewall Free) adds a malware check at install time.";

const LOCKS = ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock"];
const NOT_SHIPPED = /(^|\/)(tests?|__tests__|fixtures?|examples?|testdata)\//;

export function packageManagerFindings(root: string): Finding[] {
  const files = visibleFiles(root)?.filter((f) => !f.split("/").some((d) => IGNORED_DIRS.has(d))) ?? LOCKS.filter((f) => existsSync(path.join(root, f)));
  return files.filter((f) => LOCKS.includes(path.basename(f)) && !NOT_SHIPPED.test(f)).flatMap((f) => checkLockfile(root, f));
}

function read(root: string, dir: string, name: string): string | null {
  try {
    return readFileSync(path.join(root, dir, name), "utf8");
  } catch {
    return null;
  }
}

/** key = value lines of an .npmrc; the last one wins, as in npm. */
export function npmrc(text: string | null): Map<string, string> {
  const out = new Map<string, string>();
  for (const l of (text ?? "").split("\n")) {
    const m = /^\s*([^#;=\s][^=]*?)\s*=\s*(.*?)\s*$/.exec(l);
    if (m) out.set(m[1]!, m[2]!.replace(/^["']|["']$/g, ""));
  }
  return out;
}

function yaml(text: string | null): Record<string, unknown> {
  try {
    const y = YAML.parse(text ?? "");
    return y && typeof y === "object" && !Array.isArray(y) ? y : {};
  } catch {
    return {};
  }
}

/** Major version of `pm` that package.json pins, if it does. */
function pinnedMajor(root: string, dir: string, pm: string): number | undefined {
  for (const d of new Set([dir, "."])) {
    try {
      const m = /^([a-z]+)@(\d+)/.exec(String(JSON.parse(read(root, d, "package.json") ?? "{}").packageManager ?? ""));
      if (m?.[1] === pm) return Number(m[2]);
    } catch {
      /* unreadable package.json: no pinned version */
    }
  }
  return undefined;
}

function checkLockfile(root: string, lock: string): Finding[] {
  const dir = path.dirname(lock);
  const out: Finding[] = [];
  const at = (name: string) => (dir === "." ? name : `${dir}/${name}`);
  /** Reported in the config file when it exists, else in the manifest next to it. */
  const add = (area: Area, pm: string, config: string, weakened: boolean, message: string) => {
    const file = read(root, dir, config) !== null ? at(config) : read(root, dir, "package.json") !== null ? at("package.json") : lock;
    const severity: Severity = weakened ? "medium" : "low";
    const ruleId = `ci.packages.${area}`;
    out.push({
      fingerprint: fingerprint({ tool: "levi-ci", ruleId, file, snippet: pm }),
      tool: "levi-ci",
      ruleId,
      category: ruleId,
      title: `${TITLE[area]} (${pm})`,
      message,
      severity,
      scannerSeverity: severity,
      file,
      line: 1,
      fixedVersions: [],
      cwe: ["CWE-1357"],
      owaspTop10: ["A03"],
      asvs: ["V15"],
      absorbed: [],
    });
  };
  const zero = (v: unknown) => /^0+(\.0+)?\s*[a-z]*$/.test(String(v));

  switch (path.basename(lock)) {
    case "package-lock.json":
    case "npm-shrinkwrap.json": {
      const c = npmrc(read(root, dir, ".npmrc"));
      const v12 = (pinnedMajor(root, dir, "npm") ?? 0) >= 12;
      const age = c.get("min-release-age");
      if (!age || zero(age))
        add("release-age", "npm", ".npmrc", age !== undefined, `Set min-release-age=7 (days, npm 11.10 or later) in .npmrc: most malicious releases are found within days. ${FIREWALL}`);
      const all = c.get("dangerously-allow-all-scripts") === "true";
      if (all || (!v12 && c.get("ignore-scripts") !== "true"))
        add(
          "install-scripts",
          "npm",
          ".npmrc",
          all,
          "npm before version 12 runs every dependency's install scripts. Pin npm 12 in packageManager and approve scripts by name with allowScripts, or set ignore-scripts=true in .npmrc.",
        );
      const git = c.get("allow-git");
      if (git === "all" || (!git && !v12))
        add(
          "git-dependencies",
          "npm",
          ".npmrc",
          git === "all",
          "Set allow-git=none (or root, for your own direct git dependencies) in .npmrc: git dependencies skip the registry, its release age and its malware checks.",
        );
      break;
    }
    case "pnpm-lock.yaml": {
      // pnpm 11+ defaults: one day release age, unreviewed build scripts fail, exotic subdependencies blocked.
      const c = yaml(read(root, dir, "pnpm-workspace.yaml"));
      const major = pinnedMajor(root, dir, "pnpm") ?? 0;
      const age = c.minimumReleaseAge;
      if (age === undefined ? major < 11 : zero(age))
        add("release-age", "pnpm", "pnpm-workspace.yaml", age !== undefined, `Set minimumReleaseAge: 10080 (minutes, 7 days; pnpm 10.16 or later) in pnpm-workspace.yaml. ${FIREWALL}`);
      const all = c.dangerouslyAllowAllBuilds === true;
      if (all || (major < 10 && c.strictDepBuilds !== true))
        add(
          "install-scripts",
          "pnpm",
          "pnpm-workspace.yaml",
          all,
          "pnpm before version 10 runs dependency build scripts. Pin pnpm 10 or later in packageManager, approve builds by name with allowBuilds, and do not set dangerouslyAllowAllBuilds.",
        );
      const exotic = c.blockExoticSubdeps;
      if (exotic === false || (exotic === undefined && major < 11))
        add(
          "git-dependencies",
          "pnpm",
          "pnpm-workspace.yaml",
          exotic === false,
          "Set blockExoticSubdeps: true in pnpm-workspace.yaml, so dependencies cannot pull in git or tarball packages of their own.",
        );
      break;
    }
    case "yarn.lock": {
      const text = read(root, dir, "yarn.lock") ?? "";
      if (!/^__metadata:/m.test(text)) {
        // Yarn 1: scripts run by default and there is no release-age setting.
        add("release-age", "yarn", ".yarnrc", false, `Yarn 1 has no release-age setting. Move to Yarn 4.10 or later (npmMinimalAgeGate). ${FIREWALL}`);
        if (!/^\s*"?ignore-scripts"?\s+"?true/m.test(read(root, dir, ".yarnrc") ?? "") && npmrc(read(root, dir, ".npmrc")).get("ignore-scripts") !== "true")
          add(
            "install-scripts",
            "yarn",
            ".yarnrc",
            false,
            "Yarn 1 runs every dependency's install scripts. Put `ignore-scripts true` in .yarnrc, or move to Yarn 4, where enableScripts is off by default.",
          );
        break;
      }
      const c = yaml(read(root, dir, ".yarnrc.yml"));
      const age = c.npmMinimalAgeGate;
      if (age === undefined || zero(age))
        add("release-age", "yarn", ".yarnrc.yml", age !== undefined, `Set npmMinimalAgeGate: 7d (Yarn 4.10 or later) in .yarnrc.yml; the default is at most one day. ${FIREWALL}`);
      if (c.enableScripts === true) add("install-scripts", "yarn", ".yarnrc.yml", true, "Remove enableScripts: true from .yarnrc.yml and allow single packages with dependenciesMeta.<name>.built.");
      const repos = c.approvedGitRepositories;
      if (Array.isArray(repos) && repos.some((r) => /^\*+$/.test(String(r))))
        add("git-dependencies", "yarn", ".yarnrc.yml", true, "approvedGitRepositories allows any repository: list the ones you use.");
      break;
    }
    case "uv.lock": {
      const own = read(root, dir, "uv.toml");
      const py = read(root, dir, "pyproject.toml") ?? "";
      const text = own ?? /^\[tool\.uv\]\s*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(py)?.[1] ?? "";
      const v = /^\s*exclude-newer\s*=\s*(.+?)\s*(#.*)?$/m.exec(text)?.[1];
      if (!v || v === "false")
        add(
          "release-age",
          "uv",
          own !== null ? "uv.toml" : "pyproject.toml",
          v === "false",
          `Set exclude-newer = "7 days" (uv 0.9.17 or later) under [tool.uv] in pyproject.toml. Source packages run code when they are built: no-build = true refuses them where every dependency has a wheel. ${FIREWALL}`,
        );
      break;
    }
  }
  return out;
}
