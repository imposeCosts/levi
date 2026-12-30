import { readFileSync } from "node:fs";
import type { Finding } from "../config/schema.js";
import { confine } from "../util/paths.js";
import { mk } from "./install-checks.js";

/**
 * How are packages published? A registry token stored in CI works from anywhere until someone
 * revokes it, so one leak is enough to publish malware in your name. With trusted publishing the
 * registry accepts only the named pipeline, for minutes. Offline; secret names are shown, values
 * are not in the files.
 */
const REGISTRIES: Array<{ name: string; publish: RegExp; token: RegExp; elsewhere?: RegExp; how: string; gitlab: boolean }> = [
  {
    name: "npm",
    publish: /\b(npm|pnpm)\s+(-\S+\s+)*publish\b|\byarn\s+npm\s+publish\b|\bchangesets\/action@|\bchangeset\s+publish\b|\bsemantic-release\b|\blerna\s+publish\b/,
    token: /NPM_\w*TOKEN|NODE_AUTH_TOKEN|NPM_AUTH/i,
    elsewhere: /npm\.pkg\.github\.com/,
    how: "Add the workflow as trusted publisher in the package's settings on npmjs.com, give the job `id-token: write` and remove the token. npm then adds provenance as well.",
    gitlab: true,
  },
  {
    name: "PyPI",
    publish: /\btwine\s+upload\b|\buv\s+publish\b|\bpoetry\s+publish\b|\bhatch\s+publish\b|\bflit\s+publish\b|pypa\/gh-action-pypi-publish/,
    token: /PYPI\w*|TWINE_PASSWORD|UV_PUBLISH_(TOKEN|PASSWORD)|HATCH_INDEX_AUTH|FLIT_PASSWORD/i,
    elsewhere: /--repository-url\s+(?!\S*pypi\.org)|repository-url\s*:\s*(?!\S*pypi\.org)/,
    how: "Add the workflow as trusted publisher in the project's settings on pypi.org, give the job `id-token: write` and remove the token.",
    gitlab: true,
  },
  {
    name: "crates.io",
    publish: /\bcargo\s+(\S+\s+)?publish\b|\brelease-plz\b/,
    token: /CARGO_REGISTRY_TOKEN|CRATES\w*TOKEN|CRATES_IO\w*/i,
    how: "Add the workflow as trusted publisher in the crate's settings on crates.io and take the short-lived token from rust-lang/crates-io-auth-action.",
    gitlab: true,
  },
  {
    name: "RubyGems",
    publish: /\bgem\s+push\b|\brake\s+release\b|rubygems\/release-gem@/,
    token: /GEM_HOST_API_KEY|RUBYGEMS\w*(KEY|TOKEN)/i,
    how: "Add the workflow as trusted publisher on rubygems.org and use rubygems/release-gem.",
    gitlab: false,
  },
];

/** The registry a secret or CI variable of this name is probably for. */
export const registryOfToken = (name: string) => REGISTRIES.find((r) => new RegExp(`^(\\w*_)?(${r.token.source})\\w*$`, "i").test(name));

const comment = (l: string) => /^\s*#/.test(l);

export function publishFindings(root: string, pipelines: string[]): Finding[] {
  const out: Finding[] = [];
  for (const file of pipelines) {
    const github = file.startsWith(".github/workflows/");
    // The registries accept trusted publishers from these two (and few others).
    if (!github && !/^\.gitlab(-ci\.yml$|\/ci\/)/.test(file)) continue;
    let text: string;
    try {
      text = readFileSync(confine(root, file), "utf8");
    } catch {
      continue;
    }
    const lines = text.split("\n").map((l) => (comment(l) ? "" : l.replace(/\s#.*$/, "")));
    const code = lines.join("\n");
    for (const r of REGISTRIES) {
      if ((!github && !r.gitlab) || !r.publish.test(code) || r.elsewhere?.test(code)) continue;
      let uses = "";
      const at = lines.findIndex((l) => {
        uses = /\buses\s*:\s*["']?([^"'\s]+)/.exec(l)?.[1] ?? (/^\s*-\s/.test(l) ? "" : uses);
        if (!github) return new RegExp(`\\$\\{?(${r.token.source})\\b`, "i").test(l);
        // `secrets.` only: a token made by an earlier step is short-lived.
        const secret = /\$\{\{\s*secrets\.(\w+)\s*\}\}/.exec(l)?.[1];
        if (!secret || secret.toUpperCase() === "GITHUB_TOKEN") return false;
        return r.token.test(l) || (/^\s*password\s*:/.test(l) && r.publish.test(uses));
      });
      if (at < 0) continue;
      out.push(
        mk(
          "ci.publish.long-lived-token",
          "medium",
          file,
          at + 1,
          `Publishes to ${r.name} with a stored token`,
          `A stored registry token works from anywhere until it is revoked: whoever gets it can publish in your name. Use trusted publishing, where ${r.name} only accepts this pipeline and nothing has to be stored. ${r.how}`,
          "CWE-798",
          r.name,
        ),
      );
    }
  }
  return out;
}
