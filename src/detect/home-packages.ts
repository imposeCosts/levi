import { readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import YAML from "yaml";
import { which } from "../util/exec.js";
import { npmrc } from "./package-managers.js";

/**
 * `levi doctor --package-settings`: how this computer installs packages when a project says
 * nothing. Reads the package managers' own files in the home directory, only when asked. The
 * result is printed and never stored: a project's findings are committed, and this is about you.
 * Values are never shown, as these files hold tokens.
 */
export interface HomeNote {
  file: string;
  ok: boolean;
  text: string;
}

export async function homePackageSettings(home = os.homedir(), env: NodeJS.ProcessEnv = process.env): Promise<HomeNote[]> {
  const out: HomeNote[] = [];
  const config = env.XDG_CONFIG_HOME && path.isAbsolute(env.XDG_CONFIG_HOME) ? env.XDG_CONFIG_HOME : path.join(home, ".config");
  const show = (f: string) => (f.startsWith(`${home}${path.sep}`) ? `~${f.slice(home.length)}` : f);
  const read = (f: string): string | null => {
    try {
      return readFileSync(f, "utf8");
    } catch {
      return null;
    }
  };
  const note = (file: string, ok: boolean, text: string) => out.push({ file: show(file), ok, text });
  const zero = (v: unknown) => /^0+(\.0+)?\s*[a-z]*$/.test(String(v));
  const yaml = (t: string | null): Record<string, unknown> => {
    try {
      const y: unknown = YAML.parse(t ?? "");
      return y && typeof y === "object" && !Array.isArray(y) ? (y as Record<string, unknown>) : {};
    } catch {
      return {};
    }
  };

  const npmFile = env.NPM_CONFIG_USERCONFIG ?? path.join(home, ".npmrc");
  const npmText = read(npmFile);
  const npm = npmrc(npmText);
  if (npmText !== null || (await which("npm"))) {
    const age = npm.get("min-release-age");
    note(npmFile, !!age && !zero(age), age && !zero(age) ? "npm waits before it installs new releases" : "npm installs releases minutes after they appear: set min-release-age=7");
    const scripts = npm.get("ignore-scripts") === "true";
    note(npmFile, scripts, scripts ? "install scripts are off" : "npm before version 12 runs every package's install scripts: set ignore-scripts=true, or use npm 12");
  }
  if (npm.get("strict-ssl") === "false") note(npmFile, false, "strict-ssl=false: anyone on the network can replace what npm downloads. Remove it");
  // "${NPM_TOKEN}" is a reference, not a token.
  const stored = [...npm].filter(([k, v]) => /(_authToken|_auth|_password)$/.test(k) && v && !/^\$\{.*\}$/.test(v));
  if (stored.length)
    note(npmFile, false, `${stored.length} registry login(s) stored in plain text: every program you run can read them. Use a token that only reads or expires soon, and publish from CI`);

  if (await which("pnpm")) {
    const [rc, y] = [path.join(config, "pnpm", "rc"), path.join(config, "pnpm", "config.yaml")];
    const age = yaml(read(y)).minimumReleaseAge ?? npmrc(read(rc)).get("minimum-release-age") ?? npm.get("minimum-release-age");
    note(
      read(rc) !== null && read(y) === null ? rc : y,
      age !== undefined && !zero(age),
      age !== undefined && !zero(age) ? "pnpm waits before it installs new releases" : "no waiting period set for pnpm (version 11 waits one day by itself): set minimumReleaseAge: 10080",
    );
  }
  const yarnFile = path.join(home, ".yarnrc.yml");
  const yarn = yaml(read(yarnFile));
  if (yarn.enableScripts === true) note(yarnFile, false, "enableScripts: true lets every package run install scripts. Remove it");
  if (yarn.enableStrictSsl === false) note(yarnFile, false, "enableStrictSsl: false lets anyone on the network replace downloads. Remove it");
  if (/npmAuthToken[ \t]*:[ \t]*["']?(?!["']|\$\{)\S/.test(read(yarnFile) ?? "")) note(yarnFile, false, "a registry login is stored in plain text");

  const bunFile = path.join(home, ".bunfig.toml");
  if (await which("bun")) {
    const age = /^\s*minimumReleaseAge\s*=\s*(\S+)/m.exec(read(bunFile) ?? "")?.[1];
    note(bunFile, !!age && !zero(age), age && !zero(age) ? "bun waits before it installs new releases" : "no waiting period set for bun: set minimumReleaseAge = 604800 (seconds) under [install]");
  }

  const uvFile = path.join(config, "uv", "uv.toml");
  const uv = read(uvFile);
  if (await which("uv")) {
    const age = /^\s*exclude-newer\s*=\s*["']?(.+?)["']?\s*(#.*)?$/m.exec(uv ?? "")?.[1];
    note(uvFile, !!age && age !== "false", age && age !== "false" ? "uv waits before it installs new releases" : 'no waiting period set for uv: set exclude-newer = "7 days"');
  }
  if (/^\s*index-strategy\s*=\s*["']unsafe-/m.test(uv ?? "")) note(uvFile, false, "an unsafe index strategy lets a public package replace a private one of the same name");

  for (const f of new Set(
    [env.PIP_CONFIG_FILE, path.join(config, "pip", "pip.conf"), path.join(home, ".pip", "pip.conf"), path.join(home, "Library", "Application Support", "pip", "pip.conf")].filter(
      (x): x is string => !!x,
    ),
  )) {
    const pip = read(f);
    if (!pip) continue;
    if (/^\s*extra-index-url\s*=/m.test(pip))
      note(f, false, "extra-index-url: pip takes the highest version from any index, so a public package can replace a private one of the same name. Use one index that serves both");
    if (/^\s*trusted-host\s*=/m.test(pip)) note(f, false, "trusted-host switches off certificate checks for that host");
    if (/^\s*(extra-)?index-url\s*=\s*https?:\/\/[^/\s]*:[^/\s]*@/m.test(pip)) note(f, false, "an index password is stored in plain text");
  }
  const pypirc = path.join(home, ".pypirc");
  if (/^\s*password[ \t]*[=:][ \t]*\S/m.test(read(pypirc) ?? ""))
    note(pypirc, false, "a PyPI token is stored in plain text: whoever gets it can publish in your name. Publish from CI with trusted publishing");
  for (const f of [path.join(env.CARGO_HOME ?? path.join(home, ".cargo"), "credentials.toml"), path.join(home, ".gem", "credentials")])
    if (/^\s*(token|:?rubygems_api_key)[ \t]*[=:][ \t]*\S/m.test(read(f) ?? "")) note(f, false, "a registry token that can publish is stored in plain text. Publish from CI with trusted publishing");
  return out;
}
