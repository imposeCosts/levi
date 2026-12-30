import path from "node:path";
import { yaraRules } from "../setup/tools.js";
import { daysSinceUpdate, lastUpdateText, remindDays } from "../setup/reminder.js";
import { REGISTRY_RULES } from "../config/user.js";
import { sastBinary } from "../scanners/run.js";
import { BackendName } from "../config/schema.js";
import { readOutcomes, scores } from "../agents/outcomes.js";
import { ROLE_TIER, routingTable } from "../agents/router.js";
import { agentBadge } from "../util/agent-ui.js";
import { ProjectState } from "../config/state.js";
import { getBackend } from "../agents/backend.js";
import { noSandbox, sandboxUnavailable } from "../agents/sandbox.js";
import { GH_SECURE_REPO, ghSecureVersion } from "../scanners/gh-secure.js";
import { run, versionOf, which } from "../util/exec.js";
import { homePackageSettings } from "../detect/home-packages.js";
import { decisionStatus } from "../decisions/client.js";
import { cveMcpStatus } from "../knowledge/cve-mcp.js";
import { tariffStatus } from "../knowledge/tariff.js";
import { bold, dim, green, red, yellow } from "../util/log.js";

interface Check {
  name: string;
  role: string;
  ok: boolean | "warn";
  detail: string;
}

const TOOLS: Array<{ cmd: string; role: string; args?: string[]; required?: boolean; unversioned?: boolean; hint: string }> = [
  { cmd: "git", role: "worktrees, diffs", required: true, hint: "install git" },
  { cmd: "opengrep", role: "SAST (preferred)", hint: "levi setup opengrep" },
  { cmd: "semgrep", role: "SAST (fallback)", hint: "optional when opengrep is installed" },
  { cmd: "gitleaks", role: "secrets", args: ["version"], hint: "levi setup gitleaks" },
  { cmd: "osv-scanner", role: "SCA / vulnerable deps", hint: "levi setup osv-scanner" },
  { cmd: "trivy", role: "IaC misconfig + SCA", args: ["--version"], hint: "levi setup trivy" },
  { cmd: "zizmor", role: "GitHub Actions security", args: ["--version"], hint: "levi setup zizmor" },
  { cmd: "codegraph", role: "code index for agents (codeIndex.codegraph)", args: ["--version"], hint: "levi setup codegraph" },
  { cmd: "joern", role: "data flow for agents (codeIndex.joern, off by default)", unversioned: true, hint: "optional: levi setup joern (1.8 GB, needs Java 21)" },
  { cmd: "yr", role: "known malware in packages (dep-policy yara)", args: ["--version"], hint: "levi setup yara-x yara-rules" },
  { cmd: "guarddog", role: "malicious-package heuristics (dep-policy guarddog)", args: ["--version"], hint: "levi setup guarddog" },
  { cmd: "safe-chain", role: "install firewall (dep-policy safeChain)", args: ["--version"], hint: "optional: https://github.com/AikidoSec/safe-chain" },
  { cmd: "cryptogrep", role: "cryptography inventory", unversioned: true, hint: "optional: uv tool install git+https://github.com/trailofbits/cryptogrep" },
  { cmd: "cosign", role: "verify opengrep release signatures", args: ["version"], hint: "optional: https://docs.sigstore.dev/cosign/system_config/installation/" },
  { cmd: "gh", role: "draft PRs, GitHub malware advisories", hint: "https://cli.github.com" },
  { cmd: "glab", role: "settings on GitLab (scanners.gitlab)", hint: "optional: https://gitlab.com/gitlab-org/cli" },
  { cmd: "npm", role: "npm updates, package diffs", hint: "install Node.js" },
];

/** Only when asked, and only printed: these are personal files. */
async function packageSettings(json: boolean): Promise<number> {
  const notes = await homePackageSettings();
  if (json) console.log(JSON.stringify(notes, null, 2));
  else {
    console.log(bold("Package managers on this computer\n"));
    for (const n of notes) console.log(`${n.ok ? green("✓") : yellow("!")} ${n.text} ${dim(n.file)}`);
    if (!notes.length) console.log("nothing to report");
    console.log(dim("\nA project's own settings go first; `levi scan` checks those."));
  }
  return 0;
}

/** What the models did with this project's findings so far. */
function routingScores(state: ProjectState, json: boolean): number {
  const all = scores(readOutcomes(state));
  if (json) console.log(JSON.stringify(all, null, 2));
  else {
    console.log(bold("What each model did in this project\n"));
    for (const s of all) {
      console.log(
        `${s.role.padEnd(5)} ${s.level.padEnd(7)} ${s.model.padEnd(40)} ${`${s.accepted} of ${s.tries} attempts accepted`.padEnd(32)} ${dim([s.cost !== undefined ? `$${s.cost.toFixed(2)} each` : "", s.stoppedBy ? `most often stopped by: ${s.stoppedBy}` : ""].filter(Boolean).join(", "))}`,
      );
    }
    console.log(all.length ? dim("\nFew attempts say little. Kept in .levi/private/routing.jsonl, on this machine only.") : "nothing recorded yet: it starts with the next `levi fix`");
  }
  return 0;
}

export async function doctor(root: string, opts: { json?: boolean; packageSettings?: boolean; routing?: boolean }): Promise<number> {
  if (opts.packageSettings) return packageSettings(!!opts.json);
  const state = new ProjectState(root);
  if (opts.routing) return routingScores(state, !!opts.json);
  const cfg = state.config(); // without a project: your own settings
  const checks: Check[] = [];

  for (const t of TOOLS) {
    const v = t.unversioned ? ((await which(t.cmd)) ? "installed" : null) : await versionOf(t.cmd, t.args);
    checks.push({ name: t.cmd, role: t.role, ok: v ? true : t.required ? false : "warn", detail: v ?? `missing — ${t.hint}` });
  }
  if (await which("yr")) {
    const rules = yaraRules();
    checks.push({ name: "yara rules", role: "what yr looks for", ok: rules ? true : "warn", detail: rules ? path.basename(path.dirname(rules)) : "missing — levi setup yara-rules" });
  }
  {
    const days = daysSinceUpdate();
    const every = remindDays();
    checks.push({
      name: "last update",
      role: "of scanners and rules, with levi",
      ok: days !== null && days <= (every || 30) ? true : "warn",
      detail: `${lastUpdateText(days)}${days !== null && days <= (every || 30) ? "" : " — levi update"}`,
    });
  }
  if ((await sastBinary(cfg)) === "opengrep") {
    const others = cfg.scanners.rules.filter((r) => r !== "builtin" && !REGISTRY_RULES.test(r));
    if (!others.length)
      checks.push({
        name: "opengrep rules",
        role: "what opengrep looks for",
        ok: "warn",
        detail: "only levi's own few: opengrep cannot load Semgrep's online rules. For more, install semgrep and set scanners.sast: semgrep, or add rule folders to scanners.rules",
      });
  }
  const semgrepPath = await which("semgrep");
  if (semgrepPath?.startsWith("/snap/")) {
    checks.push({
      name: "semgrep (snap)",
      role: "SAST",
      ok: "warn",
      detail: "snap confinement blocks /tmp and hidden dirs, incl. .levi/.work worktrees: fix verification will fail. Use opengrep or `pipx install semgrep`.",
    });
  }
  const hasSast = checks.some((c) => (c.name === "opengrep" || c.name === "semgrep") && c.ok === true);
  if (!hasSast) checks.push({ name: "sast", role: "code scanning", ok: false, detail: "install opengrep or semgrep" });

  for (const name of BackendName.options) {
    const why = await (await getBackend(name)).unavailable(cfg);
    checks.push({ name: `backend:${name}`, role: "agent", ok: why ? "warn" : true, detail: why ?? "available" });
  }

  {
    const { lockdown } = cfg.agents;
    checks.push({
      name: "agent lockdown",
      role: "agents get levi's tools only",
      ok: lockdown ? true : "warn",
      detail: lockdown
        ? "on"
        : (await noSandbox(cfg))
          ? "off, but in force: agents keep their own tools only in a sandbox"
          : "off: agents keep their own tools, in the sandbox (agents.lockdown: true takes them away)",
    });
    const { mode } = cfg.agents.sandbox;
    const why = mode === "off" ? 'off (agents.sandbox.mode: "off")' : await sandboxUnavailable();
    checks.push({
      name: "agent sandbox",
      role: "keeps agents out of your home directory",
      ok: !why ? true : mode === "require" ? false : "warn",
      detail: why ? `${why} — agents run without it` : "bubblewrap",
    });
  }
  checks.push({
    name: "SOCKET_API_KEY",
    role: "Socket.dev supply-chain checks",
    ok: process.env.SOCKET_API_KEY || process.env.SOCKET_SECURITY_API_KEY ? true : "warn",
    detail: process.env.SOCKET_API_KEY || process.env.SOCKET_SECURITY_API_KEY ? "set" : "not set — Socket checks skipped (OSV, GitHub, deps.dev still run)",
  });
  if (await which("gh")) {
    const r = await run("gh", ["auth", "status"], { timeoutMs: 15_000, keepEnv: ["GH_TOKEN", "GITHUB_TOKEN"] });
    checks.push({
      name: "gh auth",
      role: "GitHub malware advisories, PRs",
      ok: r.exitCode === 0 ? true : "warn",
      detail: r.exitCode === 0 ? "logged in" : "not logged in — run `gh auth login`",
    });
    const secure = await ghSecureVersion();
    checks.push({
      name: "gh-secure",
      role: "security settings on GitHub (scanners.ghSecure)",
      ok: secure ? true : "warn",
      detail: secure ?? `missing — optional: gh extension install ${GH_SECURE_REPO}`,
    });
  }
  {
    const t = await tariffStatus();
    const repoUrl = state.exists() ? cfg.knowledge.tariff.url : undefined;
    checks.push({
      name: "tariff",
      role: "security knowledge (OWASP, CWE, CVE/KEV)",
      ok: t.ok ? (t.stale.length ? "warn" : true) : "warn",
      detail: t.ok
        ? `${t.url} (${t.source}), ${t.sources} sources${t.stale.length ? `; stale: ${t.stale.join(", ")}` : ""}`
        : t.error === "not configured"
          ? `not configured — set knowledge.tariff.url in ~/.config/levi/config.yaml or LEVI_TARIFF_URL${repoUrl ? " (the repo config's url is ignored)" : ""}`
          : `${t.url ?? ""} unreachable: ${t.error}`,
    });
  }
  {
    const c = await cveMcpStatus();
    checks.push({
      name: "cve-mcp",
      role: "live CVE triage, exploits and advisories",
      ok: c.ok && c.kevLoaded ? true : "warn",
      detail: c.ok
        ? `${c.detail}${c.kevLoaded ? "" : "; it could not load CISA's KEV list, so its answers are incomplete"}`
        : c.error === "not configured"
          ? "not configured — optional: knowledge.cveMcp.command in ~/.config/levi/config.yaml"
          : c.error,
    });
  }
  {
    const d = await decisionStatus();
    checks.push({ name: "decision model", role: "estimates for scans and fixes", ok: d.ok ? true : "warn", detail: d.detail });
  }
  checks.push({
    name: ".levi/",
    role: "project state",
    ok: state.exists() ? true : "warn",
    detail: state.exists()
      ? `initialised; findings and reports ${state.shared ? "can be committed (`levi findings private` keeps them out of git)" : "stay out of git"}`
      : "not initialised — run `levi init`",
  });

  const routes = await routingTable(cfg);
  if (opts.json) {
    console.log(JSON.stringify({ checks, routes }, null, 2));
  } else {
    console.log(bold("levi doctor\n"));
    for (const c of checks) {
      const mark = c.ok === true ? green("✓") : c.ok === "warn" ? yellow("!") : red("✗");
      console.log(`${mark} ${c.name.padEnd(22)} ${dim(c.role.padEnd(34))} ${c.detail}`);
    }
    console.log(bold(`\nWhich agent does what`) + dim(` (agents.mode: ${cfg.agents.mode}; change it in ~/.config/levi/config.yaml)\n`));
    for (const r of routes) {
      const tier = dim(ROLE_TIER[r.role].padEnd(6));
      if (!r.backend) {
        console.log(`${red("✗")} ${r.role.padEnd(13)} ${tier} no backend available`);
        continue;
      }
      const dest = r.where === "this machine" ? "on this machine" : `→ ${r.where}`;
      const fb = r.fallbacks.length ? dim(`  then ${r.fallbacks.join(", ")}`) : "";
      console.log(`${green("✓")} ${r.role.padEnd(13)} ${tier} ${agentBadge(r.backend)} ${dim(`(${dest}${r.model ? `, ${r.model}` : ""})`)}${fb}`);
    }
    console.log(
      dim(
        cfg.agents.routing === "on"
          ? "\nFixes (agents.routing: on): easy findings, such as cookie flags, start on the light model; login, access control,\ncryptography, race conditions, deserialization and critical ones are hard and also get the strong model for their test.\nAn attempt that a check rejects goes to the strong model. Results: levi doctor --routing"
          : "\nThe role alone decides (agents.routing: off). With `on`, the default, easy fixes start on the light model.",
      ),
    );
  }
  return checks.some((c) => c.ok === false) ? 1 : 0;
}
