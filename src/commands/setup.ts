import { confirm } from "@inquirer/prompts";
import { ProjectState } from "../config/state.js";
import { loadUserConfigRaw, saveUserSettings, userConfigFile } from "../config/user.js";
import { installSkills, skillsHome, TOB_COMMIT, TOB_COMMIT_DATE, TOB_REPO } from "../skills/trailofbits.js";
import { currentPlatform, fetchReleases, hashSource, installPick, type Pick, pickRelease, TOOLS, toolsHome, zipBlocked } from "../setup/tools.js";
import { installPack, packInstalled, RULE_PACKS, type RulePack, rulesHome } from "../scanners/rules.js";
import { which } from "../util/exec.js";
import { bold, dim, log } from "../util/log.js";
import { canAsk } from "../util/ask.js";

export interface SetupOptions {
  tools?: string[];
  dryRun?: boolean;
  yes?: boolean;
  force?: boolean;
  minAge?: number;
  requireSignatures?: boolean;
  trailofbitsSkills?: boolean;
  semgrepRules?: boolean;
}

async function setupSkills(opts: SetupOptions): Promise<number> {
  log.info(`Trail of Bits skills: ${TOB_REPO} at ${TOB_COMMIT.slice(0, 12)} (${TOB_COMMIT_DATE}), CC BY-SA 4.0`);
  log.info(dim(`  into ${skillsHome()}. levi's agents read them as instructions; nothing in them is run.`));
  if (opts.dryRun) return 0;
  if (!opts.yes) {
    if (!canAsk()) throw new Error("not a terminal: pass --yes to install, or --dry-run to only show the plan");
    if (!(await confirm({ message: "Install these skills?", default: true }))) return 1;
  }
  log.ok(`${await installSkills()} skills installed; to remove them, delete ${skillsHome()} (or set LEVI_SKILLS=off)`);
  return 0;
}

/** The rule packs that were asked for by name. A plain setup has none: their licences limit what you may do. */
function wantedPacks(opts: SetupOptions): RulePack[] {
  return RULE_PACKS.filter((p) => {
    if (!opts.tools?.includes(p.name)) return false;
    if (!packInstalled(p) || opts.force) return true;
    log.info(`  ${dim("·")} ${p.name.padEnd(12)} already installed (${p.commit.slice(0, 12)}); --force to replace`);
    return false;
  });
}

function showPack(p: RulePack): void {
  log.info(`  ${bold("+")} ${p.name.padEnd(12)} ${p.commit.slice(0, 12)} (${p.date})  ${p.repo}  ${dim("[pinned commit]")}`);
  log.info(`    ${p.licence}. ${p.terms}`);
}

/** Installing Joern by name means wanting it: switch it on, unless your settings say something about it. */
function useJoern(dryRun: boolean): void {
  const set = (loadUserConfigRaw().codeIndex as { joern?: boolean } | undefined)?.joern;
  if (set !== undefined) log.info(dim(`  codeIndex.joern is ${set} in ${userConfigFile()}; left as it is`));
  else if (dryRun) log.info(dim(`  would set codeIndex.joern: true in ${userConfigFile()}`));
  else {
    saveUserSettings([[["codeIndex", "joern"], true]]);
    log.ok(`switched on for all your projects: codeIndex.joern: true in ${userConfigFile()}`);
  }
}

/**
 * `levi setup`: install the scanners levi drives (opengrep, gitleaks,
 * osv-scanner, trivy, zizmor) and the code index (codegraph) from their GitHub releases, honouring the same
 * release cooldown as dependency updates and refusing unverifiable downloads.
 */
export async function setup(root: string, opts: SetupOptions): Promise<number> {
  if (opts.trailofbitsSkills) return setupSkills(opts);
  if (opts.semgrepRules) opts = { ...opts, tools: ["semgrep-rules"] };
  const platform = currentPlatform();
  const state = new ProjectState(root);
  const minAge = opts.minAge ?? (state.exists() ? state.depPolicy().cooldownDays : 7);
  const packNames = RULE_PACKS.map((p) => p.name);
  const wanted = opts.tools?.length ? opts.tools.filter((t) => !packNames.includes(t)) : TOOLS.filter((t) => !t.optional && (!t.only || t.only === platform.os)).map((t) => t.name);
  const unknown = wanted.filter((w) => !TOOLS.some((t) => t.name === w));
  if (unknown.length) throw new Error(`unknown tool(s): ${unknown.join(", ")} (known: ${[...TOOLS.map((t) => t.name), ...packNames].join(", ")})`);

  if (wanted.length) log.step(`checking ${wanted.join(", ")} for ${platform.os}/${platform.arch} — releases at least ${minAge} days old`);
  const picks: Pick[] = [];
  let failures = 0;
  for (const tool of TOOLS.filter((t) => wanted.includes(t.name))) {
    const onPath = await which(tool.bin);
    if (onPath && !opts.force) {
      if (tool.name === "joern") useJoern(!!opts.dryRun);
      log.info(`  ${dim("·")} ${tool.name.padEnd(12)} already installed (${onPath}); --force to replace`);
      continue;
    }
    try {
      const p = pickRelease(tool, await fetchReleases(tool.repo), platform, minAge);
      if ("error" in p) {
        log.warn(`  ${tool.name}: ${p.error}`);
        failures++;
        continue;
      }
      const why = tool.kind === "zip" ? await zipBlocked(tool, p.asset) : null;
      if (why) {
        log.warn(`  ${tool.name}: ${why}`);
        failures++;
        continue;
      }
      const verify = hashSource(p);
      const sig = p.release.assets.some((a) => a.name === `${p.asset.name}.sig`);
      log.info(
        `  ${bold("+")} ${tool.name.padEnd(12)} ${p.release.tag_name.padEnd(10)} ${Math.floor(p.ageDays)}d old  ${p.asset.name}  ` +
          dim(`[${verify ? (verify.kind === "digest" ? "sha256 digest" : "sha256 checksums file") : "NO CHECKSUM: will refuse"}${sig ? " + cosign" : ""}]`) +
          (p.asset.size > 300 * 1e6 ? `  ${bold(`${(p.asset.size / 1e9).toFixed(1)} GB`)}` : "") +
          (p.skippedNewer.length ? dim(`  (cooldown skipped ${p.skippedNewer.join(", ")})`) : ""),
      );
      picks.push(p);
    } catch (e) {
      log.warn(`  ${tool.name}: ${(e as Error).message}`);
      failures++;
    }
  }

  const packs = wantedPacks(opts);
  packs.forEach(showPack);

  if (picks.length === 0 && packs.length === 0) {
    log.ok(failures ? "nothing installable" : "everything is already installed");
    return failures ? 1 : 0;
  }
  if (packs.length) log.info(dim(`\n  rules go to ${rulesHome()}; levi scans use them from then on`));
  if (picks.length) log.info(dim(`\n  binaries go to ${toolsHome()}/<tool>/<version>/, linked from ~/.local/bin`));
  if (opts.dryRun) return 0;
  if (!opts.yes) {
    if (!canAsk()) throw new Error("not a terminal: pass --yes to install, or --dry-run to only show the plan");
    if (!(await confirm({ message: packs.length ? `Install ${[...picks.map((p) => p.tool.name), ...packs.map((p) => p.name)].join(", ")}?` : `Install ${picks.length} tool(s)?`, default: true })))
      return 1;
  }

  for (const p of picks) {
    if (p.tool.kind === "zip") log.step(`downloading ${(p.asset.size / 1e9).toFixed(1)} GB for ${p.tool.name}; this can take a while`);
    try {
      const r = await installPick(p, { requireSignature: !!opts.requireSignatures });
      log.ok(`${r.tool} ${r.version} → ${r.link ?? r.path}  (verified: ${r.verifiedBy.join(", ")})`);
      for (const w of r.warnings) log.warn(`  ${w}`);
      if (r.tool === "joern") useJoern(false);
    } catch (e) {
      log.error((e as Error).message);
      failures++;
    }
  }
  for (const p of packs) {
    try {
      const n = await installPack(p);
      log.ok(`${p.name} ${p.commit.slice(0, 12)}: ${n} security rules → ${rulesHome()}/${p.name}  (verified: commit id)`);
    } catch (e) {
      log.error(`${p.name}: ${(e as Error).message}`);
      failures++;
    }
  }
  log.info(dim("\nRun `levi doctor` to check everything."));
  return failures ? 1 : 0;
}
