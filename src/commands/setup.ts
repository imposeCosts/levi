import { checkbox, confirm } from "@inquirer/prompts";
import { ProjectState } from "../config/state.js";
import { loadUserConfigRaw, saveUserSettings, userConfigFile } from "../config/user.js";
import { installSkills, skillsHome, TOB_COMMIT, TOB_COMMIT_DATE, TOB_REPO, trailofbitsSkills } from "../skills/trailofbits.js";
import { currentPlatform, fetchReleases, hashSource, installPick, isCurrent, ownVersion, type Pick, pickRelease, type Platform, TOOLS, toolsHome, zipBlocked } from "../setup/tools.js";
import { type GuardDogPlan, guardDogCurrent, installGuardDog, planGuardDog } from "../setup/guarddog.js";
import { markUpdated } from "../setup/reminder.js";
import { pullRules, ruleRepos } from "../setup/rule-repos.js";
import { versionOf, which } from "../util/exec.js";
import { installPack, packInstalled, RULE_PACKS, type RulePack, rulesHome } from "../scanners/rules.js";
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
  /** `levi update`: newer versions of what is here, and nothing that is not. */
  update?: boolean;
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

const SKILLS = "trailofbits-skills";

/**
 * Tick what to install: the usual tools start on, the big or special ones off. What is already here
 * is not asked about; rules that levi installed are kept, so that they are brought up to date.
 */
async function chooseTools(platform: Platform, force: boolean): Promise<string[]> {
  const keep: string[] = [];
  const here: string[] = [];
  const choices: { name: string; value: string; checked: boolean }[] = [];
  const offer = (name: string, role: string, checked: boolean) => choices.push({ name: `${name.padEnd(18)} ${role}`, value: name, checked });
  for (const t of TOOLS.filter((x) => !x.only || x.only === platform.os)) {
    const installed = t.kind === "data" ? await ownVersion(t) : await which(t.bin);
    if (!installed || force) offer(t.name, `${t.role}${t.name === "joern" ? "; 1.8 GB, needs Java 21" : ""}`, !t.optional);
    else if (t.kind === "data") keep.push(t.name);
    else here.push(t.name);
  }
  if (!(await which("guarddog")) || force) offer("guarddog", "heuristics for malicious packages; 120 MB, needs uv", false);
  else here.push("guarddog");
  if (!trailofbitsSkills().length || force) offer(SKILLS, "security skills that levi's agents read as instructions", false);
  else here.push(SKILLS);
  if (here.length) log.info(dim(`  already installed: ${here.join(", ")}`));
  if (!choices.length) return keep;
  return [...keep, ...(await checkbox({ message: "Install which? (space switches one on or off, enter confirms)", choices, pageSize: 15 }))];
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
  const choose = !opts.tools?.length && !opts.update && !opts.yes && !opts.dryRun && canAsk();
  const chosen = choose ? await chooseTools(platform, !!opts.force) : null;
  if (chosen?.length === 0) {
    log.info("nothing to install");
    return 0;
  }
  const skills = !!chosen?.includes(SKILLS);
  const wanted = chosen
    ? chosen.filter((n) => n !== SKILLS)
    : opts.tools?.length
      ? opts.tools.filter((t) => !packNames.includes(t))
      : TOOLS.filter((t) => !t.optional && (!t.only || t.only === platform.os)).map((t) => t.name);
  const unknown = wanted.filter((w) => w !== "guarddog" && !TOOLS.some((t) => t.name === w));
  if (unknown.length) throw new Error(`unknown tool(s): ${unknown.join(", ")} (known: ${[...TOOLS.map((t) => t.name), "guarddog", ...packNames].join(", ")})`);

  if (opts.update || wanted.length)
    log.step(
      opts.update ? `looking for newer scanners and rules, at least ${minAge} days old` : `checking ${wanted.join(", ")} for ${platform.os}/${platform.arch} — releases at least ${minAge} days old`,
    );
  const picks: Pick[] = [];
  let failures = 0;
  const missing: string[] = [];
  for (const tool of TOOLS.filter((t) => (opts.update ? !t.only || t.only === platform.os : wanted.includes(t.name)))) {
    const onPath = tool.kind === "data" ? null : await which(tool.bin);
    const own = await ownVersion(tool);
    if (opts.update && !onPath && !own) {
      if (!tool.optional) missing.push(tool.name);
      continue;
    }
    if (onPath && !opts.force && !opts.update) {
      if (tool.name === "joern") useJoern(!!opts.dryRun);
      log.info(`  ${dim("·")} ${tool.name.padEnd(12)} already installed (${onPath}); --force to replace`);
      continue;
    }
    try {
      const releases = await fetchReleases(tool.repo);
      const p = pickRelease(tool, releases, platform, minAge);
      if ("error" in p) {
        log.warn(`  ${tool.name}: ${p.error}`);
        failures++;
        continue;
      }
      if (opts.update && !own) {
        const v = `${await versionOf(tool.bin, tool.name === "gitleaks" ? ["version"] : undefined)}`;
        const current = v.includes(p.release.tag_name.replace(/^v/, ""));
        log.info(
          `  ${dim("·")} ${tool.name.padEnd(12)} ${current ? `up to date (${p.release.tag_name})` : `not installed by levi (${onPath}): update it the way you installed it, to ${p.release.tag_name}`}`,
        );
        continue;
      }
      if ((tool.kind === "data" || opts.update) && !opts.force && own && isCurrent(own, p, releases)) {
        log.info(`  ${dim("·")} ${tool.name.padEnd(12)} up to date (${own})`);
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

  let dog: GuardDogPlan | null = null;
  if (opts.update ? await which("guarddog") : wanted.includes("guarddog")) {
    try {
      const p = await planGuardDog(minAge);
      if ("error" in p) throw new Error(p.error);
      if (guardDogCurrent(p) && !opts.force) log.info(`  ${dim("·")} ${"guarddog".padEnd(12)} up to date (${p.have})`);
      else {
        dog = p;
        log.info(`  ${bold("+")} ${"guarddog".padEnd(12)} ${p.want}  with uv, about 120 MB  ${dim("[ready-made builds past the cooldown only]")}`);
      }
    } catch (e) {
      log.warn(`  guarddog: ${(e as Error).message}`);
      failures++;
    }
  }
  const repos = opts.update ? await ruleRepos() : [];
  for (const d of repos) log.info(`  ${bold("+")} rules in ${d}  ${dim("[git pull --ff-only]")}`);
  if (missing.length) log.info(dim(`  not installed: ${missing.join(", ")} (levi setup installs them)`));

  if (skills) log.info(`  ${bold("+")} ${SKILLS}  ${TOB_REPO} at ${TOB_COMMIT.slice(0, 12)} (${TOB_COMMIT_DATE}), CC BY-SA 4.0`);

  const packs = wantedPacks(opts);
  packs.forEach(showPack);

  const total = picks.length + (dog ? 1 : 0) + (skills ? 1 : 0) + repos.length + packs.length;
  const finish = () => {
    if (!failures && !opts.dryRun && (opts.update || !opts.tools?.length)) markUpdated();
    if (opts.update) {
      log.info(dim("  always current, nothing to update: osv.dev, CISA KEV, trivy's checks; Semgrep's online rules once a week"));
      log.info(dim("  the packages of a project are its own: levi deps --outdated"));
    }
    return failures ? 1 : 0;
  };
  if (total === 0) {
    log.ok(failures ? "nothing installable" : opts.update ? "everything levi installed is up to date" : "everything is already installed");
    return finish();
  }
  if (packs.length) log.info(dim(`\n  rules go to ${rulesHome()}; levi scans use them from then on`));
  if (picks.length) log.info(dim(`\n  binaries go to ${toolsHome()}/<tool>/<version>/, linked from ~/.local/bin`));
  if (opts.dryRun) return 0;
  if (!opts.yes) {
    if (!canAsk()) throw new Error("not a terminal: pass --yes to install, or --dry-run to only show the plan");
    const names = [...picks.map((p) => p.tool.name), ...(dog ? ["guarddog"] : []), ...packs.map((p) => p.name)];
    if (!(await confirm({ message: opts.update ? `Update ${total}?` : packs.length ? `Install ${names.join(", ")}?` : `Install ${total} tool(s)?`, default: true }))) return 1;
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
  if (dog) {
    try {
      await installGuardDog(dog);
      log.ok(`guarddog ${dog.want}`);
    } catch (e) {
      log.error((e as Error).message);
      failures++;
    }
  }
  if (skills) {
    try {
      log.ok(`${await installSkills()} skills installed in ${skillsHome()}`);
    } catch (e) {
      log.error(`${SKILLS}: ${(e as Error).message}`);
      failures++;
    }
  }
  for (const d of repos) {
    try {
      log.ok(`rules in ${d}: ${(await pullRules(d)) ? "updated" : "up to date"}`);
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
  return finish();
}
