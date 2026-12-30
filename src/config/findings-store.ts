import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmdirSync } from "node:fs";
import { select } from "@inquirer/prompts";
import YAML from "yaml";
import { run } from "../util/exec.js";
import { bold, dim, log } from "../util/log.js";
import { confineWrite, writeFileNoFollow } from "../util/paths.js";
import type { ProjectState } from "./state.js";

/** Where the ledger and the reports are kept: on this machine, or in the repository for the team. */
export type Store = "local" | "repo";

/** Files of levi's in the old place, that git has or would take with the next `git add`. */
async function inGit(root: string): Promise<{ tracked: number }> {
  const r = await run("git", ["ls-files", "-z", "--", ".levi/findings.json", ".levi/reports"], { cwd: root, timeoutMs: 30_000 });
  return { tracked: r.exitCode === 0 ? r.stdout.split("\0").filter(Boolean).length : 0 };
}

/** Records the choice in the project's config, and leaves the rest of that file as it is. */
function choose(state: ProjectState, store: Store): void {
  const file = confineWrite(state.root, ".levi/config.yaml");
  const doc = YAML.parseDocument(existsSync(file) ? readFileSync(file, "utf8") : "version: 1\n");
  doc.setIn(["findings", "store"], store);
  writeFileNoFollow(file, String(doc));
}

/** Moves the ledger and the reports. Overwrites nothing: what is there in both places stays, and is named. */
export function moveFindings(state: ProjectState, to: Store): { moved: number; left: string[] } {
  const [from, dest] = to === "local" ? ["", "private/"] : ["private/", ""];
  if (to === "local") state.ensurePrivate();
  const pairs: Array<[string, string]> = [[`${from}findings.json`, `${dest}findings.json`]];
  const reports = confineWrite(state.root, `.levi/${from}reports`);
  if (existsSync(reports)) for (const f of readdirSync(reports)) pairs.push([`${from}reports/${f}`, `${dest}reports/${f}`]);
  mkdirSync(confineWrite(state.root, `.levi/${dest}reports`), { recursive: true });
  const left: string[] = [];
  let moved = 0;
  for (const [a, b] of pairs) {
    if (!lstatSync(state.p(a), { throwIfNoEntry: false })) continue;
    if (lstatSync(state.p(b), { throwIfNoEntry: false })) left.push(`.levi/${a}`);
    else {
      renameSync(state.p(a), state.p(b));
      moved++;
    }
  }
  if (existsSync(reports) && !readdirSync(reports).length) rmdirSync(reports);
  return { moved, left };
}

/** `levi findings [private|shared]`: say where they are, or move them. Never touches git's history. */
export async function findingsStore(state: ProjectState, to?: Store): Promise<number> {
  if (!state.exists()) throw new Error("run `levi init` first");
  if (!to) {
    log.info(
      state.shared
        ? `Findings and reports are in ${bold(".levi/")}: everyone who can read the repository can read them once they are committed.`
        : `Findings and reports are in ${bold(".levi/private/")}: on this machine only.`,
    );
    log.info(dim(state.shared ? "`levi findings private` moves them out of git" : "`levi findings shared` moves them to where they can be committed"));
    return 0;
  }
  const { tracked } = to === "local" ? await inGit(state.root) : { tracked: 0 };
  const { moved, left } = moveFindings(state, to);
  choose(state, to);
  log.ok(
    `${moved ? `moved ${moved} file(s) and folder(s)` : "nothing to move"}: findings and reports are ${to === "local" ? "in .levi/private/ now, on this machine only" : "in .levi/ now, and can be committed"}`,
  );
  if (left.length) log.warn(`left alone, because the other place has a file of that name: ${left.slice(0, 5).join(", ")}${left.length > 5 ? ` and ${left.length - 5} more` : ""}`);
  if (tracked) log.warn(`git still has ${tracked} of these files: commit their deletion. Older commits keep them, and levi does not rewrite history`);
  if (to === "repo") log.warn("they name weaknesses that are still open, and can say how to attack them: not for a public repository");
  return left.length ? 2 : 0;
}

/** A project from before findings were private: ask once, and move nothing without a yes. */
export async function settleFindings(state: ProjectState, tty: boolean): Promise<void> {
  if (!state.exists() || !state.undecided()) return;
  if (!tty) {
    log.warn("findings and reports are in .levi/, where they can be committed. Keep them out of git with `levi findings private`, or keep sharing them with `levi findings shared`");
    return;
  }
  const choice = await select<Store | "later">({
    message: "levi now keeps findings and reports out of git, because they describe weaknesses that are still open. This project has them in .levi/, where they can be committed. What should happen?",
    choices: [
      { name: "Move them to .levi/private/, on this machine only (recommended)", value: "local" },
      { name: "Keep them where the team shares them (only for a private repository)", value: "repo" },
      { name: "Decide later", value: "later" },
    ],
  });
  if (choice !== "later") await findingsStore(state, choice);
}
