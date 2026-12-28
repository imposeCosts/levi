import { spawnSync } from "node:child_process";
import { select } from "@inquirer/prompts";
import { openDraftPr } from "../git/pull-request.js";
import { strippedEnv } from "../util/exec.js";
import { bold, dim, log } from "../util/log.js";
import { canAsk } from "../util/ask.js";

export interface FixBranch {
  root: string;
  branch: string;
  base: string;
  /** The PR description. */
  body: string;
  commits: number;
  prOpened: boolean;
}

export function nextStepsText(b: Pick<FixBranch, "branch" | "base" | "prOpened">): string {
  const range = `${b.base.slice(0, 10)}..${b.branch}`;
  return [
    `  review   git log -p ${range}`,
    b.prOpened ? "" : `  share    levi pr ${b.branch}   ${dim("pushes it and opens a draft pull request")}`,
    `  merge    git merge ${b.branch}   ${dim("when you are happy with it")}`,
    `  discard  git branch -D ${b.branch}`,
    `  ${dim("then run `levi scan` after merging, so the fixed findings are closed")}`,
  ]
    .filter(Boolean)
    .join("\n");
}

/** The fixes stay on their own branch: say so, and ask what to do with it. levi never merges. */
export async function nextSteps(b: FixBranch, tty = canAsk()): Promise<void> {
  log.info(`\n${bold("Your current branch is unchanged.")} The fixes are on ${bold(b.branch)}.\n\nNext:\n${nextStepsText(b)}\n`);
  if (!tty) return;
  let prOpened = b.prOpened;
  for (;;) {
    let choice: "keep" | "diff" | "pr";
    try {
      choice = await select<"keep" | "diff" | "pr">({
        message: "What do you want to do now?",
        choices: [
          { name: "Keep the branch and finish", value: "keep" as const },
          { name: "Show the changes", value: "diff" as const },
          ...(prOpened ? [] : [{ name: "Push it and open a draft pull request", value: "pr" as const }]),
        ],
      });
    } catch (e) {
      if ((e as Error).name === "ExitPromptError") return;
      throw e;
    }
    if (choice === "keep") return;
    if (choice === "diff") {
      spawnSync("git", ["log", "-p", "--no-ext-diff", `${b.base}..${b.branch}`], { cwd: b.root, env: strippedEnv(), stdio: "inherit" });
      continue;
    }
    try {
      log.ok(`draft PR: ${await openDraftPr(b.root, { branch: b.branch, title: `levi: security fixes (${b.commits})`, body: b.body, since: b.base })}`);
      prOpened = true;
    } catch (e) {
      log.warn(`draft PR not opened: ${(e as Error).message}`);
    }
  }
}
