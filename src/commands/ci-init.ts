import { existsSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { confirm } from "@inquirer/prompts";
import { gitHubResolver, pinActions, type Resolver } from "../ci/fixers.js";
import { ProjectState } from "../config/state.js";
import { REPO } from "../git/clones.js";
import { isGitRepo } from "../git/worktree.js";
import { canAsk } from "../util/ask.js";
import { log } from "../util/log.js";
import { confineWrite, writeFileNoFollow } from "../util/paths.js";

export interface CiInitOptions {
  /** Repository levi is installed from: owner/name, or owner/name@tag-or-branch. */
  source?: string;
  codeScanning?: boolean;
  weekly?: boolean;
  daily?: boolean;
  hardenRunner?: boolean;
  maxMinutes?: number;
  yes?: boolean;
  force?: boolean;
  /** For tests: resolve tags without the network. */
  resolver?: Resolver;
}

const CHECKOUT = "actions/checkout@v7";
const NODE = "actions/setup-node@v7";
const HARDEN = "step-security/harden-runner@v2";
const UPLOAD = "github/codeql-action/upload-sarif@v4";

/** Steps that get the code and levi. levi is built outside the workspace, from one fixed commit. */
const prepare = (repo: string, sha: string, o: { harden?: boolean; scanners?: boolean } = {}) => `${
  o.harden
    ? `      - uses: ${HARDEN} # first, so that it sees every later step
        with:
          egress-policy: audit # after a few runs: block, with allowed-endpoints
`
    : ""
}      - uses: ${CHECKOUT}
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: ${NODE}
        with:
          node-version: 24
      - name: Install levi${o.scanners === false ? "" : " and its scanners"} # no token here
        working-directory: \${{ runner.temp }}
        run: |
          git init -q levi && cd levi
          git fetch -q --depth 1 https://github.com/${repo}.git ${sha}
          git checkout -q FETCH_HEAD
          corepack enable
          pnpm install --frozen-lockfile
          pnpm run build
${
  o.scanners === false
    ? ""
    : `          node dist/cli.js setup --yes
          echo "$HOME/.local/bin" >> "$GITHUB_PATH"
`
}`;
const LEVI = 'node "$RUNNER_TEMP/levi/dist/cli.js"';

export function checkWorkflow(repo: string, sha: string, codeScanning = false, harden = false): string {
  return `# Written by \`levi ci init\`. Checks what a pull request adds; runs no AI agent and needs no secret.
name: levi

on:
  pull_request:
${codeScanning ? "  push:\n    branches: [main, master]\n" : ""}
permissions:
  contents: read

concurrency:
  group: levi-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  pull-request:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
${prepare(repo, sha, { harden })}      - name: New findings
        run: ${LEVI} scan --since "$BASE"
        env:
          BASE: \${{ github.event.pull_request.base.sha }}
      - name: New and changed packages
        if: \${{ !cancelled() }}
        run: ${LEVI} deps diff "$BASE" --no-agent
        env:
          BASE: \${{ github.event.pull_request.base.sha }}
          GH_TOKEN: \${{ github.token }}
${
  codeScanning
    ? `
  security-tab:
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
      security-events: write # upload the findings
    steps:
${prepare(repo, sha, { harden })}      - name: Scan
        # Exit code 2 means findings: they belong in the Security tab, not in a red cross.
        run: ${LEVI} scan --no-verify --sarif "$RUNNER_TEMP/levi.sarif" || [ $? -eq 2 ]
      - uses: ${UPLOAD}
        with:
          sarif_file: \${{ runner.temp }}/levi.sarif
`
    : ""
}`;
}

export function weeklyWorkflow(repo: string, sha: string, maxMinutes: number, harden = false): string {
  return `# Written by \`levi ci init --weekly\`. An AI agent fixes what it can and opens a draft pull request.
# Needs the secret ANTHROPIC_API_KEY, and "Allow GitHub Actions to create and approve pull requests"
# in Settings > Actions > General. Costs money on every run, limited only by time:
# set a spending limit for the key in the Claude Console as well.
name: levi weekly

on:
  schedule:
    - cron: "23 4 * * 1"
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: levi-weekly

jobs:
  secure:
    runs-on: ubuntu-latest
    timeout-minutes: 120
    permissions:
      contents: write # push levi's branch
      pull-requests: write # open the draft pull request
    steps:
${prepare(repo, sha, { harden })}      - name: Check, fix and open a draft pull request
        run: |
          gh auth setup-git
          ${LEVI} --auto secure --backend anthropic-api --max-minutes ${maxMinutes}
        env:
          ANTHROPIC_API_KEY: \${{ secrets.ANTHROPIC_API_KEY }}
          GH_TOKEN: \${{ github.token }}
`;
}

export function dailyWorkflow(repo: string, sha: string, harden = false): string {
  return `# Written by \`levi ci init --daily\`. Asks osv.dev whether a package in your lockfiles was reported as
# malware since yesterday. Runs no scanner and no AI agent, and needs no secret. A red run means: look.
name: levi daily

on:
  schedule:
    - cron: "41 5 * * *"
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: levi-daily

jobs:
  watch:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
${prepare(repo, sha, { harden, scanners: false })}      - name: Malware reports
        run: ${LEVI} watch
`;
}

/** `levi ci init`: write GitHub Actions workflows that run levi, with everything pinned to commits. */
export async function ciInit(root: string, o: CiInitOptions): Promise<number> {
  if (!(await isGitRepo(root))) throw new Error(`${root} is not a git repository`);
  if (!o.source) throw new Error("say where GitHub can get levi from: --source <owner/name[@tag]>, a repository the workflow may read");
  const [repo, ref = "main", extra] = o.source.split("@");
  if (!REPO.test(repo!) || extra !== undefined) throw new Error(`"${o.source}" is not owner/name or owner/name@tag`);
  if (o.maxMinutes !== undefined && !(o.maxMinutes > 0 && o.maxMinutes <= 90)) throw new Error("--max-minutes must be from 1 to 90");
  const resolve = o.resolver ?? gitHubResolver;
  const sha = /^[0-9a-f]{40}$/.test(ref) ? ref : await resolve(repo!, ref);
  if (!sha) throw new Error(`cannot find ${repo}@${ref} on github.com. The workflow could not install levi from it either, unless the repository is public`);

  const files: Array<[string, string]> = [[".github/workflows/levi.yml", checkWorkflow(repo!, sha, o.codeScanning, o.hardenRunner)]];
  if (o.weekly) files.push([".github/workflows/levi-weekly.yml", weeklyWorkflow(repo!, sha, o.maxMinutes ?? 30, o.hardenRunner)]);
  if (o.daily) files.push([".github/workflows/levi-daily.yml", dailyWorkflow(repo!, sha, o.hardenRunner)]);
  const ready: Array<{ file: string; abs: string; text: string }> = [];
  for (const [file, template] of files) {
    const { text, unresolved } = await pinActions(template, resolve);
    if (unresolved.length) throw new Error(`cannot find the commit of ${unresolved.join(", ")}: nothing was written`);
    const abs = confineWrite(root, file);
    const old = existsSync(abs) ? readFileSync(abs, "utf8") : null;
    if (old === text) {
      log.ok(`${file} is up to date`);
      continue;
    }
    if (old !== null && !o.force) throw new Error(`${file} exists and is different: --force replaces it`);
    ready.push({ file, abs, text });
  }
  if (!ready.length) return 0;
  for (const r of ready) log.info(`\n${r.file}:\n\n${r.text}`);
  if (!o.yes) {
    if (!canAsk()) throw new Error("nothing was written: add --yes to write without a question");
    if (!(await confirm({ message: `Write ${ready.map((r) => r.file).join(" and ")}?`, default: true }))) return 0;
  }
  for (const r of ready) {
    mkdirSync(path.dirname(r.abs), { recursive: true });
    writeFileNoFollow(r.abs, r.text);
    log.ok(`wrote ${r.file}`);
  }
  if ((o.codeScanning || o.weekly) && !new ProjectState(root).exists()) log.warn("these jobs need .levi/ in the repository: run `levi init` and commit it");
  if (o.codeScanning) log.info("The Security tab is free for public repositories; private ones may need a paid GitHub plan.");
  if (o.weekly) {
    log.info("Add the secret ANTHROPIC_API_KEY, with a spending limit set in the Claude Console: levi cannot see what the API costs.");
    log.info(
      "Also allow GitHub Actions to create pull requests (Settings > Actions > General).\nPull requests opened by a workflow do not start other workflows: close and reopen one to run your checks on it.",
    );
  }
  if (o.daily) log.info("GitHub tells whoever last edited the schedule when a daily run fails, and stops schedules in public repositories after 60 days without activity.");
  if (o.hardenRunner) log.info("Harden-Runner only records for now. Private repositories and your own runners need a paid StepSecurity plan.");
  log.info("Commit the file and open a pull request to see it work.");
  return 0;
}
