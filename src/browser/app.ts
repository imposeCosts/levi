import net from "node:net";
import { openInProject } from "../agents/project-box.js";
import type { Config } from "../config/schema.js";
import { isTrusted } from "../config/user.js";
import { sandboxUnavailable } from "../agents/sandbox.js";
import { install } from "../fix/run-tests.js";
import { inClone } from "../git/clones.js";
import { restore, snapshot } from "../git/worktree.js";
import { confine } from "../util/paths.js";
import { findBrowser, Page } from "./chrome.js";

/** Why findings are not tried in a browser here; null when they can be. */
export async function browserUnavailable(root: string, cfg: Config): Promise<string | null> {
  const { start } = cfg.browser;
  if (!start?.length) return "browser.start is not set in .levi/config.yaml: the command that starts your app";
  if (inClone(root) && !isTrusted(root, "browser.start", start)) return "browser.start of a repository that levi cloned is not approved";
  const box = await sandboxUnavailable();
  if (box) return `the app only runs in a sandbox while it is attacked (${box})`;
  return (await findBrowser()) ? null : "no Chrome or Chromium is installed";
}

const answers = (u: URL) =>
  new Promise<boolean>((resolve) => {
    const s = net.connect({ host: u.hostname.replace(/^\[|\]$/g, ""), port: Number(u.port || (u.protocol === "https:" ? 443 : 80)) });
    const end = (x: boolean) => {
      s.destroy();
      resolve(x);
    };
    s.setTimeout(1000, () => end(false));
    s.once("connect", () => end(true)).once("error", () => end(false));
  });

/** Checkouts whose packages are installed. */
const ready = new Set<string>();

/**
 * Starts the app of the checkout `cwd` in the sandbox, without your home directory and tokens, opens a
 * browser that reaches only that app, and stops both afterwards. Files the app wrote are put back.
 */
export async function withApp<T>(cwd: string, cfg: Config, use: (page: Page) => Promise<T>): Promise<T> {
  const { start, url, dir, env, readySeconds } = cfg.browser;
  const at = confine(cwd, dir);
  const u = new URL(url);
  // An app of yours that runs there already would be tested instead: other code, and your own data.
  if (await answers(u)) throw new Error(`something already answers at ${u.host}: stop it, or give levi another port (browser.start and browser.url)`);
  if (!ready.has(at)) {
    const why = await install(cwd, dir);
    if (why) throw new Error(why);
    ready.add(at);
  }
  const tree = await snapshot(cwd);
  try {
    const app = await openInProject(at, start!, { timeoutMs: 60 * 60_000, env });
    app.stdout.resume();
    let ended = false;
    void app.exited.then(() => (ended = true));
    let page: Page | undefined;
    try {
      for (const until = Date.now() + readySeconds * 1000; !(await answers(u)); await new Promise((r) => setTimeout(r, 200))) {
        if (ended) throw new Error(`the app did not start: ${app.stderrTail().trim().slice(-400) || start!.join(" ")}`);
        if (Date.now() > until) throw new Error(`the app did not answer at ${u.host} within ${readySeconds} seconds`);
      }
      page = await Page.launch((await findBrowser())!, u.origin);
      return await use(page);
    } finally {
      await page?.close();
      await app.stop();
    }
  } finally {
    await restore(cwd, tree);
  }
}
