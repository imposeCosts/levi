import { get } from "../scanners/github.js";
import { redact } from "../util/events.js";
import { run, which } from "../util/exec.js";
import { plain } from "../util/log.js";

/**
 * What went wrong here before: security fixes in the git log, and advisories that the project
 * published itself. A kind of bug that happened once tends to come back.
 */

const WORDS = [
  "CVE-[0-9]{4}-[0-9]+",
  "GHSA-[a-z0-9]{4}",
  "vulnerab",
  "security (fix|issue|bug|hole|patch)",
  "fix\\(security\\)",
  "\\b(XSS|CSRF|SSRF|XXE|RCE|IDOR|ReDoS)\\b",
  "(sql|command|code|template|header|log) injection",
  "(path|directory) traversal",
  "open redirect",
  "privilege escalation",
  "(auth|authentication|authorization|permission) bypass",
  "prototype pollution",
  "cross-site",
];
/** Updates of a dependency name its CVE, and say nothing about this code. */
const DEPENDENCY = /^(deps|build\(deps|chore\(deps|fix\(deps|bump |update (dependency|module) |upgrade )/i;
const MAX = 30;

export async function securityHistory(root: string): Promise<string> {
  const lines: string[] = [];
  const r = await run("git", ["log", "--no-merges", "-E", "-i", ...WORDS.map((w) => `--grep=${w}`), "-n", "300", "--date=short", "--format=%h%x09%ad%x09%s"], { cwd: root, timeoutMs: 30_000 }).catch(
    () => null,
  );
  for (const l of r?.exitCode === 0 ? r.stdout.split("\n") : []) {
    const [hash, date, ...subject] = l.split("\t");
    const s = subject.join(" ");
    if (hash && s && !DEPENDENCY.test(s) && lines.length < MAX) lines.push(`- commit ${hash} ${date}: ${redact(plain(s, 160))}`);
  }
  if (await which("gh")) {
    // gh fills in the repository from the remote. Without one, or without access, there is nothing to add.
    const a = await get<Array<{ ghsa_id?: string; summary?: string; severity?: string; published_at?: string }>>(root, "repos/{owner}/{repo}/security-advisories?state=published&per_page=20").catch(
      () => null,
    );
    for (const x of a?.ok && Array.isArray(a.data) ? a.data : [])
      lines.push(
        `- advisory ${plain(String(x.ghsa_id ?? ""), 30)} ${plain(String(x.severity ?? ""), 12)} ${String(x.published_at ?? "").slice(0, 10)}: ${redact(plain(String(x.summary ?? ""), 200))}`,
      );
  }
  return lines.join("\n");
}
