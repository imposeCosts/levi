import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import path from "node:path";
import { z } from "zod";
import type { Backend } from "../agents/backend.js";
import { extractList, field, type ListAnswer } from "../agents/parse.js";
import { type HuntAim, huntPrompt, huntRepairPrompt, huntSystem, threatContext, verifyPrompt, verifySystem } from "../agents/prompts.js";
import { backendFor } from "../agents/router.js";
import { type BackendName, type Finding, type LedgerEntry, Severity, type ThreatModel } from "../config/schema.js";
import type { ProjectState } from "../config/state.js";
import { userConfigDir } from "../config/user.js";
import { headOf } from "../git/worktree.js";
import { mapOwasp } from "../owasp/mapping.js";
import { fingerprint } from "../scanners/normalize.js";
import { agentBadge } from "../util/agent-ui.js";
import { redact } from "../util/events.js";
import { isIgnored, visibleFiles } from "../util/gitignore.js";
import { log, plain } from "../util/log.js";
import { confine, IGNORED_DIRS } from "../util/paths.js";
import { mapLimit } from "../util/pool.js";
import { prepareIndexes } from "../index/prepare.js";
import { openFindings } from "./ledger.js";

/**
 * Agents read the project's own code and look for vulnerabilities, whatever the scanners report:
 * most serious bugs match no scanner rule. Scanner findings are leads for them, nothing more.
 * What an agent claims is checked by code (the place exists, the quoted line is there) and then
 * goes through the same ledger and the same sceptical verifier as a scanner finding.
 */

/** The `tool` of findings that an agent made. */
export const HUNT_TOOL = "levi-hunt";
/** The `tool` of findings from a report that you gave to `levi triage`. */
export const IMPORT_TOOL = "levi-import";
/** No scanner here can say whether these are still there: an agent looks at the code. */
export const hasNoRule = (f: Pick<Finding, "tool">): boolean => f.tool === HUNT_TOOL || f.tool === IMPORT_TOOL;

const CODE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|py|rb|go|java|kts?|scala|groovy|php|cs|fs|rs|c|cc|cpp|cxx|h|hpp|m|mm|swift|dart|exs?|erl|pl|pm|lua|sh|bash|ps1|sql|graphql|sol)$/i;
const NOT_READ =
  /(^|\/)(tests?|__tests__|__mocks__|specs?|fixtures?|e2e|testdata|third_party|generated)\/|[._-](test|spec|stories|min|generated|pb)\.[^/]+$|_test\.(go|py)$|(^|\/)test_[^/]+\.py$|\.d\.[cm]?ts$/i;
const MAX_FILE_BYTES = 400 * 1024;
const BATCH_FILES = 8;
const BATCH_LINES = 3500;
const MAX_PER_BATCH = 10;
/** How far the line an agent names may be from the line it quotes. */
const NEAR = 40;

/**
 * Input "cleaned" by taking out shell or path characters: a deny-list, which usually misses some (CWE-184).
 * In PHP, JavaScript and Python, and only where the replacement is empty: tidying whitespace or a slug is no filter.
 */
export const STRIPS_CHARACTERS = new RegExp(
  [
    /str_i?replace\s*\(\s*array_keys\s*\(/,
    /str_i?replace\s*\(\s*(?:\[|array\s*\()?\s*(?:(?:'[^'\n]{1,12}'|"[^"\n]{1,12}")\s*,\s*){0,20}?['"](?:[;|&`]{1,2}|\.\.[\\/]{0,2})\s?['"][^\n]{0,200}?,\s*(?:''|"")\s*,/,
    /(?:preg_replace|\bre\.sub)\s*\(\s*r?['"][^\n]{0,80}?(?:\[(?!\^)[^\]\n]{0,60}[;|&`][^\]\n]{0,60}\]|\\\.\\\.)[^\n]{0,80}?['"]\s*,\s*r?(?:''|"")/,
    /\.replace(?:All)?\s*\(\s*\/[^\n]{0,80}?(?:\[(?!\^)[^\]\n]{0,60}[;|&`][^\]\n]{0,60}\]|\\\.\\\.)[^\n]{0,80}?\/[a-z]*\s*,\s*(?:''|"")/,
    /\.replace(?:All)?\s*\(\s*['"](?:[;|&`]{1,2}|\.\.[\\/]{0,2})['"]\s*,\s*(?:''|"")/,
  ]
    .map((r) => r.source)
    .join("|"),
);

/** What makes a file worth reading first: outside input, and places where it can do harm. */
const SIGNS: Array<[RegExp, number]> = [
  [
    /\b(req|request|ctx|event)\.(headers?|body|query|params|cookies?|url|files?|args|form|json|GET|POST)\b|\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)|@(Get|Post|Put|Delete|Patch|Request)Mapping|http\.(Request|HandleFunc)|\bgetParameter\(/,
    4,
  ],
  [
    /\b(app|router|server|api|blueprint|bp)\.(get|post|put|patch|delete|all|use|route)\(|createServer\(|addEventListener\(\s*["']fetch|export\s+(async\s+)?(function|const)\s+(GET|POST|PUT|PATCH|DELETE|middleware)\b|["']use server["']/,
    4,
  ],
  [/\b(auth\w*|login|logout|session|permission|isAdmin|role|token|jwt|csrf|cors|oauth|password|signature)\b/i, 3],
  [/\b(exec\w*|spawn|system|popen|subprocess|eval|Function|deserialize|unserialize|pickle|yaml\.load|ObjectInputStream)\s*\(/, 3],
  [/\b(SELECT|INSERT|UPDATE|DELETE)\b.+\b(FROM|INTO|SET|WHERE)\b|\.(query|raw|execute)\(/, 3],
  [/\b(fetch|axios|urlopen|requests\.\w+|http\.Get|HttpClient)\b|\bredirect\w*\(|[Ll]ocation["']?\]?\s*[:=]/, 2],
  [/\b(readFile\w*|writeFile\w*|createReadStream|sendFile|open|unlink|rename|extractall|unzip)\s*\(/, 2],
  [/innerHTML|dangerouslySetInnerHTML|v-html|\|\s*safe\b|mark_safe|render_template_string/, 2],
  [/cache-control|\bcache(Key)?\b|proxy|x-forwarded/i, 2],
  [/\b(createHash|createCipher\w*|Math\.random|md5|sha1|crypto)\b/i, 1],
  [STRIPS_CHARACTERS, 3],
];

export interface CodeFile {
  file: string;
  lines: number;
  hash: string;
  score: number;
}

export const sha = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");
const splitLines = (s: string) => s.split("\n");

/** The project's own code that agents may see, most worth reading first. */
export function codeFiles(root: string, leads: Finding[], tm: ThreatModel | null): CodeFile[] {
  const leadFiles = new Map<string, number>();
  for (const f of leads) if (f.file) leadFiles.set(f.file, (leadFiles.get(f.file) ?? 0) + 1);
  const model = tm ? JSON.stringify([tm.entryPoints, tm.threats]) : "";
  const out: CodeFile[] = [];
  for (const file of visibleFiles(root) ?? []) {
    if (!CODE.test(file) || NOT_READ.test(file) || file.split("/").some((d) => IGNORED_DIRS.has(d))) continue;
    try {
      const abs = path.join(root, file);
      const st = lstatSync(abs);
      if (!st.isFile() || st.size === 0 || st.size > MAX_FILE_BYTES) continue;
      const text = readFileSync(abs, "utf8");
      const lines = splitLines(text).length;
      if (text.includes("\0") || text.length / lines > 400) continue; // binary, or minified
      const score = SIGNS.reduce((n, [re, w]) => n + (re.test(text) ? w : 0), 0) + 4 * Math.min(3, leadFiles.get(file) ?? 0) + (model.includes(file) ? 5 : 0);
      out.push({ file, lines, hash: sha(text), score });
    } catch {
      /* gone or unreadable: not read, and so not counted as read */
    }
  }
  return out.sort((a, b) => b.score - a.score || a.file.localeCompare(b.file));
}

/** Each batch starts with the best file that is left and takes its neighbours in the same directory. */
export function makeBatches(files: CodeFile[]): CodeFile[][] {
  const left = [...files];
  const out: CodeFile[][] = [];
  while (left.length) {
    const first = left.shift()!;
    const batch = [first];
    let lines = first.lines;
    const near = (f: CodeFile) => path.posix.dirname(f.file) === path.posix.dirname(first.file);
    // Neighbours first; small leftovers from elsewhere fill what is left.
    for (const same of [true, false]) {
      for (let i = 0; i < left.length && batch.length < BATCH_FILES;) {
        const f = left[i]!;
        if (near(f) === same && lines + f.lines <= BATCH_LINES) {
          batch.push(f);
          lines += f.lines;
          left.splice(i, 1);
        } else i++;
      }
    }
    out.push(batch);
  }
  return out;
}

interface AimedBatch {
  files: CodeFile[];
  aim: HuntAim;
}

const REACH_ORDER = ["internet", "unknown", "internal", "local"];

/**
 * For a second reading: what serves one entry point together, whatever directory it is in, and the
 * rest as in makeBatches. Each file once, so that it costs no more. Small entry points share a batch.
 */
export function byEntryPoint(files: CodeFile[], tm: ThreatModel | null): AimedBatch[] {
  const left = new Map(files.map((f) => [f.file, f]));
  const out: AimedBatch[] = [];
  const entries = (tm?.entryPoints ?? []).toSorted((a, b) => REACH_ORDER.indexOf(a.reach) - REACH_ORDER.indexOf(b.reach));
  for (const e of entries) {
    // Paths in the threat model are as an agent or a person wrote them: "./src/a.js:12" too.
    const mine = [...new Set(e.files.map((f) => path.posix.normalize(f.trim().replace(/:\d+(-\d+)?$/, ""))))].flatMap((f) => left.get(f) ?? []);
    for (const f of mine) left.delete(f.file);
    for (const batch of makeBatches(mine)) {
      const size = (b: CodeFile[]) => b.reduce((n, f) => n + f.lines, 0);
      const room = out.find((b) => b.files.length + batch.length <= BATCH_FILES && size(b.files) + size(batch) <= BATCH_LINES);
      if (!room) out.push({ files: batch, aim: { entries: [e] } });
      else {
        room.files.push(...batch);
        if (!room.aim.entries!.includes(e)) room.aim.entries!.push(e);
      }
    }
  }
  for (const b of out) {
    const names = b.aim.entries!.map((e) => e.name.toLowerCase());
    b.aim.threats = tm!.threats.filter((t) => t.surface.some((s) => s.trim() && names.some((n) => n.includes(s.trim().toLowerCase()) || s.toLowerCase().includes(n))));
  }
  return [...out, ...makeBatches([...left.values()]).map((b) => ({ files: b, aim: {} }))];
}

/**
 * `--focus`: a file or directory limits what is read; anything else is words, which pick the files that
 * have them and tell the agents what to look for. Throws for a path without code.
 */
export function focusOn(files: CodeFile[], focus: string, root: string): { files: CodeFile[]; words?: string } {
  const asked = focus.trim();
  const rel = path.posix.normalize((path.isAbsolute(asked) ? path.relative(root, asked) : asked).replaceAll("\\", "/")).replace(/\/$/, "");
  const under = rel === "." ? files : files.filter((f) => f.file === rel || f.file.startsWith(`${rel}/`));
  if (under.length) return { files: under };
  if (!/\s/.test(asked) && /[/\\]|\.\w+$/.test(asked)) throw new Error(`--focus ${asked}: no code there that agents read (ignored files, tests and generated files do not count)`);
  const words = asked.toLowerCase().match(/[\p{L}\p{N}_-]{3,}/gu) ?? [];
  const hits = files.flatMap((f) => {
    let text = f.file.toLowerCase();
    try {
      text += `\n${readFileSync(path.join(root, f.file), "utf8").toLowerCase()}`;
    } catch {
      /* gone: its name still counts */
    }
    const n = words.filter((w) => text.includes(w)).length;
    return n ? [{ f, n }] : [];
  });
  return { files: hits.length ? hits.sort((a, b) => b.n - a.n).map((h) => h.f) : files, words: asked };
}

// ---------------------------------------------------------------------------
// Which files were read: kept with the user's settings, because a repository could
// commit a record that says "all of it was read".
// ---------------------------------------------------------------------------

function recordFile(root: string): string {
  let real = path.resolve(root);
  try {
    real = realpathSync(root);
  } catch {
    /* as given */
  }
  return path.join(userConfigDir(), "read", `${sha(real).slice(0, 32)}.json`);
}

export function readRecord(root: string): Record<string, string> {
  try {
    return z.record(z.string(), z.string()).parse(JSON.parse(readFileSync(recordFile(root), "utf8")));
  } catch {
    return {};
  }
}

function saveRecord(root: string, r: Record<string, string>): void {
  const f = recordFile(root);
  mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
  writeFileSync(f, JSON.stringify(r), { mode: 0o600 });
}

// ---------------------------------------------------------------------------
// Answers
// ---------------------------------------------------------------------------

const Claim = z.object({
  file: z.string(),
  line: z.coerce.number().int().positive(),
  quote: z.string().default(""),
  cwe: z.string().default(""),
  severity: z.preprocess((s) => (typeof s === "string" ? s.toLowerCase() : s), Severity),
  title: z.string().min(3),
  problem: z.string().default(""),
  attack: z.string().default(""),
  confidence: z.coerce.number().min(1).max(10).optional().catch(undefined),
});

const squash = (s: string) => s.replace(/\s+/g, " ").trim();

/** A claim as a finding, or null when the place it names does not hold up. */
export function toFinding(raw: unknown, root: string, files: Map<string, CodeFile>): Finding | null {
  const c = Claim.safeParse(raw);
  if (!c.success) return null;
  const { quote, title, problem, attack, severity, confidence } = c.data;
  const file = path.posix.normalize(c.data.file.trim().replaceAll("\\", "/")).replace(/^\.\//, "");
  const known = files.get(file);
  if (!known) return null; // not code that agents may see
  let lines: string[];
  try {
    lines = splitLines(readFileSync(path.join(root, file), "utf8"));
  } catch {
    return null;
  }
  // The quoted line decides; the number is often a little off.
  const want = squash(splitLines(quote).find((l) => squash(l).length > 3) ?? "");
  if (!want) return null;
  const at = lines.flatMap((l, i) => (squash(l).includes(want) ? [i + 1] : [])).sort((a, b) => Math.abs(a - c.data.line) - Math.abs(b - c.data.line))[0];
  if (at === undefined || Math.abs(at - c.data.line) > NEAR) return null;
  const n = /\d+/.exec(c.data.cwe)?.[0];
  const cwe = n ? [`CWE-${Number(n)}`] : [];
  const secret = /^CWE-(798|259|321|312|522)$/.test(cwe[0] ?? "");
  const text = (s: string, max: number) => redact(plain(s, max));
  const owasp = mapOwasp(cwe, [], secret ? "secret" : "code");
  const ruleId = `hunt.${(cwe[0] ?? "other").toLowerCase()}`;
  return {
    // A secret never goes into a fingerprint.
    fingerprint: fingerprint({ tool: HUNT_TOOL, ruleId, file, line: at, snippet: secret ? undefined : lines[at - 1] }),
    tool: HUNT_TOOL,
    ruleId,
    category: cwe[0] ?? ruleId,
    title: text(title, 160),
    message: [text(problem, 1200), attack ? `How: ${text(attack, 700)}` : ""].filter(Boolean).join(" "),
    severity,
    scannerSeverity: severity,
    file,
    line: at,
    fixedVersions: [],
    cwe,
    owaspTop10: owasp.owaspTop10,
    asvs: owasp.asvs,
    absorbed: [],
    checked: { file: known.hash },
    ...(confidence === undefined ? {} : { confidence }),
  };
}

/** A scanner, or an earlier batch, reported the same weakness at this place. */
export const reported = (f: Finding, others: Finding[]) =>
  others.some((o) => o.fingerprint === f.fingerprint || (o.file === f.file && Math.abs((o.line ?? 0) - (f.line ?? 0)) <= 5 && o.category === f.category));

/** CWEs that agents use for the same mistake. */
const SAME_MISTAKE = [
  [284, 285, 306, 425, 566, 639, 862, 863],
  [79, 80, 83, 87, 116],
  [77, 78, 88],
  [89, 564],
  [22, 23, 36, 73, 98],
  [326, 327, 328, 759, 760, 916],
  [330, 331, 335, 338, 340, 341],
  [259, 321, 547, 798],
  [307, 799],
].map((g) => new Set(g.map((n) => `CWE-${n}`)));

/** An earlier pass found this already under a related CWE. Close lines only: the next route in a table can lack another check. */
const foundBefore = (f: Finding, earlier: Finding[]) =>
  earlier.some((o) => o.file === f.file && Math.abs((o.line ?? 0) - f.line!) <= 2 && SAME_MISTAKE.some((g) => g.has(o.category) && g.has(f.category)));

/** The corrected answer has fewer findings for some file than the broken one named. Lines may differ a little. */
function lost(broken: string, items: unknown[]): boolean {
  const count = (names: string[]) => names.reduce((m, f) => m.set(f, (m.get(f) ?? 0) + 1), new Map<string, number>());
  const had = count([...broken.matchAll(/"file"\s*:\s*"([^"]*)"/g)].map((m) => m[1]!));
  const has = count(items.map((i) => String((i as { file?: unknown } | null)?.file)));
  return [...had].some(([f, n]) => (has.get(f) ?? 0) < n);
}

export interface HuntResult {
  findings: Finding[];
  /** Remember what was read. Call it after the findings are saved, so that none is lost. */
  commit: () => void;
  /** Files read now, read before and unchanged, and not read yet. */
  read: number;
  before: number;
  left: number;
}

export async function hunt(root: string, state: ProjectState, leads: Finding[], opts: { backend?: BackendName; all?: boolean; passes?: number; focus?: string }): Promise<HuntResult | null> {
  const cfg = state.config();
  const tm = state.threatModel();
  const files = codeFiles(root, leads, tm);
  if (!files.length) {
    log.info("no code of your own for agents to read");
    return null;
  }
  const record = readRecord(root);
  // A focus is a request to look there, read before or not.
  const focus = opts.focus?.trim() ? focusOn(files, opts.focus, root) : null;
  const todo = focus?.files ?? (opts.all ? files : files.filter((f) => record[f.file] !== f.hash));
  const before = focus ? 0 : files.length - todo.length;
  if (!todo.length) {
    log.info(`agents have read all ${files.length} code files, and none changed since (--read-all reads them again)`);
    return null;
  }
  let backend: Backend;
  try {
    backend = await backendFor("hunt", cfg, { override: opts.backend });
  } catch (e) {
    if (opts.backend) throw e;
    log.warn("agents did not read the code: no agent backend available. See `levi doctor`; without one, levi finds only what scanner rules match");
    return null;
  }

  await prepareIndexes(root, cfg);
  const all = makeBatches(todo);
  const batches = (opts.all ? all : all.slice(0, cfg.triage.hunt.maxBatches)).map((b): AimedBatch => ({ files: b, aim: { focus: focus?.words } }));
  const byName = new Map(files.map((f) => [f.file, f]));
  const context = threatContext(tm, state.project(), state.priorReports().reports);
  const ledger = state.ledger();
  const open = openFindings(ledger);
  log.step(
    `reading ${batches.reduce((n, b) => n + b.files.length, 0)} of ${todo.length} code files${focus ? ` for --focus "${plain(opts.focus!.trim(), 80)}"` : " for vulnerabilities"} with ${agentBadge(backend.name)} (${batches.length} batch${batches.length === 1 ? "" : "es"}, riskiest first)`,
  );

  const found: Finding[] = [];
  const read = new Set<string>();
  let failed = 0;
  let dropped = 0;
  const passes = opts.passes ?? cfg.triage.hunt.passes;
  const readBatch = async ({ files: batch, aim }: AimedBatch, earlier: Finding[] | null) => {
    if (failed >= 2) return; // the agent or its quota is gone: the rest follows on the next scan
    const names = new Set(batch.map((f) => f.file));
    const here = (f: Finding) => !!f.file && names.has(f.file);
    const name = `${batch[0]!.file}${batch.length > 1 ? ` and ${batch.length - 1} more` : ""}`;
    const ask = async (prompt: string, label: string) =>
      (
        await backend.run({
          role: "hunt",
          system: huntSystem(),
          prompt,
          ctx: { root, cfg, depPolicy: state.depPolicy(), workDir: state.workDir },
          stateRoot: root,
          label,
        })
      ).text;
    const seen = new Set<string>();
    const take = (a: ListAnswer) => {
      for (const raw of a.items.slice(0, MAX_PER_BATCH)) {
        const key = JSON.stringify(raw);
        if (seen.has(key)) continue; // the corrected answer repeats what was kept
        seen.add(key);
        const f = toFinding(raw, root, byName);
        if (!f) dropped++;
        else if (!(earlier && foundBefore(f, earlier)) && !reported(f, [...leads, ...found, ...open.filter((o) => o.fingerprint !== f.fingerprint)])) {
          found.push(f);
          log.info(`  ${f.severity.padEnd(8)} ${f.file}:${f.line}  ${f.title}`);
        }
      }
    };
    try {
      const text = await ask(
        huntPrompt(
          batch,
          leads.filter(here),
          [...(earlier ?? []).filter(here).map((f) => ({ ...f, status: "found by the earlier pass" })), ...ledger.findings.filter((f) => here(f) && f.status !== "fixed")],
          context,
          { ...aim, again: !!earlier },
        ),
        `${earlier ? "read again" : "read"} ${name}`,
      );
      let a = extractList(text, "findings");
      take(a);
      if (a.broken) {
        log.warn(`  ${name}: the answer was not valid JSON; kept ${a.items.length} finding(s) and asking for the rest`);
        a = extractList(await ask(huntRepairPrompt(batch, text), `correct the answer about ${name}`), "findings");
        take(a);
        if (a.value && lost(text, a.items)) {
          failed = 0; // the agent works, but a file counts as read only when nothing it reported is missing
          log.warn(
            earlier
              ? `  ${name}: the corrected answer of the second reading leaves out findings`
              : `  not read: ${batch.map((f) => f.file).join(", ")}: the corrected answer leaves out findings (again on the next scan)`,
          );
          return;
        }
      }
      if (!a.value) throw new Error(a.broken ? "the corrected answer was not valid JSON either" : "the answer has no JSON object with findings");
      failed = 0;
      const said = z.array(z.string()).catch([]).parse(a.value.read);
      for (const f of said) if (names.has(f)) read.add(f);
    } catch (e) {
      failed++;
      const why = plain((e as Error).message, 200);
      log.warn(earlier ? `  not read again: ${name}: ${why}` : `  not read: ${batch.map((f) => f.file).join(", ")}: ${why} (again on the next scan)`);
    }
  };
  await mapLimit(batches, 2, (batch) => readBatch(batch, null));
  for (let pass = 2; pass <= passes && failed < 2 && read.size; pass++) {
    // By entry point where the threat model knows the files, and the rest the other way round, so that
    // big directories are cut into other batches. Only what was read: the rest is due anyway.
    const again = byEntryPoint(todo.filter((f) => read.has(f.file)).reverse(), tm).map((b) => ({ ...b, aim: { ...b.aim, focus: focus?.words } }));
    const earlier = [...found];
    log.step(`reading ${read.size} code files again for what was missed (pass ${pass} of ${passes}, ${again.length} batch${again.length === 1 ? "" : "es"})`);
    await mapLimit(again, 2, (batch) => readBatch(batch, earlier));
    log.info(`  pass ${pass} added ${found.length - earlier.length} possible problem(s)`);
  }
  const left = todo.length - read.size;
  if (dropped) log.info(`  ${dropped} claim(s) dropped: the place they name does not exist`);
  log.ok(
    `agents read ${read.size} code files and reported ${found.length} possible problem${found.length === 1 ? "" : "s"}${before ? `; ${before} files were read before and did not change` : ""}${left ? `; ${left} not read yet: run \`levi scan\` again, or \`levi scan --read-all\`` : ""}`,
  );
  return {
    findings: found,
    read: read.size,
    before,
    left,
    commit: () => {
      if (focus?.words) return; // read for one thing: the next scan reads them for everything
      const now = readRecord(root);
      saveRecord(root, Object.fromEntries(files.flatMap((f) => (read.has(f.file) ? [[f.file, f.hash]] : now[f.file] ? [[f.file, now[f.file]!]] : []))));
    },
  };
}

// ---------------------------------------------------------------------------
// Is it still there? No scanner rule answers that for these findings.
// ---------------------------------------------------------------------------

/** Asks a verifier about the code as it is in ctx.root. */
export async function stillThere(
  backend: Backend,
  f: Finding,
  context: string,
  ctx: Parameters<Backend["run"]>[0]["ctx"],
  stateRoot: string,
): Promise<{ answer: "yes" | "no" | "unsure"; why: string }> {
  const r = await backend.run({
    role: "verify",
    system: verifySystem(),
    prompt: `${verifyPrompt(f, context)}\n\nThe code was changed after this was found, perhaps to fix it, and the line may have moved. Judge the code as it is now: FALSE_POSITIVE when the problem is not there any more, with the line that stops it now as REFUTED_BY, or "gone" when the code itself is gone.`,
    ctx,
    stateRoot,
    label: `still there? ${f.file}:${f.line ?? "?"}`,
  });
  const v = (field(r.text, "VERDICT") ?? "").toUpperCase();
  return { answer: v.startsWith("TRUE") ? "yes" : v.startsWith("FALSE") ? "no" : "unsure", why: field(r.text, "RATIONALE") ?? "" };
}

/** Closes findings of earlier hunts whose code changed and no longer has the problem. */
export async function recheckHunted(root: string, state: ProjectState, opts: { backend?: BackendName }): Promise<void> {
  const cfg = state.config();
  const ledger = state.ledger();
  const head = await headOf(root).catch(() => undefined);
  // The ledger is a committed file: a path in it is as untrusted as any other.
  const hashOf = (file: string): string | null | undefined => {
    try {
      const abs = confine(root, file);
      if (isIgnored(root, file)) return undefined;
      return sha(readFileSync(abs, "utf8"));
    } catch (e) {
      return (e as NodeJS.ErrnoException).code === "ENOENT" ? null : undefined;
    }
  };
  const due: Array<{ f: LedgerEntry; hash: string }> = [];
  const close = (f: LedgerEntry, note: string) => {
    f.status = "fixed";
    f.fixedAt = f.lastSeen = new Date().toISOString();
    f.note = note;
    log.info(`  fixed    ${f.file}:${f.line ?? "?"}  ${f.title}`);
  };
  for (const f of openFindings(ledger)) {
    if (!hasNoRule(f) || !f.file) continue;
    const hash = hashOf(f.file);
    if (hash === undefined) continue; // cannot look: it stays open
    if (hash === null) close(f, "the file is gone");
    // A fix can be in another file: after one, look again whenever there are new commits.
    else if (hash !== f.checked?.file || (f.fix?.commit && head && f.checked.head !== head)) due.push({ f, hash });
  }
  if (due.length) {
    let backend: Backend;
    try {
      backend = await backendFor("verify", cfg, { override: opts.backend });
    } catch (e) {
      if (opts.backend) throw e;
      state.saveLedger(ledger);
      return;
    }
    const context = threatContext(state.threatModel(), state.project(), state.priorReports().reports);
    log.step(`checking whether ${Math.min(due.length, 25)} problem(s) that no scanner can check are still there`);
    await mapLimit(due.slice(0, 25), 2, async ({ f, hash }) => {
      try {
        const r = await stillThere(backend, f, context, { root, cfg, depPolicy: state.depPolicy(), workDir: state.workDir }, root);
        if (r.answer === "no") close(f, `an agent no longer finds it: ${plain(r.why, 400)}`);
        else if (r.answer === "yes") f.checked = { file: hash, head };
      } catch (e) {
        log.warn(`  not checked ${f.file}:${f.line ?? "?"}: ${(e as Error).message.split("\n")[0]} (again on the next scan)`);
      }
    });
  }
  state.saveLedger(ledger);
}
