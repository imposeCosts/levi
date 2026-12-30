import { readFileSync, statSync } from "node:fs";
import type { Finding, Severity } from "../config/schema.js";
import { fingerprint } from "../scanners/normalize.js";
import { visibleFiles } from "../util/gitignore.js";
import { confine, IGNORED_DIRS } from "../util/paths.js";

/**
 * Mistakes that are common in apps built quickly with a coding assistant: a database anyone can
 * open, secret keys sent to the browser, and routes that change data without asking who is there.
 * These are patterns in text. What is really switched on in Supabase or Firebase is not known here.
 */

const TOOL = "levi-app";
const NOT_SHIPPED = /(^|\/)(tests?|__tests__|__mocks__|fixtures?|examples?|testdata|e2e|cypress)\/|\.(test|spec|stories)\.\w+$/;
const CODE = /\.(m?[jt]sx?|cjs|vue|svelte|astro)$/;
const MAX_BYTES = 1024 * 1024;

const RULES = {
  "app.supabase.no-rls": { severity: "high", cwe: "CWE-862", title: "Database table that anyone can read and change", help: "https://supabase.com/docs/guides/database/postgres/row-level-security" },
  "app.supabase.open-policy": {
    severity: "high",
    cwe: "CWE-863",
    title: "Database rule that lets everyone change data",
    help: "https://supabase.com/docs/guides/database/postgres/row-level-security",
  },
  "app.firebase.open-write": { severity: "high", cwe: "CWE-862", title: "Firebase rule that lets anyone change data", help: "https://firebase.google.com/docs/rules/basics" },
  "app.firebase.open-read": { severity: "medium", cwe: "CWE-862", title: "Firebase rule that lets anyone read data", help: "https://firebase.google.com/docs/rules/basics" },
  "app.firebase.test-mode": { severity: "medium", cwe: "CWE-862", title: "Firebase is in test mode: open to everyone until a date", help: "https://firebase.google.com/docs/rules/basics" },
  "app.secret-in-browser": { severity: "high", cwe: "CWE-200", title: "Secret key that is sent to every visitor's browser", help: undefined },
  "app.route-without-login": { severity: "low", cwe: "CWE-306", title: "Route that changes data without checking who is asking", help: undefined },
} as const satisfies Record<string, { severity: Severity; cwe: string; title: string; help?: string }>;
type Rule = keyof typeof RULES;

function mk(ruleId: Rule, file: string, line: number, anchor: string, message: string, severity: Severity = RULES[ruleId].severity): Finding {
  const r = RULES[ruleId];
  return {
    fingerprint: fingerprint({ tool: TOOL, ruleId, file, snippet: anchor }),
    tool: TOOL,
    ruleId,
    category: ruleId,
    title: r.title,
    message,
    severity,
    scannerSeverity: severity,
    file,
    line,
    fixedVersions: [],
    cwe: [r.cwe],
    owaspTop10: ["A01"],
    asvs: ["V8"],
    ...(r.help ? { helpUri: r.help } : {}),
    absorbed: [],
  };
}

const lineAt = (text: string, index: number) => text.slice(0, index).split("\n").length;
/** Blank out comments but keep every line break and position. */
const blank = (text: string, re: RegExp) => text.replace(re, (c) => c.replace(/[^\n]/g, " "));

// --- Supabase ----------------------------------------------------------------

const NAME = String.raw`(?:"?public"?\s*\.\s*)?"?(\w+)"?(?!\s*\.)`;

/** Migrations run in the order of their names: what counts is how things are after the last one. */
export function supabaseFindings(files: Array<{ file: string; text: string }>): Finding[] {
  const tables = new Map<string, { file: string; line: number }>();
  const policies = new Map<string, Finding>();
  let dynamic = false;
  for (const { file, text } of [...files].sort((a, b) => (a.file < b.file ? -1 : 1))) {
    const sql = blank(text, /--[^\n]*|\/\*[\s\S]*?\*\//g);
    // RLS switched on in a loop over all tables: which ones cannot be told from the text.
    if (/\bexecute\b[\s\S]{0,300}enable\s+row\s+level\s+security/i.test(sql)) dynamic = true;
    let at = 0;
    for (const s of sql.split(";")) {
      const line = lineAt(sql, at + s.search(/\S|$/));
      at += s.length + 1;
      const m = (re: string) => new RegExp(re, "i").exec(s);
      let hit = m(String.raw`\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?${NAME}\s*(?:\(|as\b)`);
      if (hit) tables.set(hit[1]!.toLowerCase(), { file, line });
      hit = m(String.raw`\bdrop\s+table\s+(?:if\s+exists\s+)?${NAME}`);
      if (hit) {
        const t = hit[1]!.toLowerCase();
        tables.delete(t);
        for (const k of policies.keys()) if (k.startsWith(`${t}\0`)) policies.delete(k);
      }
      hit = m(String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${NAME}\s+(enable|disable)\s+row\s+level\s+security`);
      if (hit) {
        if (hit[2]!.toLowerCase() === "enable") tables.delete(hit[1]!.toLowerCase());
        else tables.set(hit[1]!.toLowerCase(), { file, line });
      }
      hit = m(String.raw`\bdrop\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|\w+)\s+on\s+${NAME}`);
      if (hit) policies.delete(`${hit[2]!.toLowerCase()}\0${hit[1]}`);
      hit = m(String.raw`\bcreate\s+policy\s+("[^"]+"|\w+)\s+on\s+${NAME}([\s\S]*)`);
      if (hit) {
        const [, policy, table, rest] = hit;
        const what = /\bfor\s+(select|insert|update|delete|all)\b/i.exec(rest!)?.[1]?.toLowerCase() ?? "all";
        const open = /\b(?:using|with\s+check)\s*\(\s*\(?\s*true\s*\)?\s*\)/i.test(rest!);
        const key = `${table!.toLowerCase()}\0${policy}`;
        if (open && what !== "select" && !/\bto\s+"?service_role\b/i.test(rest!)) {
          const members = /\bto\s+"?authenticated\b/i.test(rest!);
          policies.set(
            key,
            mk(
              "app.supabase.open-policy",
              file,
              line,
              key,
              `The policy on the table "${table}" allows ${what === "all" ? "every action" : what} for ${members ? "everyone who is logged in, also on other people's rows" : "everyone"} (true). Compare with the user instead, for example auth.uid() = user_id. Do it in a new migration: one that already ran is not run again.`,
              members ? "medium" : "high",
            ),
          );
        } else policies.delete(key);
      }
    }
  }
  const bare = dynamic
    ? []
    : [...tables].map(([t, p]) =>
        mk(
          "app.supabase.no-rls",
          p.file,
          p.line,
          t,
          `Row level security is not switched on for the table "${t}". The key in your app's web page is then enough to read and change all of it. Add a new migration with: alter table public.${t} enable row level security; and policies that say who may do what. If you switched it on in the Supabase dashboard, put it in a migration too.`,
        ),
      );
  return [...bare, ...policies.values()];
}

// --- Firebase ----------------------------------------------------------------

export function firebaseFindings(file: string, text: string): Finding[] {
  const out: Finding[] = [];
  if (file.endsWith(".json")) {
    const t = blank(text, /^\s*\/\/[^\n]*/gm);
    for (const m of t.matchAll(/"\.(read|write)"\s*:\s*(?:true\b|"\s*true\s*")/g)) {
      const write = m[1] === "write";
      out.push(
        mk(
          write ? "app.firebase.open-write" : "app.firebase.open-read",
          file,
          lineAt(t, m.index),
          `${m[1]}${out.length}`,
          `Anyone can ${write ? "change" : "read"} this part of the database without logging in. Ask for auth !== null, or better, compare auth.uid with the owner.`,
        ),
      );
    }
    return out;
  }
  const t = blank(text, /\/\/[^\n]*|\/\*[\s\S]*?\*\//g);
  for (const m of t.matchAll(/\ballow\s+([\w\s,]+?)\s*(?::\s*if\s+([^;]+?))?\s*;/g)) {
    const writes = /\b(write|create|update|delete)\b/.test(m[1]!);
    const cond = m[2]?.replace(/\s+/g, " ").trim();
    const line = lineAt(t, m.index);
    const anchor = `${m[1]!.replace(/\s+/g, "")}${out.length}`;
    if (cond === undefined || /^\(*\s*true\s*\)*$/.test(cond))
      out.push(
        mk(
          writes ? "app.firebase.open-write" : "app.firebase.open-read",
          file,
          line,
          anchor,
          `Anyone can ${writes ? "change" : "read"} this data without logging in. Ask for request.auth != null, or better, compare request.auth.uid with the owner.`,
        ),
      );
    else if (/^request\.time\s*<[^&|]*$/.test(cond))
      out.push(
        mk(
          "app.firebase.test-mode",
          file,
          line,
          anchor,
          "Until this date everyone can read or change this data; after it, nobody can and the app stops working. Write rules that say who may do what.",
        ),
      );
  }
  return out;
}

// --- Keys in the browser -----------------------------------------------------

/** Names with these beginnings are copied into the web page by the build tool. */
const PUBLIC_SECRET =
  /\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_\w*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|(?:OPENAI|ANTHROPIC|GEMINI|GROQ|MISTRAL|OPENROUTER|RESEND|SENDGRID)_(?:API_)?KEY)\w*/g;

export function browserSecretFindings(file: string, text: string): Finding[] {
  const out = new Map<string, Finding>();
  for (const m of text.matchAll(PUBLIC_SECRET)) {
    const name = m[0].slice(0, 80);
    if (!out.has(name))
      out.set(
        name,
        mk(
          "app.secret-in-browser",
          file,
          lineAt(text, m.index),
          name,
          `${name}: the beginning of this name tells the build tool to put its value in the web page, where every visitor can read it. Rename it, use it only on the server, and replace the key if the app was ever online.`,
          /SERVICE_ROLE/.test(name) ? "critical" : "high",
        ),
      );
  }
  const m = CODE.test(file) ? /\bdangerouslyAllowBrowser\s*:\s*true\b/.exec(text) : null;
  if (m)
    out.set(
      "dangerouslyAllowBrowser",
      mk(
        "app.secret-in-browser",
        file,
        lineAt(text, m.index),
        "dangerouslyAllowBrowser",
        "This calls an AI service straight from the browser, so every visitor can copy your key and spend your money. Call the service from your server.",
      ),
    );
  return [...out.values()];
}

// --- Routes ------------------------------------------------------------------

const ROUTE = /(^|\/)(app\/(.*\/)?route|pages\/api\/.*)\.[mc]?[jt]sx?$/;
/** Open on purpose, or checked in another way. */
const OPEN_ROUTE = /(auth|log-?in|log-?out|sign-?(in|up|out)|register|webhooks?|callback|contact|newsletter|subscribe|health|password)/i;
const ASKS = /auth|session|current_?user|get_?user|token|signature|clerk|jwt|cookie|api_?key|secret|unauthorized|forbidden|\b40[13]\b/i;

export function routeFindings(files: Array<{ file: string; text: string }>): Finding[] {
  // A login check in front of all routes. Next.js 16 calls middleware "proxy".
  if (files.some((f) => /(^|\/)(middleware|proxy)\.[mc]?[jt]s$/.test(f.file) && ASKS.test(f.text))) return [];
  return files.flatMap(({ file, text }) => {
    if (!ROUTE.test(file) || OPEN_ROUTE.test(file)) return [];
    const t = blank(text, /\/\/[^\n]*|\/\*[\s\S]*?\*\//g);
    const m = file.includes("pages/api/")
      ? /\b(?:req|request)\.method\s*[!=]==?\s*["'](POST|PUT|PATCH|DELETE)["']/.exec(t)
      : /\bexport\s+(?:async\s+)?(?:function|const)\s+(POST|PUT|PATCH|DELETE)\b/.exec(t);
    if (!m || ASKS.test(t)) return [];
    return [
      mk(
        "app.route-without-login",
        file,
        lineAt(t, m.index),
        m[1]!,
        `This ${m[1]} route does not seem to check who is asking. If it is not meant for everyone, check the login at the start and that the data belongs to that user.`,
      ),
    ];
  });
}

export function scanAppChecks(root: string): Finding[] {
  const read = (file: string): Array<{ file: string; text: string }> => {
    try {
      const abs = confine(root, file);
      if (statSync(abs).size > MAX_BYTES) return [];
      return [{ file, text: readFileSync(abs, "utf8") }];
    } catch {
      return []; // deleted, or a link that leaves the repository
    }
  };
  const files = (visibleFiles(root) ?? []).filter((f) => !NOT_SHIPPED.test(f) && !f.split("/").some((d) => IGNORED_DIRS.has(d)));
  const migrations = files.filter((f) => /(^|\/)supabase\/migrations\/[^/]+\.sql$/.test(f)).flatMap(read);
  const rules = files.filter((f) => /(^|\/)((firestore|storage)\.rules|database\.rules\.json)$/.test(f)).flatMap(read);
  const code = files.filter((f) => CODE.test(f) || /(^|\/)\.env[\w.-]*$/.test(f)).flatMap(read);
  return [...supabaseFindings(migrations), ...rules.flatMap((f) => firebaseFindings(f.file, f.text)), ...code.flatMap((f) => browserSecretFindings(f.file, f.text)), ...routeFindings(code)];
}
