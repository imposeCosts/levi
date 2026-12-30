import { symlinkSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { browserSecretFindings, firebaseFindings, routeFindings, scanAppChecks, supabaseFindings } from "../src/detect/app-checks.js";
import { neverFixed } from "../src/fix/scope.js";
import { repo, tmp, write } from "./support.js";

const ids = (fs: Array<{ ruleId: string; line?: number }>) => fs.map((f) => `${f.ruleId}:${f.line}`);
const sql = (...texts: string[]) => supabaseFindings(texts.map((text, i) => ({ file: `supabase/migrations/${i}.sql`, text })));

describe("Supabase", () => {
  it("finds tables without row level security, as they are after the last migration", () => {
    expect(ids(sql('-- create table no (id int);\ncreate table public.notes (id int);\ncreate table if not exists "Todos" (id int);'))).toEqual(["app.supabase.no-rls:2", "app.supabase.no-rls:3"]);
    expect(sql("create table notes (id int);", "ALTER TABLE ONLY public.notes ENABLE ROW LEVEL SECURITY;")).toEqual([]);
    expect(sql("create table notes (id int);", "drop table notes;")).toEqual([]);
    expect(ids(sql("create table notes (id int); alter table notes enable row level security;", "\nalter table notes disable row level security;"))).toEqual(["app.supabase.no-rls:2"]);
    expect(sql("create table private.jobs (id int);")).toEqual([]);
    expect(sql("create table a (id int); do $$ begin execute format('alter table %I enable row level security', t); end $$;")).toEqual([]);
  });

  it("finds policies that let everyone write", () => {
    expect(sql('create policy "p" on notes for all using (true);')[0]).toMatchObject({ ruleId: "app.supabase.open-policy", severity: "high" });
    expect(sql("create policy p on public.notes with check ((true));")).toHaveLength(1);
    expect(sql("create policy p on notes for update to authenticated using (true);")[0]!.severity).toBe("medium");
    for (const ok of ["for select using (true)", "for all to service_role using (true)", "for all using (auth.uid() = user_id)"]) expect(sql(`create policy p on notes ${ok};`)).toEqual([]);
    expect(sql("create policy p on notes for all using (true);", "drop policy if exists p on notes;")).toEqual([]);
  });

  it("is never fixed by editing a migration that already ran", () => {
    expect(neverFixed("supabase/migrations/1_init.sql")).toBe(true);
  });
});

describe("Firebase", () => {
  it("finds open rules and test mode", () => {
    const rules = [
      "// allow write: if true;",
      "allow read, write: if true;",
      "allow get;",
      "allow write: if request.time < timestamp.date(2027, 1, 1);",
      "allow write: if request.auth != null;",
      "allow read: if resource.data.public == true;",
    ].join("\n");
    expect(ids(firebaseFindings("firestore.rules", rules))).toEqual(["app.firebase.open-write:2", "app.firebase.open-read:3", "app.firebase.test-mode:4"]);
    expect(ids(firebaseFindings("database.rules.json", '{ "rules": {\n ".read": "auth != null",\n ".write": true } }'))).toEqual(["app.firebase.open-write:3"]);
  });
});

describe("keys in the browser", () => {
  it("finds secret names with a public beginning, and not public keys", () => {
    const f = browserSecretFindings("a.ts", "const a = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\nconst b = import.meta.env.VITE_OPENAI_API_KEY;\nVITE_OPENAI_API_KEY");
    expect(f.map((x) => [x.line, x.severity])).toEqual([
      [1, "critical"],
      [2, "high"],
    ]);
    expect(browserSecretFindings("a.ts", "NEXT_PUBLIC_SUPABASE_ANON_KEY VITE_STRIPE_PUBLISHABLE_KEY OPENAI_API_KEY STRIPE_SECRET_KEY")).toEqual([]);
    expect(browserSecretFindings("a.ts", "new OpenAI({ apiKey, dangerouslyAllowBrowser: true })")).toHaveLength(1);
  });

  it("never repeats a value", () => {
    expect(JSON.stringify(browserSecretFindings(".env.example", "VITE_APP_SECRET=hunter2hunter2"))).not.toContain("hunter2");
  });
});

describe("routes without a login check", () => {
  const route = (text: string, file = "app/api/notes/route.ts") => routeFindings([{ file, text }]);
  it("finds routes that change data and never ask who is there", () => {
    expect(ids(route("\nexport async function POST(req) { await db.insert(await req.json()); }"))).toEqual(["app.route-without-login:2"]);
    expect(route("export default (req) => { if (req.method === 'DELETE') db.drop(); }", "src/pages/api/notes.ts")).toHaveLength(1);
    expect(route("export async function GET() {}")).toEqual([]);
    expect(route("export async function POST() { const { user } = await auth(); }")).toEqual([]);
    expect(route("export async function POST() {}", "app/api/webhooks/stripe/route.ts")).toEqual([]);
    expect(
      routeFindings([
        { file: "app/api/a/route.ts", text: "export const POST = f" },
        { file: "src/proxy.ts", text: "clerkMiddleware()" },
      ]),
    ).toEqual([]);
  });
});

describe("in a repository", () => {
  it("reads visible files only, and none through a link that leaves it", () => {
    const outside = tmp();
    write(outside, { "x.ts": "VITE_APP_SECRET" });
    const root = repo({ ".gitignore": "ignored.ts\n", "ignored.ts": "VITE_APP_SECRET", "a.test.ts": "VITE_APP_SECRET", "src/a.ts": "VITE_APP_SECRET", "storage.rules": "allow write;" });
    symlinkSync(path.join(outside, "x.ts"), path.join(root, "link.ts"));
    expect(
      scanAppChecks(root)
        .map((f) => f.file)
        .sort(),
    ).toEqual(["src/a.ts", "storage.rules"]);
  });
});
