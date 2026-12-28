import { detectWorkspaces } from "./workspaces.js";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import type { EcosystemId, ProjectFacts } from "../config/schema.js";
import { visibleFiles } from "../util/gitignore.js";
import { IGNORED_DIRS } from "../util/paths.js";

interface ManifestRule {
  file: string | RegExp;
  ecosystem?: EcosystemId;
  language?: string;
  packageManager?: string;
}

const MANIFESTS: ManifestRule[] = [
  { file: "package-lock.json", ecosystem: "npm", language: "JavaScript/TypeScript", packageManager: "npm" },
  { file: "pnpm-lock.yaml", ecosystem: "npm", language: "JavaScript/TypeScript", packageManager: "pnpm" },
  { file: "yarn.lock", ecosystem: "npm", language: "JavaScript/TypeScript", packageManager: "yarn" },
  { file: "bun.lock", ecosystem: "npm", language: "JavaScript/TypeScript", packageManager: "bun" },
  { file: "bun.lockb", ecosystem: "npm", language: "JavaScript/TypeScript", packageManager: "bun" },
  { file: "package.json", ecosystem: "npm", language: "JavaScript/TypeScript" },
  { file: "uv.lock", ecosystem: "pypi", language: "Python", packageManager: "uv" },
  { file: "poetry.lock", ecosystem: "pypi", language: "Python", packageManager: "poetry" },
  { file: "Pipfile.lock", ecosystem: "pypi", language: "Python", packageManager: "pipenv" },
  { file: /^requirements.*\.txt$/, ecosystem: "pypi", language: "Python", packageManager: "pip" },
  { file: "pyproject.toml", ecosystem: "pypi", language: "Python" },
  { file: "go.mod", ecosystem: "go", language: "Go", packageManager: "go" },
  { file: "Cargo.toml", ecosystem: "cargo", language: "Rust", packageManager: "cargo" },
  { file: "pom.xml", ecosystem: "maven", language: "Java/Kotlin", packageManager: "maven" },
  { file: /^build\.gradle(\.kts)?$/, ecosystem: "maven", language: "Java/Kotlin", packageManager: "gradle" },
  { file: /\.csproj$/, ecosystem: "nuget", language: "C#", packageManager: "dotnet" },
  { file: "packages.lock.json", ecosystem: "nuget", language: "C#", packageManager: "dotnet" },
  { file: "Gemfile", ecosystem: "rubygems", language: "Ruby", packageManager: "bundler" },
  { file: "composer.json", ecosystem: "packagist", language: "PHP", packageManager: "composer" },
];

const FRAMEWORK_HINTS: Record<string, string> = {
  next: "Next.js",
  react: "React",
  express: "Express",
  fastify: "Fastify",
  "@nestjs/core": "NestJS",
  koa: "Koa",
  hono: "Hono",
  vue: "Vue",
  "@angular/core": "Angular",
  svelte: "Svelte",
  electron: "Electron",
  django: "Django",
  flask: "Flask",
  fastapi: "FastAPI",
  starlette: "Starlette",
  "github.com/gin-gonic/gin": "Gin",
  "github.com/labstack/echo": "Echo",
  "github.com/gofiber/fiber": "Fiber",
  "spring-boot": "Spring Boot",
  rails: "Rails",
  "laravel/framework": "Laravel",
  "symfony/symfony": "Symfony",
  "actix-web": "Actix",
  axum: "Axum",
};

const MAX_DEPTH = 4;

function walk(root: string, dir: string, depth: number, out: string[]): void {
  if (depth > MAX_DEPTH) return;
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const name of entries) {
    if (IGNORED_DIRS.has(name)) continue;
    const full = path.join(dir, name);
    let st;
    try {
      st = statSync(full);
    } catch {
      continue;
    }
    if (st.isDirectory()) walk(root, full, depth + 1, out);
    else out.push(path.relative(root, full).split(path.sep).join("/"));
  }
}

/**
 * Files used for detection (and shown to the threat-model agent): in a git
 * repo, tracked + untracked-but-not-ignored files only, so nothing excluded by
 * .gitignore reaches an agent; otherwise a bounded walk.
 */
export function listRepoFiles(root: string): string[] {
  const visible = visibleFiles(root);
  if (visible) {
    return visible.filter((f) => {
      const parts = f.split("/");
      return parts.length <= MAX_DEPTH + 1 && !parts.some((d) => IGNORED_DIRS.has(d));
    });
  }
  const out: string[] = [];
  walk(root, root, 0, out);
  return out;
}

function readSafe(root: string, rel: string): string {
  try {
    return readFileSync(path.join(root, rel), "utf8");
  } catch {
    return "";
  }
}

/**
 * The [project.optional-dependencies] extra that lists `pkg`, if any: `uv run` installs
 * dependency groups' `dev` by default, but never extras.
 */
export function extraProviding(pyproject: string, pkg: string): string | null {
  const section = /^\[project\.optional-dependencies\]\s*\n([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(pyproject)?.[1] ?? "";
  for (const m of section.matchAll(/^([A-Za-z0-9_-]+)\s*=\s*\[([\s\S]*?)\]\s*$/gm)) {
    if (new RegExp(`["']${pkg}(?![\\w-])`).test(m[2]!)) return m[1]!;
  }
  return null;
}

function detectTestCommand(root: string, pms: Set<string>, files: string[]): string[] | undefined {
  const pkg = readSafe(root, "package.json");
  if (pkg) {
    try {
      const scripts = JSON.parse(pkg).scripts ?? {};
      if (scripts.test && !/no test specified/.test(scripts.test)) {
        const pm = pms.has("pnpm") ? "pnpm" : pms.has("yarn") ? "yarn" : pms.has("bun") ? "bun" : "npm";
        return [pm, "test"];
      }
    } catch {
      /* ignore */
    }
  }
  if (files.includes("pyproject.toml") || files.some((f) => /(^|\/)tests?\//.test(f) && f.endsWith(".py"))) {
    if (!pms.has("uv")) return ["python", "-m", "pytest", "-q"];
    const extra = extraProviding(readSafe(root, "pyproject.toml"), "pytest");
    return ["uv", "run", ...(extra ? ["--extra", extra] : []), "pytest", "-q"];
  }
  if (files.includes("go.mod")) return ["go", "test", "./..."];
  if (files.includes("Cargo.toml")) return ["cargo", "test"];
  if (files.includes("pom.xml")) return ["mvn", "-q", "test"];
  if (files.some((f) => f.startsWith("build.gradle"))) return ["./gradlew", "test"];
  if (files.includes("Gemfile")) return ["bundle", "exec", "rake", "test"];
  if (files.includes("composer.json")) return ["composer", "test"];
  return undefined;
}

/**
 * A command that runs only the given test files ("{files}" placeholder), so a
 * regression test can be checked against unpatched code on its own. Uses
 * `npx --no` so nothing is ever downloaded. undefined when we can't tell.
 */
export function detectTestFileCommand(root: string, testCommand: string[] | undefined): string[] | undefined {
  const pkg = readSafe(root, "package.json");
  if (pkg) {
    try {
      const test: string = JSON.parse(pkg).scripts?.test ?? "";
      if (/\bvitest\b/.test(test)) return ["npx", "--no", "vitest", "run", "{files}"];
      if (/\bjest\b/.test(test)) return ["npx", "--no", "jest", "{files}"];
      if (/\bmocha\b/.test(test)) return ["npx", "--no", "mocha", "{files}"];
      if (/\bnode\b.*--test\b/.test(test)) return ["node", "--test", "{files}"];
    } catch {
      /* ignore */
    }
  }
  if (testCommand?.includes("pytest")) return [...testCommand, "{files}"];
  return undefined;
}

/** Inspect the repo without running any of its code. */
export function detectStack(root: string): ProjectFacts {
  const files = listRepoFiles(root);
  const base = (f: string) => f.split("/").pop() ?? f;

  const ecosystems = new Set<EcosystemId>();
  const languages = new Set<string>();
  const pms = new Set<string>();
  const manifests: string[] = [];

  for (const f of files) {
    const b = base(f);
    for (const rule of MANIFESTS) {
      const hit = typeof rule.file === "string" ? b === rule.file : rule.file.test(b);
      if (!hit) continue;
      manifests.push(f);
      if (rule.ecosystem) ecosystems.add(rule.ecosystem);
      if (rule.language) languages.add(rule.language);
      if (rule.packageManager) pms.add(rule.packageManager);
    }
  }

  // Frameworks: look for well-known dependency names in manifest text.
  const frameworks = new Set<string>();
  const manifestText = manifests
    .filter((m) => !/lock/i.test(m))
    .map((m) => readSafe(root, m))
    .join("\n");
  for (const [needle, fw] of Object.entries(FRAMEWORK_HINTS)) {
    const re = new RegExp(`["'\\s/=]${needle.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}["'\\s:=<>~^@]`, "i");
    if (re.test(manifestText)) frameworks.add(fw);
  }

  const ci = files.filter(
    (f) =>
      f.startsWith(".github/workflows/") ||
      f === ".gitlab-ci.yml" ||
      f.startsWith(".circleci/") ||
      f === "Jenkinsfile" ||
      f === "azure-pipelines.yml" ||
      f === "bitbucket-pipelines.yml",
  );
  const containers = files.filter((f) => /(^|\/)(Dockerfile[^/]*|Containerfile|docker-compose[^/]*\.ya?ml|compose\.ya?ml)$/.test(f));
  const iac = files.filter(
    (f) =>
      f.endsWith(".tf") ||
      /(^|\/)(Chart\.yaml|kustomization\.yaml|serverless\.ya?ml|template\.ya?ml|cdk\.json|Pulumi\.yaml)$/.test(f) ||
      /(^|\/)k8s\//.test(f),
  );
  const entryPoints = files.filter((f) =>
    /(^|\/)(main|index|server|app|cli|manage|wsgi|asgi)\.(ts|js|mjs|py|go|rs|rb|php)$/.test(f) ||
    /(^|\/)(app|pages)\/api\//.test(f) ||
    /(^|\/)routes?\//.test(f) ||
    /(^|\/)cmd\/[^/]+\/main\.go$/.test(f),
  ).slice(0, 50);

  const codeowners = ["CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"].find((c) => existsSync(path.join(root, c)));

  let description = "";
  const pkg = readSafe(root, "package.json");
  if (pkg) {
    try {
      description = JSON.parse(pkg).description ?? "";
    } catch {
      /* ignore */
    }
  }

  return {
    version: 1,
    name: path.basename(path.resolve(root)),
    description,
    languages: [...languages].sort(),
    ecosystems: [...ecosystems].sort(),
    packageManagers: [...pms].sort(),
    manifests: manifests.sort(),
    frameworks: [...frameworks].sort(),
    ci,
    containers,
    iac: iac.slice(0, 50),
    entryPoints,
    testCommand: detectTestCommand(root, pms, files),
    workspaces: detectWorkspaces(root).map((w) => w.dir),
    codeowners,
    // A web framework does not say who can reach it: `levi init` finds out.
    exposure: "unknown",
    exposureEvidence: [],
    dataSensitivity: [],
    authModel: "",
    deployTarget: "",
    asvsLevel: 1,
    profileBy: "detected",
    detectedAt: new Date().toISOString(),
  };
}
