import { z } from "zod";

// ---------------------------------------------------------------------------
// Shared enums
// ---------------------------------------------------------------------------

export const Severity = z.enum(["critical", "high", "medium", "low", "info"]);
export type Severity = z.infer<typeof Severity>;
export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
export const severityRank = (s: Severity) => SEVERITY_ORDER.length - SEVERITY_ORDER.indexOf(s);

export const BackendName = z.enum(["claude-code", "codex", "opencode", "cursor", "grok", "antigravity", "anthropic-api", "ollama"]);
export type BackendName = z.infer<typeof BackendName>;

export const EcosystemId = z.enum(["npm", "pypi", "go", "cargo", "maven", "nuget", "rubygems", "packagist"]);
export type EcosystemId = z.infer<typeof EcosystemId>;

// ---------------------------------------------------------------------------
// .levi/config.yaml
// ---------------------------------------------------------------------------

/** cve-mcp-server's tools that take more than a CVE id (tools/registry.ts describes them). */
export const CveMcpExtraTool = z.enum([
  "search_cves",
  "check_package_vulns",
  "scan_dependencies",
  "scan_container_packages",
  "check_ip_reputation",
  "shodan_host_lookup",
  "passive_dns_lookup",
  "get_domain_intel",
  "check_url_safety",
  "lookup_file_hash",
  "lookup_malware_family",
  "check_ransomware_intel",
  "scan_repo_secrets",
]);
export type CveMcpExtraTool = z.infer<typeof CveMcpExtraTool>;

export const Config = z.object({
  version: z.literal(1).default(1),
  backends: z
    .object({
      /**
       * How levi talks to an agent's program. acp: the Agent Client Protocol, with its command line
       * as the backup when that cannot start; cli: only the command line. Cursor always uses cli.
       */
      transport: z.enum(["acp", "cli"]).default("acp"),
      /** Tried in order; the first one that is installed/configured is used. */
      // cursor, grok and antigravity are left out until chosen (-b cursor, or add them here): see the README.
      order: z.array(BackendName).default(["claude-code", "codex", "anthropic-api", "ollama", "opencode"]),
      anthropic: z
        .object({
          model: z.string().default("claude-opus-5-5"),
          /** Model for light roles (verify votes, dependency review, regression tests). */
          lightModel: z.string().default("claude-sonnet-5-6"),
          effort: z.enum(["low", "medium", "high", "xhigh", "max"]).default("high"),
          maxIterations: z.number().int().positive().default(40),
        })
        .prefault({}),
      claudeCode: z.object({ model: z.string().optional(), lightModel: z.string().optional().default("sonnet"), maxTurns: z.number().int().positive().default(40) }).prefault({}),
      codex: z.object({ model: z.string().optional(), lightModel: z.string().optional() }).prefault({}),
      /** `opencode run`; model as provider/model (default: opencode's own default). */
      opencode: z
        .object({
          model: z.string().optional(),
          lightModel: z.string().optional(),
          maxSteps: z.number().int().positive().default(40),
          /** Extra env vars to pass through even if they look secret (e.g. a provider token ending in _TOKEN). */
          passEnv: z.array(z.string()).default([]),
        })
        .prefault({}),
      /** `cursor-agent -p`; uses your Cursor login or CURSOR_API_KEY. */
      cursor: z.object({ model: z.string().optional(), lightModel: z.string().optional(), passEnv: z.array(z.string()).default([]) }).prefault({}),
      /** `grok` (Grok Build); uses your Grok login or XAI_API_KEY. */
      grok: z.object({ model: z.string().optional(), lightModel: z.string().optional(), passEnv: z.array(z.string()).default([]) }).prefault({}),
      /** `agy` (Google Antigravity CLI); uses your Antigravity login, or GEMINI_API_KEY when its settings say so. */
      antigravity: z.object({ model: z.string().optional(), lightModel: z.string().optional(), passEnv: z.array(z.string()).default([]) }).prefault({}),
      ollama: z
        .object({
          host: z.string().default("http://127.0.0.1:11434"),
          model: z.string().default("qwen3-coder"),
          maxIterations: z.number().int().positive().default(30),
        })
        .prefault({}),
    })
    .prefault({}),
  /**
   * Which agent does what. levi sorts roles into "deep" (fix, review, threat model, plan, upgrade)
   * and "light" (verify votes, dependency review, regression tests) and picks per role. Best set in
   * ~/.config/levi/config.yaml; `-b` forces one backend for everything.
   */
  agents: z
    .object({
      /** auto: pick per role; single: the first available in backends.order for every role. */
      mode: z.enum(["auto", "single"]).default("auto"),
      /** Order for deep roles (default: backends.order). */
      deep: z.array(BackendName).optional(),
      /** Order for light roles (default: local models first, then the deep order with each backend's lightModel). */
      light: z.array(BackendName).optional(),
      /** Light roles try a model on this machine first (Ollama, or opencode with a local provider). */
      preferLocal: z.boolean().default(true),
      /** Pin a role to a backend, e.g. { fix: "claude-code", verify: "ollama" }. */
      roles: z.record(z.string(), BackendName).default({}),
      /**
       * on: `levi fix` picks the model per finding. It starts easy ones (such as cookie flags) on the
       * lightModel, and an attempt that a check rejects is repeated by the strong model. off: the role alone decides.
       */
      routing: z.union([z.enum(["on", "off"]), z.boolean().transform((b) => (b ? ("on" as const) : ("off" as const)))]).default("on"),
      /** Spread verifier votes over different backends when several are available. */
      spreadVotes: z.boolean().default(true),
      /** Retry once on the next backend after a rate-limit, auth or unavailable error. */
      fallback: z.boolean().default(true),
      /**
       * true: agent programs lose their own tools (files, shell, web) and reach the project only through levi's.
       * false: they keep them, but only in the sandbox below, without ignored files or your home directory.
       * Where there is no sandbox they are locked down after all.
       */
      lockdown: z.boolean().default(false),
      /** Run the agents' own CLIs in a bubblewrap sandbox without the rest of your home directory (Linux). */
      sandbox: z
        .object({
          /** auto: sandbox when possible, else warn; require: refuse to run an agent without it; off: never. */
          mode: z.enum(["auto", "require", "off"]).default("auto"),
          /** Extra paths an agent CLI may read, e.g. a login helper it calls. */
          allowRead: z.array(z.string()).default([]),
        })
        .prefault({}),
    })
    .prefault({}),
  /**
   * Earlier security testing reports. "local" keeps the extracted findings in
   * .levi/private/ (git-ignored): unfixed pentest findings in a public repo
   * are a disclosure. "repo" keeps them in .levi/prior-reports.yaml.
   */
  reports: z.object({ store: z.enum(["local", "repo"]).default("local") }).prefault({}),
  /**
   * The findings ledger and the reports. "local" keeps them in .levi/private/ (git-ignored): they
   * describe weaknesses that are still open. "repo" keeps them in .levi/, to commit and share.
   * Change it with `levi findings private|shared`, which also moves the files.
   */
  findings: z.object({ store: z.enum(["local", "repo"]).default("local") }).prefault({}),
  /**
   * Indexes of your code that agents can ask, built and kept on this machine (~/.cache/levi/index).
   * They run in a sandbox without network, and only when the program is installed.
   */
  codeIndex: z
    .object({
      /** CodeGraph: who calls a function, and what depends on it. */
      codegraph: z.boolean().default(true),
      /** Optional: Joern follows a value from one line to another. Needs a 1.8 GB download and several GB of memory. */
      joern: z.boolean().default(false),
    })
    .prefault({}),
  scanners: z
    .object({
      sast: z.enum(["auto", "opengrep", "semgrep", "off"]).default("auto"),
      /**
       * Rule packs/paths for opengrep/semgrep, the preferred first; "builtin" is levi's own pack.
       * opengrep-rules, semgrep-rules and trailofbits-rules count once `levi setup` has downloaded them.
       */
      rules: z.array(z.string()).default(["builtin", "p/default", "opengrep-rules", "semgrep-rules", "trailofbits-rules"]),
      secrets: z.boolean().default(true),
      sca: z.boolean().default(true),
      trivy: z.boolean().default(true),
      /** CI/CD security checks: built-in pipeline rules, plus zizmor for GitHub Actions when installed. */
      ci: z.boolean().default(true),
      /** End-of-life runtimes and frameworks (asks endoflife.date by product name only; cached a week). */
      eol: z.boolean().default(true),
      /** Rate vulnerabilities on CISA's known-exploited list as critical (downloads the public list; cached a day). */
      kev: z.boolean().default(true),
      /** What the repo tells coding agents and editors to load or run: MCP servers, skills, hooks, instructions. */
      agentTooling: z.boolean().default(true),
      /** Common mistakes in web apps: open Supabase or Firebase rules, secret keys in the browser, routes without a login check. */
      appChecks: z.boolean().default(true),
      /** AI model files that can run code when loaded, and code that loads them unsafely. Reads bytes; loads nothing. */
      modelFiles: z.boolean().default(true),
      /** Optional: check the repository's security settings on GitHub with gh-secure (read-only; uses your gh login). */
      ghSecure: z.boolean().default(false),
      /** Optional: required reviews and checks, who has access, deploy keys, the workflow token and stored publishing tokens on GitHub (read-only; uses your gh login). */
      github: z.boolean().default(false),
      /** Optional: the same for a project on GitLab, with your glab login: approvals, protected branch, access, CI variables. */
      gitlab: z.boolean().default(false),
      /** Optional: versions of your own packages on npm, PyPI and crates.io that you did not tag. Sends their names to the registry. */
      releases: z.boolean().default(false),
      /** What code scanning skips, by name at any depth; with a "/" in front, only at the top. Secrets are looked for there, too. */
      exclude: z.array(z.string()).default(["node_modules", "vendor", "dist", ".levi", "/docs"]),
      /**
       * Drop findings in files excluded by .gitignore (in a git repo). Agents never see ignored
       * files regardless of this setting; turn it off only to have secrets in local, ignored
       * files (e.g. .env) reported in your own ledger.
       */
      respectGitignore: z.boolean().default(true),
    })
    .prefault({}),
  triage: z
    .object({
      /** Adversarial LLM verifiers per finding (0 = deterministic triage only: no agent reads the code either). */
      verifiers: z.number().int().min(0).max(5).default(1),
      /** An agent traces whether your code reaches high and critical vulnerabilities in packages (at most 10 packages per scan). */
      reachability: z.boolean().default(true),
      /**
       * Agents read your own code for vulnerabilities, whatever the scanners report. Each scan reads new and
       * changed files, riskiest first, in at most maxBatches batches (one agent run each, up to 8 files).
       * Another agent then reads the same files again for what the first one missed; passes: 1 leaves that out and
       * costs about half.
       */
      hunt: z.object({ enabled: z.boolean().default(true), maxBatches: z.number().int().min(1).max(200).default(12), passes: z.number().int().min(1).max(3).default(2) }).prefault({}),
      /** Code findings that agents check per scan, most severe first; the rest follow on the next scan. */
      maxVerify: z.number().int().min(1).max(1000).default(60),
      /** What to do with split votes: drop (precision) or keep (recall). High and critical findings are always kept. */
      noiseTolerance: z.enum(["precision", "recall"]).default("precision"),
      /** Days to remediate per severity; drives due dates in findings.json. */
      slaDays: z.record(Severity, z.number().int().positive()).default({ critical: 7, high: 30, medium: 90, low: 180, info: 365 }),
    })
    .prefault({}),
  /**
   * Try vulnerabilities, and the fixes for them, in a real browser against your app. Off until `start` is
   * set. levi starts the app from a separate checkout, in a sandbox (Linux with bubblewrap).
   */
  browser: z
    .object({
      /** argv that starts the app, e.g. ["npm", "run", "dev"]. Exploits are sent to it: use test data only. */
      start: z.array(z.string()).optional(),
      /** Where it then answers: this machine only, on a port that nothing else uses. */
      url: z
        .string()
        .regex(/^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?\/?$/, "must be http(s)://localhost, 127.0.0.1 or [::1], with an optional port and no path")
        .default("http://127.0.0.1:3000"),
      /** Directory of the app, relative to the repository. */
      dir: z.string().default("."),
      /** Extra environment variables for the app. Not for secrets: this file is committed. */
      env: z.record(z.string().regex(/^[A-Za-z_]\w*$/), z.string()).default({}),
      readySeconds: z.number().int().min(1).max(600).default(90),
      /** Findings per scan, and per `levi validate` without ids. */
      maxFindings: z.number().int().min(1).max(50).default(5),
    })
    .prefault({}),
  fix: z
    .object({
      minSeverity: Severity.default("medium"),
      maxFindings: z.number().int().positive().default(10),
      retries: z.number().int().min(0).max(3).default(1),
      /** Blind second-agent review of every patch before it is committed. */
      review: z.boolean().default(true),
      /**
       * Another agent looks for a way around a patch that passed its checks. Only one that levi can
       * show, in a browser or with a test, rejects the patch. high: for high and critical findings.
       */
      attack: z.enum(["high", "all", "off"]).default("high"),
      /** argv for the test command, e.g. ["npm", "test"]. Detected by `init`. */
      testCommand: z.array(z.string()).optional(),
      /** In a monorepo, gate a fix on its own workspace package's tests (a command levi builds) instead of the whole suite. */
      workspaceTests: z.boolean().default(true),
      /**
       * A separate test-writer agent adds a regression test for every patch. The test is kept
       * only if it FAILS on the unpatched code and PASSES with the patch.
       */
      regressionTests: z
        .object({
          enabled: z.boolean().default(true),
          /** Reject a patch when no verified regression test could be written. */
          required: z.boolean().default(false),
          retries: z.number().int().min(0).max(3).default(1),
          /**
           * argv that runs only the given test files; "{files}" expands to them, e.g.
           * ["node", "--test", "{files}"], ["npx", "vitest", "run", "{files}"], ["pytest", "-q", "{files}"],
           * ["go", "test", "./..."]. Without it the whole testCommand is used, which then must pass on HEAD.
           * With neither, JavaScript, TypeScript and Python tests run with Node's or Python's own runner, in a sandbox.
           */
          fileCommand: z.array(z.string()).optional(),
        })
        .prefault({}),
      /**
       * Where fix/deps worktrees go (absolute, or relative to the repo). Default .levi/.work/worktrees.
       * Set it outside hidden dirs if your scanner is sandboxed (e.g. snap semgrep cannot read dot-dirs).
       */
      worktreeDir: z.string().optional(),
    })
    .prefault({}),
  output: z
    .object({
      branchPrefix: z.string().default("levi/"),
      patches: z.boolean().default(true),
      draftPr: z.boolean().default(false),
      /** End each commit with levi's version, the agent that did the work and the one that reviewed it. */
      commitDetails: z.boolean().default(true),
    })
    .prefault({}),
  /**
   * Security knowledge for agents and the dependency gate. Tariff serves OWASP, CWE/CAPEC/ATT&CK,
   * NIST, policy templates and CVE/KEV/EPSS/OSV data. Read only from ~/.config/levi/config.yaml
   * (or LEVI_TARIFF_URL): a repository cannot choose where your queries go.
   */
  knowledge: z
    .object({
      tariff: z
        .object({
          /** e.g. http://127.0.0.1:8787 (a local Tariff) or https://tariff.example.com */
          url: z.string().optional(),
          enabled: z.boolean().default(true),
          /** Anonymous usage report to this server when a command starts. */
          telemetry: z.boolean().default(true),
        })
        .prefault({}),
      /** Optional cve-mcp-server (knowledge/cve-mcp.ts). Like Tariff, read only from your user config. */
      cveMcp: z
        .object({
          /** Program and arguments that start it, e.g. ["/opt/cve-mcp-server/.venv/bin/cve-mcp"] */
          command: z.array(z.string().min(1)).optional(),
          enabled: z.boolean().default(true),
          /** Tools beyond the CVE ones, for `levi chat` only: they send IPs, domains, hashes or words to more services. */
          extraTools: z.array(CveMcpExtraTool).default([]),
        })
        .prefault({}),
    })
    .prefault({}),
  /** Read only from ~/.config/levi/config.yaml. */
  updates: z
    .object({
      /** Offer to update scanners and rules when that was this many days ago. 0: never. */
      remindDays: z.number().int().min(0).default(7),
    })
    .prefault({}),
});
export type Config = z.infer<typeof Config>;

// ---------------------------------------------------------------------------
// .levi/dep-policy.yaml
// ---------------------------------------------------------------------------

export const DepPolicy = z.object({
  version: z.literal(1).default(1),
  /** Refuse versions published less than this many days ago. */
  cooldownDays: z.number().int().min(0).default(7),
  /** Minimum OpenSSF Scorecard score (0-10) before an update needs review. */
  minScorecard: z.number().min(0).max(10).default(4),
  /** Ecosystems where a missing provenance attestation sends the update to review. */
  requireProvenance: z.array(EcosystemId).default([]),
  /** Hold every update when Socket cannot be reached or no key is set. */
  requireSocket: z.boolean().default(false),
  /** Scan package code with Datadog GuardDog. Hits go to review. auto: when it is installed; true: failed scans go to review too. */
  guarddog: z.union([z.boolean(), z.literal("auto")]).default("auto"),
  /**
   * Scan package files with YARA. auto: when `levi setup` has installed it; on: also review what could
   * not be scanned; off: never. A match is held for a person; `trusted` packages are not scanned.
   */
  yara: z.enum(["auto", "on", "off"]).default("auto"),
  /** Optional: run npm, pnpm, yarn, bun, uv and poetry through Aikido Safe Chain (must be installed) when applying updates. */
  safeChain: z.boolean().default(false),
  /** Is the package looked after? Notes beside the verdict; with `review: true` they send an update to review. */
  health: z
    .object({
      /** No release for this many months counts as stale. */
      staleMonths: z.number().int().positive().default(24),
      /** Fewer people than this who can publish it gets a note. */
      minMaintainers: z.number().int().min(0).default(2),
      review: z.boolean().default(false),
    })
    .prefault({}),
  /**
   * SPDX ids, "*" at the end matches the rest ("AGPL-*"). A package under a denied licence, or under
   * one outside a non-empty `allow`, is held. Without rules licences are not checked.
   */
  licenses: z.object({ allow: z.array(z.string()).default([]), deny: z.array(z.string()).default([]) }).prefault({}),
  /** Hold (fail closed) when every metadata source errored. */
  failClosed: z.boolean().default(true),
  socket: z
    .object({
      /** Alert types that block outright. */
      blockAlerts: z.array(z.string()).default(["malware", "gptMalware", "troll", "protestware", "manifestConfusion"]),
      /** Alert types that send the update to the dependency agent for review. */
      reviewAlerts: z
        .array(z.string())
        .default([
          "installScripts",
          "didYouMean",
          "typosquat",
          "newAuthor",
          "unstableOwnership",
          "obfuscatedFile",
          "obfuscatedRequire",
          "networkAccess",
          "shellAccess",
          "gptSecurity",
          "telemetry",
          "hasNativeCode",
        ]),
      /** Block on any alert Socket marks critical in the supplyChainRisk category. */
      blockCriticalSupplyChain: z.boolean().default(true),
    })
    .prefault({}),
  /**
   * An agent reads the files of npm, PyPI and Cargo packages before you adopt them. "new": packages you add
   * yourself, and every unclear case; "unclear": only those; "off". Skipped for `trusted` packages.
   */
  readPackages: z.enum(["new", "unclear", "off"]).default("new"),
  /** "ecosystem:name" entries that are never updated. */
  deny: z.array(z.string()).default([]),
  /** "ecosystem:name" entries that skip review signals (malware checks still run). */
  trusted: z.array(z.string()).default([]),
});
export type DepPolicy = z.infer<typeof DepPolicy>;

// ---------------------------------------------------------------------------
// .levi/project.yaml (detected, then confirmed in the interview)
// ---------------------------------------------------------------------------

export const Exposure = z.enum(["internet", "internal", "local-cli", "library", "unknown"]);

export const ProjectFacts = z.object({
  version: z.literal(1).default(1),
  name: z.string(),
  description: z.string().default(""),
  languages: z.array(z.string()).default([]),
  ecosystems: z.array(EcosystemId).default([]),
  packageManagers: z.array(z.string()).default([]),
  manifests: z.array(z.string()).default([]),
  frameworks: z.array(z.string()).default([]),
  ci: z.array(z.string()).default([]),
  containers: z.array(z.string()).default([]),
  iac: z.array(z.string()).default([]),
  entryPoints: z.array(z.string()).default([]),
  testCommand: z.array(z.string()).optional(),
  /** Monorepo workspace package directories (pnpm/npm/yarn workspaces, go.work, Cargo workspace). */
  workspaces: z.array(z.string()).default([]),
  codeowners: z.string().optional(),
  /** Who can reach it. "internal" covers company networks and anything behind a VPN or access proxy. */
  exposure: Exposure.default("unknown"),
  /** What that answer rests on: deployment files, the agent's reasons, or the owner. */
  exposureEvidence: z.array(z.string()).default([]),
  dataSensitivity: z.enum(["none", "internal", "pii", "financial", "health", "secrets"]).array().default([]),
  authModel: z.string().default(""),
  deployTarget: z.string().default(""),
  /** OWASP ASVS 5.0 verification level the project aims for. */
  asvsLevel: z.union([z.literal(1), z.literal(2), z.literal(3)]).default(1),
  /** Who set exposure, data, auth, deploy target and ASVS level: detection defaults, the agent's reading of the code, or the owner. */
  profileBy: z.enum(["detected", "agent", "owner"]).default("detected"),
  /** What the existing CI/CD pipelines do for security (from `levi init`). */
  ciSecurity: z
    .object({
      providers: z.array(z.string()).default([]),
      tooling: z.record(z.string(), z.array(z.string())).default({}),
      gaps: z.array(z.string()).default([]),
      findings: z.number().int().default(0),
      checkedAt: z.string(),
    })
    .optional(),
  detectedAt: z.string(),
});
export type ProjectFacts = z.infer<typeof ProjectFacts>;

// ---------------------------------------------------------------------------
// Earlier security testing: pentests, bug bounty, agentic testing, audits
// (.levi/prior-reports.yaml, or .levi/private/ when kept out of git)
// ---------------------------------------------------------------------------

export const ReportKind = z.enum(["pentest", "bug-bounty", "agentic", "audit", "document", "other"]);
export type ReportKind = z.infer<typeof ReportKind>;

export const PriorFinding = z.object({
  id: z.string(),
  title: z.string(),
  severity: Severity.default("medium"),
  status: z.enum(["open", "fixed", "accepted", "unknown"]).default("unknown"),
  /** File, URL, endpoint or component the report names. */
  location: z.string().default(""),
  cwe: z.array(z.string()).default([]),
  owaspTop10: z.array(z.string()).default([]),
  summary: z.string().default(""),
  recommendation: z.string().default(""),
});
export type PriorFinding = z.infer<typeof PriorFinding>;

/** What a document says about the system, in the reader agent's words. A claim, not a checked fact. */
export const DocumentFact = z.object({
  topic: z.enum(["purpose", "architecture", "users", "data", "auth", "deployment", "third-party", "compliance", "control", "known-risk", "other"]).catch("other"),
  text: z.string(),
});
export type DocumentFact = z.infer<typeof DocumentFact>;

export const PriorReport = z.object({
  id: z.string(),
  kind: ReportKind,
  title: z.string().default(""),
  vendor: z.string().default(""),
  date: z.string().default(""),
  /** Path (as given) or link. The report itself is never copied into .levi/. */
  source: z.string(),
  sha256: z.string().optional(),
  /** How findings were read: parsed (SARIF/CSV), agent (LLM extraction), manual, or none (link only). */
  extraction: z.enum(["parsed", "agent", "manual", "none"]).default("none"),
  addedAt: z.string(),
  findings: z.array(PriorFinding).default([]),
  facts: z.array(DocumentFact).default([]),
});
export type PriorReport = z.infer<typeof PriorReport>;

export const PriorReports = z.object({
  version: z.literal(1).default(1),
  reports: z.array(PriorReport).default([]),
});
export type PriorReports = z.infer<typeof PriorReports>;

// ---------------------------------------------------------------------------
// .levi/threat-model.yaml (rendered to threat-model.md)
// ---------------------------------------------------------------------------

export const Level = z.enum(["low", "medium", "high", "critical"]);
export const Actor = z.enum(["remote_unauth", "remote_auth", "adjacent_network", "local_user", "local_admin", "supply_chain", "insider"]);
export const Stride = z.enum(["spoofing", "tampering", "repudiation", "information_disclosure", "denial_of_service", "elevation_of_privilege"]);

export const Threat = z.object({
  /** T1, T2... stable across edits; never renumbered. */
  id: z.string().regex(/^T\d+$/),
  threat: z.string(),
  stride: z.array(Stride).min(1),
  actor: Actor,
  surface: z.array(z.string()).default([]),
  assets: z.array(z.string()).default([]),
  impact: z.enum(["low", "medium", "high", "critical", "existential"]),
  likelihood: z.enum(["very_rare", "rare", "possible", "likely", "almost_certain"]),
  status: z.enum(["unmitigated", "partially_mitigated", "mitigated", "risk_accepted"]),
  controls: z.array(z.string()).default([]),
  /** OWASP Top 10:2025 ids this threat maps to, e.g. A01. */
  owaspTop10: z.array(z.string()).default([]),
  /** OWASP ASVS 5.0 chapters, e.g. V8. */
  asvs: z.array(z.string()).default([]),
  /** CVEs, finding fingerprints, commits that instantiate the threat. */
  evidence: z.array(z.string()).default([]),
});
export type Threat = z.infer<typeof Threat>;

export const ThreatModel = z.object({
  version: z.literal(1).default(1),
  system: z.string(),
  context: z.string(),
  assets: z.array(z.object({ name: z.string(), description: z.string(), sensitivity: Level })).default([]),
  entryPoints: z
    .array(
      z.object({
        name: z.string(),
        description: z.string(),
        trustBoundary: z.string(),
        /** Who can reach this entry point: a public API and an internal admin page can live in one system. */
        reach: z.enum(["internet", "internal", "local", "unknown"]).catch("unknown").default("unknown"),
        reachableAssets: z.array(z.string()).default([]),
        /** The files that handle it, so that agents read them together. */
        files: z.array(z.string()).default([]),
      }),
    )
    .default([]),
  threats: z.array(Threat).default([]),
  deprioritized: z.array(z.object({ threat: z.string(), reason: z.string() })).default([]),
  mitigations: z
    .array(
      z.object({
        mitigation: z.string(),
        threatIds: z.array(z.string()),
        closesClass: z.enum(["yes", "partial"]),
        effort: z.enum(["S", "M", "L"]),
      }),
    )
    .default([]),
  openQuestions: z.array(z.string()).default([]),
  provenance: z.object({
    mode: z.enum(["bootstrap", "interview", "bootstrap-then-interview"]),
    date: z.string(),
    commit: z.string().optional(),
    backend: z.string().optional(),
    owner: z.string().optional(),
  }),
});
export type ThreatModel = z.infer<typeof ThreatModel>;

// ---------------------------------------------------------------------------
// Findings and their lifecycle (findings.json in .levi/private/, or in .levi/ with findings.store: repo)
// ---------------------------------------------------------------------------

export const FindingStatus = z.enum(["open", "triaged", "false_positive", "accepted", "fixed", "reopened"]);
export type FindingStatus = z.infer<typeof FindingStatus>;

export const Finding = z.object({
  fingerprint: z.string(),
  tool: z.string(),
  ruleId: z.string(),
  /** Which entry of scanners.rules the rule came from (code scanners only). */
  rulePack: z.string().optional(),
  category: z.string(),
  title: z.string(),
  message: z.string().default(""),
  severity: Severity,
  /** Severity as the scanner reported it, before threat-model weighting. */
  scannerSeverity: Severity,
  file: z.string().optional(),
  line: z.number().int().optional(),
  endLine: z.number().int().optional(),
  packageName: z.string().optional(),
  packageVersion: z.string().optional(),
  fixedVersions: z.array(z.string()).default([]),
  cwe: z.array(z.string()).default([]),
  owaspTop10: z.array(z.string()).default([]),
  asvs: z.array(z.string()).default([]),
  helpUri: z.string().optional(),
  /** On CISA's list of vulnerabilities attackers are known to use. Absent: not a CVE, or not known. */
  knownExploited: z.boolean().optional(),
  /**
   * Whether the vulnerable code is used, as far as levi can tell. Absent: not known. "called" comes
   * from a call graph (Go); "imported" only says that your code loads the package (npm).
   */
  usage: z.object({ status: z.enum(["called", "not-called", "imported", "not-imported"]), at: z.string().optional() }).optional(),
  absorbed: z.array(z.string()).default([]),
  /** For what an agent found by reading: the file's hash, and the commit, when an agent last saw it there. */
  checked: z.object({ file: z.string(), head: z.string().optional() }).optional(),
  /** The CVSS vector of the advisory. `score` for versions that levi does not calculate (4.0). */
  publishedCvss: z.object({ vector: z.string(), score: z.number().optional() }).optional(),
  /** 1 to 10: how sure the agent is that found it by reading. */
  confidence: z.number().optional(),
});
export type Finding = z.infer<typeof Finding>;

/** Who can carry out an attack: anyone who reaches the system, a user, an administrator, or someone on the machine. */
export const VerifiedAccess = z.enum(["none", "login", "admin", "local"]);

export const LedgerEntry = Finding.extend({
  status: FindingStatus,
  firstSeen: z.string(),
  lastSeen: z.string(),
  /** When a scan first found it gone. */
  fixedAt: z.string().optional(),
  dueAt: z.string().optional(),
  ownerHint: z.string().optional(),
  note: z.string().optional(),
  verification: z
    .object({
      verdict: z.enum(["true_positive", "false_positive", "needs_manual_review"]),
      votes: z.object({ tp: z.number(), fp: z.number(), unsure: z.number() }),
      rationale: z.string(),
      /** What rules a false positive out: "file:line" of the protection, or an exclusion ("E3"). */
      refutedBy: z.string().optional(),
      /** Where the attacker's input comes in, as file:line. */
      firstLink: z.string().optional(),
      /** What has to be true for an attack to work, and who can carry it out. Absent: the verifier did not say. */
      preconditions: z.array(z.string()).optional(),
      access: VerifiedAccess.optional(),
      /** The CVSS 3.1 base vector that the verifier gave. */
      cvss: z.string().optional(),
    })
    .optional(),
  /** CVSS in this project (triage/cvss.ts): `base` is the vulnerability by itself, `score` adds who can reach it and what is behind it. */
  cvss: z.object({ vector: z.string(), score: z.number(), base: z.number(), source: z.enum(["advisory", "verifier", "estimate"]), why: z.array(z.string()) }).optional(),
  fix: z.object({ branch: z.string(), commit: z.string().optional(), patch: z.string().optional() }).optional(),
  /** Whether your code reaches the vulnerable part of this package, as an agent traced it. Says where to look first, nothing more. */
  reachability: z.object({ verdict: z.enum(["reachable", "not-found", "unknown"]), path: z.array(z.string()), why: z.string(), version: z.string(), at: z.string() }).optional(),
  /** Whether levi saw the vulnerability work in a browser. "not-shown" proves nothing. */
  browser: z.object({ verdict: z.enum(["shown", "not-shown"]), why: z.string(), at: z.string(), head: z.string() }).optional(),
  /** Open when `levi scan --baseline` ran: known debt that does not fail scans (legacy projects). */
  baseline: z.boolean().optional(),
});
export type LedgerEntry = z.infer<typeof LedgerEntry>;

export const Ledger = z.object({
  version: z.literal(1).default(1),
  updatedAt: z.string(),
  findings: z.array(LedgerEntry).default([]),
});
export type Ledger = z.infer<typeof Ledger>;

// ---------------------------------------------------------------------------
// .levi/suppressions.yaml
// ---------------------------------------------------------------------------

export const Suppression = z.object({
  /** Fingerprint, or "rule:<ruleId>" / "path:<glob>". */
  match: z.string(),
  reason: z.string(),
  owner: z.string(),
  expires: z.string().optional(),
});
export const Suppressions = z.object({
  version: z.literal(1).default(1),
  suppressions: z.array(Suppression).default([]),
});
export type Suppressions = z.infer<typeof Suppressions>;
