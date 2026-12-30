import type { DepPolicy } from "../config/schema.js";
import { pkgKey } from "./ecosystems.js";
import type { Candidate, Evidence } from "./evidence.js";
import { guardDogSignal } from "./guarddog.js";
import { lookalike } from "./names.js";
import { healthNotes, licenseVerdict } from "./health.js";
import { yaraSignal } from "./yara.js";
import { NOT_PUBLIC } from "./sources.js";
import { repoOf, sameRepo } from "./verify.js";

export type Verdict = "allow" | "hold" | "block" | "review";

export interface GateDecision {
  verdict: Verdict;
  /** Hard reasons: each one alone produced the verdict. */
  reasons: string[];
  /** Signals the dependency agent should look at when verdict is review. */
  signals: string[];
  /** Good to know, but no reason to stop. */
  notes?: string[];
  /** A person must decide (e.g. critical fix still inside the cooldown). */
  needsHuman: boolean;
  ageDays?: number;
}

/**
 * Deterministic supply-chain gate. Order matters:
 *   1. deny list / any malware signal -> block (nothing overrides this)
 *   2. all sources failed            -> hold (fail closed)
 *   3. too new (cooldown)            -> hold, or review+human for severe fixes
 *   4. risk signals                  -> review (the dependency agent decides)
 *   5. otherwise                     -> allow
 * The LLM only ever sees `review` cases and can never turn a block into an allow.
 */
export function evaluate(c: Candidate, ev: Evidence, policy: DepPolicy, now = new Date()): GateDecision {
  const reasons: string[] = [];
  const signals: string[] = [];
  const key = pkgKey(c);

  if (policy.deny.includes(key)) {
    return { verdict: "block", reasons: [`${key} is on the deny list`], signals, needsHuman: false };
  }

  // 1. Malware, from any source
  if (ev.osv.ok && ev.osv.malicious.length) reasons.push(`OSV malicious-package advisory: ${ev.osv.malicious.join(", ")}`);
  if (ev.ghsa.ok && ev.ghsa.malware.length) reasons.push(`GitHub malware advisory: ${ev.ghsa.malware.map((m) => m.id).join(", ")}`);
  if (ev.tariff?.ok && ev.tariff.malicious.length) reasons.push(`malicious-package report (via Tariff): ${ev.tariff.malicious.join(", ")}`);
  if (ev.socket.ok) {
    for (const a of ev.socket.alerts) {
      if (policy.socket.blockAlerts.includes(a.type)) reasons.push(`Socket alert ${a.type}${a.severity ? ` (${a.severity})` : ""}`);
      else if (policy.socket.blockCriticalSupplyChain && a.severity === "critical" && a.category === "supplyChainRisk") reasons.push(`Socket critical supply-chain alert ${a.type}`);
      else if (a.action === "error") reasons.push(`Socket org policy blocks alert ${a.type}`);
    }
  }
  if (ev.registry.ok === false && /not found \(unpublished\?\)/.test(ev.registry.error)) {
    reasons.push("version is not on the registry (unpublished or yanked)");
  }
  if (ev.verification?.ok && ev.verification.signature === "invalid") reasons.push("npm's signature does not match this version: its record on the registry was changed");
  if (reasons.length) return { verdict: "block", reasons, signals, needsHuman: false };

  // 2. Fail closed when we know nothing
  const sources = [ev.osv, ev.ghsa, ev.socket, ev.depsDev, ev.registry, ...(ev.tariff ? [ev.tariff] : [])];
  const answered = sources.filter((s) => s.ok).length;
  if (answered === 0 && policy.failClosed) {
    return { verdict: "hold", reasons: ["no supply-chain source could be reached"], signals, needsHuman: false };
  }
  if (!ev.socket.ok && policy.requireSocket) {
    return { verdict: "hold", reasons: [`Socket required by policy but unavailable: ${ev.socket.error}`], signals, needsHuman: false };
  }
  const trusted = policy.trusted.includes(key);
  const licence = trusted ? null : licenseVerdict(ev.health, policy.licenses);
  if (licence?.denied) return { verdict: "hold", reasons: [licence.text], signals, needsHuman: false };
  if (!ev.osv.ok) signals.push(`OSV unavailable: ${ev.osv.error}`);
  if (ev.contents?.ok === false) signals.push(`package contents not compared: ${ev.contents.error}`);

  // 3. Cooldown
  const published = (ev.registry.ok && ev.registry.publishedAt) || (ev.depsDev.ok && ev.depsDev.publishedAt) || undefined;
  const ageDays = published ? (now.getTime() - new Date(published).getTime()) / 86_400_000 : undefined;
  const urgent = c.fromMalicious || c.fixesSevere;
  if (ageDays === undefined) {
    signals.push("publish date unknown");
  } else if (ageDays < policy.cooldownDays) {
    const msg = `published ${ageDays.toFixed(1)} days ago (cooldown ${policy.cooldownDays}d)`;
    if (!urgent) return { verdict: "hold", reasons: [msg], signals, needsHuman: false, ageDays };
    signals.push(`${msg}, but it fixes a ${c.fromMalicious ? "malicious current version" : "severe vulnerability"}`);
    return { verdict: "review", reasons: [], signals, needsHuman: true, ageDays };
  }

  if (!ev.registry.ok && ev.registry.error === NOT_PUBLIC) signals.push(`${c.name}@${c.version} is not on the public registry: misspelled, made up, or private`);

  // The version we would move to is itself affected by an actively exploited vulnerability.
  if (ev.tariff?.ok && ev.tariff.knownExploited.length) signals.push(`target version is affected by known-exploited ${ev.tariff.knownExploited.join(", ")} (CISA KEV)`);

  // 4. Risk signals (skipped for trusted packages; malware checks above still ran)
  const notes: string[] = [];
  let forged = false;
  let malware = false;
  if (!trusted) {
    const like = c.from ? null : lookalike(c.ecosystem, c.name);
    if (like) signals.push(`its name looks like the much more popular ${like}: check that it is the one you mean`);
    if (licence) (policy.licenses.allow.length ? signals : notes).push(licence.text);
    (policy.health.review ? signals : notes).push(...healthNotes(ev.health, policy.health, now));
    if (ev.socket.ok) {
      for (const a of ev.socket.alerts) if (policy.socket.reviewAlerts.includes(a.type)) signals.push(`Socket alert ${a.type}${a.severity ? ` (${a.severity})` : ""}`);
    }
    if (ev.registry.ok) {
      const scripts = ev.registry.installScripts ?? [];
      const before = ev.registry.previousInstallScripts;
      const added = before ? scripts.filter((s) => !before.includes(s)) : [];
      if (added.length) signals.push(`new install script(s): ${added.join(", ")}`);
      else if (!before && scripts.length && c.reason === "transitive") signals.push(`new dependency runs install script(s): ${scripts.join(", ")}`);
      if (ev.registry.previousPublisher && ev.registry.publisher && ev.registry.previousPublisher !== ev.registry.publisher)
        signals.push(`published by ${ev.registry.publisher}, previous version by ${ev.registry.previousPublisher}`);
      if (ev.registry.maintainersAdded?.length) signals.push(`maintainers added: ${ev.registry.maintainersAdded.join(", ")}`);
    }
    if (ev.depsDev.ok) {
      if (ev.depsDev.scorecard !== undefined && ev.depsDev.scorecard < policy.minScorecard) signals.push(`OpenSSF Scorecard ${ev.depsDev.scorecard.toFixed(1)} < ${policy.minScorecard}`);
      if (policy.requireProvenance.includes(c.ecosystem) && !ev.depsDev.provenance && !(ev.verification?.ok && ev.verification.attestation === "verified")) signals.push("no provenance attestation");
      // deps.dev can be days behind on a new version. An attestation that levi verified itself counts too, but
      // only next to the repository of the previous one: anybody can attest a build of their own repository.
      const repo = (url?: string) => (url ? (repoOf(url) ?? url) : undefined);
      const was = ev.previous?.ok ? repo(ev.previous.provenanceRepo) : undefined;
      const verified = ev.verification?.ok && ev.verification.attestation === "verified" ? ev.verification.repository : undefined;
      const is = repo(ev.depsDev.provenanceRepo) ?? verified;
      if (ev.previous?.ok && ev.previous.provenance && !ev.depsDev.provenance && !(was && verified))
        signals.push(`provenance disappeared: ${c.from} was published with an attestation, ${c.version} was not`);
      if (was && is && !sameRepo(was, is)) signals.push(`built from another repository: ${c.from} from ${was}, ${c.version} from ${is}`);
      if (ev.depsDev.deprecated) signals.push("version is deprecated");
    }
    const v = ev.verification;
    if (v?.ok && v.attestation === "failed") {
      forged = true;
      signals.push(`its attestation does not verify: ${v.detail ?? "gh refused it"}`);
    } else if (v?.ok && v.attestation === "verified") {
      if (v.declared && v.repository && !sameRepo(v.declared, v.repository)) signals.push(`built from ${v.repository}, but the package says its source is ${v.declared}`);
      else notes.push(`attestation verified: built by ${v.workflow ?? v.repository}`);
    } else if (v && policy.requireProvenance.includes(c.ecosystem) && !(v.ok && v.attestation === "none")) {
      signals.push(`provenance could not be verified: ${v.ok ? (v.detail ?? "unknown reason") : v.error}`);
    }
    if (ev.contents?.ok) signals.push(...ev.contents.changes.slice(0, 10).map((x) => `package ${x}`));
    const dog = ev.guarddog ? guardDogSignal(ev.guarddog) : null;
    if (dog) (ev.guarddog?.ok === false && policy.guarddog === "auto" ? notes : signals).push(dog);
    const yara = ev.yara && yaraSignal(ev.yara);
    if (yara) {
      // No agent can read a compiled file, so none may clear it.
      malware = true;
      signals.push(yara);
    } else if (ev.yara?.ok === false) (policy.yara === "on" ? signals : notes).push(`YARA did not scan it: ${ev.yara.error}`);
    else if (ev.yara?.ok && ev.yara.compiled) notes.push(`YARA: no known malware in ${ev.yara.files} files, ${ev.yara.compiled} of them not text`);
  }

  const extra = notes.length ? { notes } : {};
  // "publish date unknown" / "OSV unavailable" / "contents not compared" alone are not enough to review.
  const strong = signals.filter((s) => !/^publish date unknown$|^OSV unavailable|^package contents not compared/.test(s));
  if (strong.length) return { verdict: "review", reasons, signals, ...extra, needsHuman: forged || malware, ageDays };
  if (ageDays === undefined) return { verdict: "review", reasons, signals, ...extra, needsHuman: false };
  return { verdict: "allow", reasons: [`passed all checks (${answered}/${sources.length} sources answered)`], signals, ...extra, needsHuman: false, ageDays };
}
