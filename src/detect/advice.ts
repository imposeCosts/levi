import type { CiReport } from "./cicd.js";

/**
 * What levi cannot do itself, with a tool that can. Build isolation happens on the build machine
 * and monitoring needs something that always runs; levi only runs when somebody starts it.
 */
export interface Advice {
  topic: "build isolation" | "monitoring";
  text: string;
}

export function ciAdvice(ci: Pick<CiReport, "providers" | "tooling">, texts: string[]): Advice[] {
  if (!ci.providers.length) return [];
  const all = texts.join("\n");
  const has = (tool: string) => ci.tooling.some((t) => t.tool === tool);
  const out: Advice[] = [];
  if (ci.providers.includes("github-actions") && !has("harden-runner"))
    out.push({
      topic: "build isolation",
      text: "step-security/harden-runner records what each job connects to; start with egress-policy: audit, then switch to block with the hosts you saw. A hijacked dependency then cannot send secrets away.",
    });
  if (/runs-on\s*:.*self-hosted|^\s*-\s*self-hosted\b/m.test(all) && !/--ephemeral|actions-runner-controller|gha-runner-scale-set/.test(all))
    out.push({
      topic: "build isolation",
      text: "Self-hosted runners: start them with --ephemeral, or use Actions Runner Controller, so that every job gets a clean machine and leaves nothing for the next one.",
    });
  if (/\b(docker\s+(buildx\s+)?build|build-push-action)\b/.test(all) && !has("slsa provenance") && !/provenance\s*[:=]\s*["']?(true|mode=)/.test(all))
    out.push({
      topic: "build isolation",
      text: "Images: actions/attest-build-provenance (or BuildKit's --provenance=mode=max) records what an image was built from; check it on deploy with `gh attestation verify` or cosign.",
    });
  if (!has("dependabot") && !has("renovate"))
    out.push({ topic: "monitoring", text: "Dependabot alerts (GitHub) or Renovate tell you about new vulnerabilities and malware in your dependencies on the day they are published." });
  if (!/^\s*-?\s*schedule\s*:|\bcron\s*:/m.test(all))
    out.push({ topic: "monitoring", text: "No pipeline runs on a schedule. `levi scan --no-verify` once a day finds what became known since the last change; its exit code 2 makes the job fail." });
  return out;
}
