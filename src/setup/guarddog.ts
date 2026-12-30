import { versionToInstall } from "../deps/add.js";
import { compareVersions } from "../deps/candidates.js";
import { run, versionOf, which } from "../util/exec.js";

/**
 * GuardDog is a Python program, so uv installs it, in an environment of its own. Only versions, of
 * GuardDog and of all it needs, that are past the cooldown; and only ready-made builds, because
 * building a package runs its code.
 */
export interface GuardDogPlan {
  have: string | null;
  want: string;
  days: number;
}

export async function planGuardDog(days: number): Promise<GuardDogPlan | { error: string }> {
  if (!(await which("uv"))) return { error: "it needs uv: https://docs.astral.sh/uv/getting-started/installation/" };
  const want = await versionToInstall("pypi", "guarddog", days);
  if (!want) return { error: "PyPI does not list it" };
  return { have: /\d+(\.\d+)+/.exec((await versionOf("guarddog")) ?? "")?.[0] ?? null, want, days };
}

export const guardDogCurrent = (p: GuardDogPlan) => !!p.have && compareVersions(p.have, p.want) >= 0;

export async function installGuardDog(p: GuardDogPlan, now = Date.now()): Promise<void> {
  const before = new Date(now - p.days * 86_400_000).toISOString();
  // 3.13: not everything it needs has a ready-made build for newer Pythons.
  const r = await run("uv", ["tool", "install", `guarddog==${p.want}`, "--exclude-newer", before, "--no-build", "--python", "3.13", "--force"], { timeoutMs: 10 * 60_000 });
  if (r.exitCode !== 0) throw new Error(`guarddog: uv could not install it: ${r.stderr.trim().slice(-400)}`);
}
