import type { DepPolicy } from "../config/schema.js";
import { tariffEnabled, tariffPackage, type TariffPackageResult } from "../knowledge/tariff.js";
import { contentsCheck, type ContentsResult, hasContents } from "./contents.js";
import type { PackageRef } from "./ecosystems.js";
import { healthLookup, type HealthResult } from "./health.js";
import { canVerify, verifyPackage, type VerifyResult } from "./verify.js";
import { guardDogCheck, guardDogCovers, type GuardDogResult } from "./guarddog.js";
import { yaraCovers, yaraMissing, yaraScan, type YaraResult } from "./yara.js";
import { which } from "../util/exec.js";
import { pkgKey } from "./ecosystems.js";
import { depsDevLookup, type DepsDevResult, ghsaMalware, type GhsaResult, osvLookup, type OsvResult, registryLookup, type RegistryResult, socketLookup, type SocketResult } from "./sources.js";

export interface Candidate extends PackageRef {
  /** Version currently in use (absent for a newly added package). */
  from?: string;
  /** Why the update is proposed. */
  reason: "vulnerability" | "outdated" | "transitive" | "manual";
  /** The update fixes a critical/high vulnerability in `from`. */
  fixesSevere?: boolean;
  /** The current version is itself flagged malicious: getting off it is urgent. */
  fromMalicious?: boolean;
  /** Directory (relative to the repo root) holding the manifest/lockfile, for monorepos. */
  dir?: string;
  /** The project names it itself; it is not only pulled in by something else. */
  direct?: boolean;
}

export interface Evidence {
  package: PackageRef & { from?: string };
  collectedAt: string;
  osv: OsvResult;
  ghsa: GhsaResult;
  socket: SocketResult;
  depsDev: DepsDevResult;
  registry: RegistryResult;
  /** deps.dev on the version in use now, to see whether provenance disappeared. */
  previous?: DepsDevResult;
  /** Upkeep and licence. */
  health?: HealthResult;
  /** npm and PyPI: were the signature and the attestation checked, and do they hold? */
  verification?: VerifyResult;
  /** PyPI and Cargo: files that run by themselves and are new or changed. */
  contents?: ContentsResult;
  /** GuardDog (when the policy turns it on). */
  guarddog?: GuardDogResult;
  /** YARA on the files of the package. */
  yara?: YaraResult;
  /** Tariff (when configured): vulnerabilities in this version with CISA KEV, EPSS and malicious-package reports. */
  tariff?: TariffPackageResult;
}

const cache = new Map<string, Promise<Evidence>>();

/** All sources in parallel. Every source failure is recorded, never thrown. */
export function collectEvidence(p: PackageRef & { from?: string }, _policy?: DepPolicy): Promise<Evidence> {
  const key = `${p.ecosystem}:${p.name}@${p.version}<${p.from ?? ""}`;
  let hit = cache.get(key);
  if (!hit) {
    hit = (async () => {
      const [osv, ghsa, socket, depsDev, registry, previous, tariff] = await Promise.all([
        osvLookup(p),
        ghsaMalware(p),
        socketLookup(p),
        depsDevLookup(p),
        registryLookup(p),
        p.from ? depsDevLookup({ ...p, version: p.from }) : Promise.resolve(undefined),
        tariffEnabled() ? tariffPackage(p) : Promise.resolve(undefined),
      ]);
      const health = await healthLookup(p, registry, depsDev);
      return { package: p, collectedAt: new Date().toISOString(), osv, ghsa, socket, depsDev, registry, health, ...(previous ? { previous } : {}), ...(tariff ? { tariff } : {}) };
    })();
    cache.set(key, hit);
  }
  return hit;
}

/**
 * Slower checks that download the package itself. Worth it only for an update the first round
 * would let through (allow or review); a held or blocked one stays that way.
 */
export async function collectDeepEvidence(p: PackageRef & { from?: string }, policy: DepPolicy): Promise<Pick<Evidence, "contents" | "guarddog" | "verification" | "yara">> {
  const useYara = yaraCovers(p) && !policy.trusted.includes(pkgKey(p)) && (policy.yara === "on" || (policy.yara === "auto" && !(await yaraMissing())));
  const useDog = guardDogCovers(p) && (policy.guarddog === true || (policy.guarddog === "auto" && !policy.trusted.includes(pkgKey(p)) && !!(await which("guarddog"))));
  const [contents, guarddog, verification, yara] = await Promise.all([
    hasContents(p) ? contentsCheck(p) : undefined,
    useDog ? guardDogCheck(p) : undefined,
    canVerify(p) ? verifyPackage(p) : undefined,
    useYara ? yaraScan(p) : undefined,
  ]);
  return { ...(contents ? { contents } : {}), ...(guarddog ? { guarddog } : {}), ...(verification ? { verification } : {}), ...(yara ? { yara } : {}) };
}
