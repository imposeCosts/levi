import { existsSync, readFileSync, renameSync, rmSync } from "node:fs";
import path from "node:path";
import { run, which } from "../util/exec.js";
import { log } from "../util/log.js";
import { readSbom } from "./sbom.js";

/**
 * Sign an SBOM with an SSH key, the way git signs commits, and check such a signature. Nothing is
 * sent anywhere: Sigstore's keyless signing would put your e-mail address in a public log. The
 * namespace keeps a signature made for something else (a commit, a login) from counting here.
 */
const NAMESPACE = "levi-sbom";
export const signatureOf = (file: string) => `${file}.sig`;

export async function signSbom(root: string, file: string, key: string): Promise<number> {
  const [abs, keyFile] = [path.resolve(root, file), path.resolve(root, key)];
  readSbom(readFileSync(abs, "utf8")); // do not vouch for something that is no SBOM
  if (!existsSync(keyFile)) throw new Error(`no such key: ${key}`);
  if (!(await which("ssh-keygen"))) throw new Error("ssh-keygen is not installed (it comes with OpenSSH)");
  // ssh-keygen asks before it replaces a signature, and nobody can answer.
  const [sig, old] = [signatureOf(abs), `${signatureOf(abs)}.old`];
  if (existsSync(sig)) renameSync(sig, old);
  const r = await run("ssh-keygen", ["-Y", "sign", "-f", keyFile, "-n", NAMESPACE, abs], { cwd: root, timeoutMs: 120_000, keepEnv: ["SSH_AUTH_SOCK"] });
  if (r.exitCode !== 0 || !existsSync(sig)) {
    if (existsSync(old)) renameSync(old, sig);
    throw new Error(`ssh-keygen could not sign: ${r.stderr.trim().split("\n").at(-1)?.slice(0, 200) || `exit ${r.exitCode}`}`);
  }
  rmSync(old, { force: true });
  log.ok(`signed: ${path.relative(root, sig)}. Publish it next to the SBOM, and your public key where users already trust you`);
  return 0;
}

/** `signers`: lines of "name key-type key", as in ssh-keygen's allowed signers file. Exit code 3 when it does not hold. */
export async function verifySbom(root: string, file: string, signers: string, o: { signature?: string } = {}): Promise<number> {
  const abs = path.resolve(root, file);
  const sig = path.resolve(root, o.signature ?? signatureOf(file));
  const allowed = path.resolve(root, signers);
  for (const f of [abs, sig, allowed]) if (!existsSync(f)) throw new Error(`no such file: ${path.relative(root, f)}`);
  if (!(await which("ssh-keygen"))) throw new Error("ssh-keygen is not installed (it comes with OpenSSH)");
  const text = readFileSync(abs);
  const sbom = readSbom(text.toString("utf8"));
  const who = await run("ssh-keygen", ["-Y", "find-principals", "-f", allowed, "-s", sig], { cwd: root, timeoutMs: 30_000 });
  const name = who.exitCode === 0 ? who.stdout.split("\n")[0]!.trim() : "";
  if (!name) {
    log.error(`not signed by anyone in ${signers}`);
    return 3;
  }
  const r = await run("ssh-keygen", ["-Y", "verify", "-f", allowed, "-I", name, "-n", NAMESPACE, "-s", sig], { cwd: root, timeoutMs: 30_000, input: text.toString("utf8") });
  if (r.exitCode !== 0) {
    log.error(`the signature does not belong to this file: it was changed after ${name} signed it, or the signature was made for something else`);
    return 3;
  }
  log.ok(`signed by ${name}, unchanged since (${sbom.packages.length} packages${sbom.created ? `, SBOM made ${sbom.created.slice(0, 10)}` : ""})`);
  return 0;
}
