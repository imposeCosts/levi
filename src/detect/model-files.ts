import { closeSync, constants, fstatSync, openSync, readFileSync, readSync } from "node:fs";
import path from "node:path";
import type { Finding, Severity } from "../config/schema.js";
import { fingerprint } from "../scanners/normalize.js";
import { visibleFiles } from "../util/gitignore.js";
import { IGNORED_DIRS } from "../util/paths.js";

/**
 * AI model files that can run code when they are loaded. Python's pickle, which many model formats are
 * made of, calls whatever functions the file names. This reads the files as bytes and never loads one.
 * No finding means that nothing known was seen, not that a file is safe.
 */
const TOOL = "levi-models";
const RULES = {
  "model.runs-code": { severity: "high", cwe: "CWE-502", title: "Model file that runs a system command or other code when loaded" },
  "model.unsafe-format": { severity: "medium", cwe: "CWE-502", title: "Model file in a format that can run code when loaded" },
  "model.unsafe-load": { severity: "medium", cwe: "CWE-502", title: "Loads a model in a way that lets it run code" },
} as const satisfies Record<string, { severity: Severity; cwe: string; title: string }>;

const MODEL = /\.(pkl|pickle|joblib|dill|pt|pth|ckpt|bin|h5|hdf5|keras|npy|npz|mar)$/i;
/** Formats that are pickle by definition; .bin and .pth are other things, too. */
const ALWAYS_PICKLE = /\.(pkl|pickle|joblib|dill|pt|ckpt)$/i;
/** Read from the front, and as much from the end. */
const PART = 32 * 1024 * 1024;

/** Modules no model needs, and that run programs, open files or load more code. */
const MODULES = "os|posix|nt|subprocess|sys|socket|shutil|runpy|importlib|pty|commands|webbrowser|ctypes|code|codeop|asyncio|multiprocessing|pip|requests|urllib|http|builtins|__builtin__";
const HARMLESS = /^(?:set|frozenset|dict|list|tuple|int|float|bool|str|bytes|bytearray|complex|slice|range|object)$/;
/** Old pickles name a function as "cmodule\nname\n", newer ones as two short strings. */
const OLD_CALL = new RegExp(`c((?:${MODULES})(?:\\.\\w+)*)\\n([\\w.]{1,80})\\n`, "g");
const NEW_CALL = new RegExp(`\\x8c[\\s\\S]((?:${MODULES})(?:\\.\\w+)*)(?:\\x94|h[\\s\\S]|q[\\s\\S])?\\x8c[\\s\\S]([A-Za-z_][\\w.]{0,80})(?=[\\x94\\x93hq])`, "g");

export function pickleCalls(bytes: Buffer): string[] {
  const text = bytes.toString("latin1");
  const out = new Set<string>();
  for (const re of [OLD_CALL, NEW_CALL]) for (const m of text.matchAll(re)) if (!(/^(?:builtins|__builtin__)$/.test(m[1]!) && HARMLESS.test(m[2]!))) out.add(`${m[1]}.${m[2]}`);
  return [...out];
}

const isPickle = (b: Buffer) => b[0] === 0x80 && b[1]! >= 2 && b[1]! <= 5;
const isZip = (b: Buffer) => b.toString("latin1", 0, 4) === "PK\x03\x04";
const isHdf5 = (b: Buffer) => b.toString("latin1", 1, 4) === "HDF" && b[0] === 0x89;

/** The first and last part of a file. Null: not a plain file. */
function parts(abs: string): Buffer | null {
  let fd: number;
  try {
    // A link can point outside the project: never follow it.
    fd = openSync(abs, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch {
    return null;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return null;
    const head = Buffer.alloc(Math.min(st.size, PART));
    const a = head.subarray(0, readSync(fd, head, 0, head.length, 0));
    if (st.size <= PART) return a;
    const tail = Buffer.alloc(Math.min(st.size - PART, PART));
    return Buffer.concat([a, tail.subarray(0, readSync(fd, tail, 0, tail.length, st.size - tail.length))]);
  } finally {
    closeSync(fd);
  }
}

function mk(ruleId: keyof typeof RULES, file: string, line: number, anchor: string, message: string): Finding {
  const r = RULES[ruleId];
  return {
    fingerprint: fingerprint({ tool: TOOL, ruleId, file, snippet: anchor }),
    tool: TOOL,
    ruleId,
    category: ruleId,
    title: r.title,
    message,
    severity: r.severity,
    scannerSeverity: r.severity,
    file,
    line,
    fixedVersions: [],
    cwe: [r.cwe],
    owaspTop10: ["A08"],
    asvs: ["V15"],
    absorbed: [],
  };
}

const SAFER = "Use the safetensors format where you can, take models only from sources you trust, and pin them to a commit.";
const LOADS: Array<[RegExp, string]> = [
  [/\btrust_remote_code\s*=\s*True\b/, "trust_remote_code=True downloads Python code with the model and runs it. Leave it out, or pin the model to a commit whose code you have read (revision=…)."],
  [/\bweights_only\s*=\s*False\b/, "weights_only=False lets torch.load run code from the file. Leave it out: since PyTorch 2.6 the safe way is the default."],
];

export function scanModelFiles(root: string): Finding[] {
  const out = new Map<string, Finding>();
  const add = (f: Finding) => void out.set(f.fingerprint, f);
  for (const file of visibleFiles(root) ?? []) {
    if (file.split("/").some((d) => IGNORED_DIRS.has(d))) continue;
    if (MODEL.test(file)) {
      const b = parts(path.join(root, file));
      if (!b?.length) continue;
      const kind = isPickle(b) ? "pickle" : isZip(b) ? "zip" : isHdf5(b) ? "hdf5" : "";
      const text = b.toString("latin1");
      const pickled = kind === "pickle" || (kind === "zip" && /\.pkl/.test(text)) || (ALWAYS_PICKLE.test(file) && kind !== "hdf5");
      const calls = pickled || kind === "zip" ? pickleCalls(b) : [];
      // Keras keeps Python code of Lambda layers in the file; NumPy pickles arrays of objects.
      if (/"class_name":\s*"Lambda"/.test(text) && kind) calls.push("a Keras Lambda layer");
      if (calls.length)
        add(
          mk(
            "model.runs-code",
            file,
            1,
            calls.sort().join(),
            `Loading it calls ${calls.slice(0, 5).join(", ")}. Do not load it. Find out where it came from, and treat a computer that has loaded it as read by an attacker.`,
          ),
        );
      else if (pickled)
        add(
          mk(
            "model.unsafe-format",
            file,
            1,
            "pickle",
            `${text.startsWith("version https://git-lfs") ? "Its content is in Git LFS and not here, so it was not looked at. " : ""}It is made of Python's pickle, which can run code when it is loaded. ${SAFER}`,
          ),
        );
      else if (/\.np[yz]$/i.test(file) && /'descr':\s*'\|O/.test(text))
        add(mk("model.unsafe-format", file, 1, "npy", `It holds Python objects, which NumPy stores as pickle: loading it needs allow_pickle=True, and that can run code. ${SAFER}`));
      continue;
    }
    if (!/\.(py|ipynb)$/.test(file) || /(^|\/)(tests?|fixtures?|examples?|docs?)\//.test(file)) continue;
    const src = sourceOf(path.join(root, file));
    if (!src || !LOADS.some(([re]) => re.test(src))) continue;
    src.split("\n").forEach((l, i) => {
      if (/^\s*#/.test(l)) return;
      for (const [re, message] of LOADS) if (re.test(l)) add(mk("model.unsafe-load", file, i + 1, l.trim(), message));
    });
  }
  return [...out.values()];
}

function sourceOf(abs: string): string | null {
  try {
    const fd = openSync(abs, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      return fstatSync(fd).isFile() && fstatSync(fd).size <= 1024 * 1024 ? readFileSync(fd, "utf8") : null;
    } finally {
      closeSync(fd);
    }
  } catch {
    return null;
  }
}
