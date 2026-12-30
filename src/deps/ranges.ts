/**
 * Version ranges, as advisories and manifests write them: ">=1.2 <2", ">= 1.2, < 2", "^1.2", "~1.2",
 * "~=1.2", "1.2.x", "1.0 - 2.0", "[1.0,2.0)" and "a || b". One comparison for all ecosystems:
 * numbers first, and pre-releases before the release they lead to.
 */
export interface Range {
  text: string;
  /** Any of these; each is a list of conditions that must all hold. */
  any: Array<Array<{ op: "<" | "<=" | ">" | ">=" | "=" | "!="; v: Version }>>;
}
type Version = { nums: number[]; tail: Array<number | string> };

const PRE: Record<string, number> = {
  dev: -6,
  snapshot: -5,
  alpha: -4,
  a: -4,
  beta: -3,
  b: -3,
  milestone: -2,
  m: -2,
  c: -1,
  rc: -1,
  cr: -1,
  pre: -1,
  preview: -1,
  canary: -4,
  next: -2,
  nightly: -5,
  insiders: -5,
};
/** Words that mean "the release itself" or something after it. */
const POST: Record<string, number> = { final: 0, ga: 0, release: 0, post: 1, p: 1, sp: 1, r: 1, patch: 1 };

/** Null when it is not a version that can be ordered: a commit, a branch, "unknown". */
export function parseVersion(text: string): Version | null {
  // Build metadata ("+incompatible", "+local.1") says nothing about the order.
  const t = text
    .trim()
    .toLowerCase()
    .replace(/^[v=]+/, "")
    .replace(/\+.*$/, "");
  const epoch = /^(\d+)!(.+)$/.exec(t);
  const m = /^(\d+(?:\.\d+)*)(.*)$/.exec(epoch ? epoch[2]! : t);
  if (!m || /[^\w.\-~]/.test(m[2]!) || (/^[0-9a-f]{12,}$/.test(t) && !/\./.test(t))) return null;
  const nums = m[1]!.split(".").map(Number);
  if (nums.some((n) => !Number.isSafeInteger(n))) return null;
  return { nums: [epoch ? Number(epoch[1]) : 0, ...nums], tail: (m[2]!.match(/\d+|[a-z]+/g) ?? []).map((x) => (/^\d/.test(x) ? Number(x) : x)) };
}

/** Where a tail stands against no tail: below 0 is a pre-release. */
function rank(tail: Version["tail"], semver: boolean): number {
  const w = tail[0];
  if (w === undefined) return 0;
  // "1.0.0-1" comes before 1.0.0 in semver, and is a later build of it elsewhere.
  if (typeof w === "number") return semver ? -7 : 1;
  // An unknown word: "1.0.0-foo" is a pre-release in semver.
  return PRE[w] ?? POST[w] ?? -1;
}

function compare(a: Version, b: Version, semver: boolean): number {
  for (let i = 0; i < Math.max(a.nums.length, b.nums.length); i++) {
    const d = (a.nums[i] ?? 0) - (b.nums[i] ?? 0);
    if (d) return d;
  }
  const r = rank(a.tail, semver) - rank(b.tail, semver);
  if (r) return r;
  for (let i = 0; i < Math.max(a.tail.length, b.tail.length); i++) {
    const [x, y] = [a.tail[i], b.tail[i]];
    if (x === y || (i === 0 && typeof x === "string" && typeof y === "string" && x in PRE && y in PRE)) continue;
    if (x === undefined) return -1;
    if (y === undefined) return 1;
    if (typeof x === "number" && typeof y === "number") return x - y;
    if (typeof x !== typeof y) return typeof x === "number" ? -1 : 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

const v = (text: string): Version => {
  const p = parseVersion(text);
  if (!p) throw new Error(`"${text}" is not a version`);
  return p;
};
/** The first version after every "prefix.*": 1.2 → 1.3, before its pre-releases. */
const after = (nums: number[], i: number): Version => ({ nums: nums.slice(0, i + 1).map((n, k) => (k === i ? n + 1 : n)), tail: ["dev", -1] });

function one(text: string): Range["any"][number] {
  const m = /^(\^|~=|~>|~|===?|=|!=|<=|>=|<|>)?\s*(.+)$/.exec(text)!;
  const [op, rest] = [m[1] ?? "", m[2]!];
  if (/^[*x]$/i.test(rest)) return [];
  const wild = /^v?(\d+(?:\.\d+)*)\.[*x](?:\.[*x])*$/i.exec(rest);
  if (wild) {
    const lo = v(wild[1]!);
    if (op && !/^(=|==|~|\^)$/.test(op)) throw new Error(`"${text}": a wildcard only goes with =`);
    const at =
      op === "^"
        ? Math.max(
            1,
            lo.nums.findIndex((n, i) => i > 0 && n > 0),
          )
        : lo.nums.length - 1;
    return [
      { op: ">=", v: lo },
      { op: "<", v: after(lo.nums, at) },
    ];
  }
  const ver = v(rest);
  const last = ver.nums.length - 1; // nums[0] is the epoch
  switch (op) {
    case "^": {
      const nz = ver.nums.findIndex((n, i) => i > 0 && n > 0);
      return [
        { op: ">=", v: ver },
        { op: "<", v: after(ver.nums, nz < 0 ? last : nz) },
      ];
    }
    case "~":
      return [
        { op: ">=", v: ver },
        { op: "<", v: after(ver.nums, Math.min(2, last)) },
      ];
    case "~=":
    case "~>": // the last number given may grow
      return [
        { op: ">=", v: ver },
        { op: "<", v: after(ver.nums, Math.max(1, last - 1)) },
      ];
    case "":
    case "=":
    case "==":
    case "===":
      return [{ op: "=", v: ver }];
    default:
      return [{ op: op as "<", v: ver }];
  }
}

export const isRange = (s: string) => /[<>^~*|![(,]|^\d+(\.\d+)*\.x\b|\s-\s/i.test(s.trim());

/** Throws when it cannot be read: a search must not take that as "no match". */
export function parseRange(text: string): Range {
  const any: Range["any"] = [];
  // Maven's intervals contain the comma that separates them: "[1.0,2.0),[3.0,)".
  const intervals = text.trim().match(/[[(][^\])]*[\])]/g);
  if (intervals && text.replace(/[[(][^\])]*[\])]/g, "").replace(/[\s,]/g, "") === "") {
    for (const i of intervals) {
      const [lo, hi, ...more] = i
        .slice(1, -1)
        .split(",")
        .map((x) => x.trim());
      if (more.length || (!lo && !hi)) throw new Error(`cannot read the range "${text}"`);
      if (hi === undefined) any.push([{ op: "=", v: v(lo!) }]);
      else any.push([...(lo ? [{ op: i.startsWith("[") ? (">=" as const) : (">" as const), v: v(lo) }] : []), ...(hi ? [{ op: i.endsWith("]") ? ("<=" as const) : ("<" as const), v: v(hi) }] : [])]);
    }
    return { text, any };
  }
  for (const alt of text.split("||")) {
    const hyphen = /^\s*(\S+)\s+-\s+(\S+)\s*$/.exec(alt);
    if (hyphen) {
      any.push([
        { op: ">=", v: v(hyphen[1]!) },
        { op: "<=", v: v(hyphen[2]!) },
      ]);
      continue;
    }
    const parts = alt
      .replace(/([<>=!~^])\s+/g, "$1")
      .split(/[\s,]+/)
      .filter(Boolean);
    if (!parts.length) throw new Error(`cannot read the range "${text}"`);
    any.push(parts.flatMap(one));
  }
  return { text, any };
}

const SEMVER = new Set(["npm", "cargo", "golang", "hex", "pub", "swift"]);
const OS = new Set(["deb", "rpm", "apk"]);

/** `type` is the purl type. Null when this version cannot be ordered, so neither "yes" nor "no" would be true. */
export function satisfies(type: string, version: string, range: Range): boolean | null {
  // Distributions order "+", "~" and epochs in their own way ("5.6.1+really5.4.5" is 5.4.5).
  if (OS.has(type) && /[+~:]/.test(version)) return null;
  const have = parseVersion(version);
  if (!have) return null;
  return range.any.some((all) =>
    all.every((c) => {
      const d = compare(have, c.v, SEMVER.has(type));
      return c.op === "<" ? d < 0 : c.op === "<=" ? d <= 0 : c.op === ">" ? d > 0 : c.op === ">=" ? d >= 0 : c.op === "=" ? d === 0 : d !== 0;
    }),
  );
}
