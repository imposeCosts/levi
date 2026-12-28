import type { DepPolicy } from "../config/schema.js";

type Rules = DepPolicy["licenses"];

const hit = (list: string[], id: string) => list.some((x) => (x.endsWith("*") ? id.toLowerCase().startsWith(x.slice(0, -1).toLowerCase()) : x.toLowerCase() === id.toLowerCase()));

/**
 * Is a package under this SPDX expression allowed? "A OR B" needs one allowed side, "A AND B" both.
 * null: cannot tell (no licence given, or not an SPDX expression).
 */
export function licenseAllowed(expression: string | undefined, rules: Rules): boolean | null {
  const tokens = expression?.match(/\(|\)|[^\s()]+/g) ?? [];
  let i = 0;
  const one = (id: string): boolean | null => {
    if (/^(non-standard|unknown|noassertion|none|see|unlicensed)$/i.test(id)) return hit(rules.deny, id) ? false : null;
    if (hit(rules.deny, id)) return false;
    return rules.allow.length ? hit(rules.allow, id) : true;
  };
  const atom = (): boolean | null => {
    const t = tokens[i++];
    if (t === "(") {
      const v = or();
      if (tokens[i++] !== ")") throw new Error("unbalanced");
      return v;
    }
    if (!t || t === ")" || /^(and|or|with)$/i.test(t)) throw new Error("not an expression");
    if (/^with$/i.test(tokens[i] ?? "")) i += 2; // an exception only adds permissions
    return one(t);
  };
  // "no" decides an AND, "yes" decides an OR; otherwise not knowing one side means not knowing.
  const and = (): boolean | null => {
    let v = atom();
    while (/^and$/i.test(tokens[i] ?? "")) {
      i++;
      const w = atom();
      v = v === false || w === false ? false : v === null || w === null ? null : true;
    }
    return v;
  };
  function or(): boolean | null {
    let v = and();
    while (/^(or|\/)$/i.test(tokens[i] ?? "")) {
      i++;
      const w = and();
      v = v === true || w === true ? true : v === null || w === null ? null : false;
    }
    return v;
  }
  try {
    const v = or();
    return i === tokens.length ? v : null;
  } catch {
    return null;
  }
}

export const hasLicenseRules = (r: Rules) => r.allow.length + r.deny.length > 0;
