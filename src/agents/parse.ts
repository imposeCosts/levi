/** Contents of the last <tag>...</tag> in text, trimmed. Tolerates HTML-escaped brackets. */
export function tag(text: string, name: string): string | undefined {
  const t = text.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  const re = new RegExp(`<${name}>([\\s\\S]*?)</${name}>`, "g");
  let last: string | undefined;
  for (const m of t.matchAll(re)) last = m[1];
  return last?.trim();
}

/** Value of a trailing "KEY: value" line (last occurrence). */
export function field(text: string, key: string): string | undefined {
  const re = new RegExp(`^\\s*\\**${key}\\**\\s*:\\s*(.+)$`, "gim");
  let last: string | undefined;
  for (const m of text.matchAll(re)) last = m[1];
  return last?.trim().replace(/\*+$/, "").trim();
}

/** The last ```json block, else the last balanced {...} object in the text. */
export function extractJson(text: string): unknown {
  const blocks = [...text.matchAll(/```(?:json)?\s*\n([\s\S]*?)```/g)].map((m) => m[1]!);
  for (const b of blocks.reverse()) {
    try {
      return JSON.parse(b);
    } catch {
      /* try next */
    }
  }
  // Fall back: scan for balanced braces from each '{', last parseable wins.
  let found: unknown;
  for (let i = text.indexOf("{"); i >= 0; i = text.indexOf("{", i + 1)) {
    let depth = 0;
    let inStr = false;
    for (let j = i; j < text.length; j++) {
      const ch = text[j];
      if (inStr) {
        if (ch === "\\") j++;
        else if (ch === '"') inStr = false;
      } else if (ch === '"') inStr = true;
      else if (ch === "{") depth++;
      else if (ch === "}" && --depth === 0) {
        try {
          found = JSON.parse(text.slice(i, j + 1));
          i = j;
        } catch {
          /* not JSON */
        }
        break;
      }
    }
  }
  if (found === undefined) throw new Error("no JSON object found in agent output");
  return found;
}

/** The last ```json block, else the last balanced {...} object, as one candidate string. */
function candidate(text: string): string | undefined {
  for (const m of [...text.matchAll(/```(?:json)?\s*\n([\s\S]*?)```/g)].reverse()) return m[1]!.trim();
  for (let i = text.indexOf("{"); i >= 0; i = text.indexOf("{", i + 1)) {
    let depth = 0;
    let inStr = false;
    for (let j = i; j < text.length; j++) {
      const ch = text[j];
      if (inStr) {
        if (ch === "\\") j++;
        else if (ch === '"') inStr = false;
      } else if (ch === '"') inStr = true;
      else if (ch === "{") depth++;
      else if (ch === "}" && --depth === 0) return text.slice(i, j + 1);
    }
  }
  return undefined;
}

/**
 * Keep the objects of one array of an answer that JSON rejected. Splitting on the boundary between
 * two objects (`}` `,` `{`) is safe even inside a string the model left unescaped, because a quote
 * cannot make that exact pattern appear by accident. Each piece is wrapped back into `{...}` and
 * parsed on its own; the pieces that do not parse are the ones the bad quote broke, and are dropped.
 */
function rescueArray(text: string, key: string): unknown[] {
  const m = new RegExp(`"${key}"\\s*:\\s*\\[`).exec(text);
  if (!m) return [];
  const parts = text.slice(m.index + m[0].length).split(/\}\s*,\s*\{/);
  const kept: unknown[] = [];
  for (let i = 0; i < parts.length; i++) {
    let p = parts[i]!.trim();
    if (i === 0) p = p.replace(/^\s*\[/, ""); // the opening bracket of the array
    if (i === parts.length - 1) p = p.replace(/\][\s\S]*$/, "").trim(); // the closing bracket and what follows
    if (!p) continue;
    if (!p.startsWith("{")) p = `{${p}`;
    if (!p.endsWith("}")) p = `${p}}`;
    try {
      kept.push(JSON.parse(p));
    } catch {
      /* this object holds the unescaped quote: it is lost, the rest are kept */
    }
  }
  return kept;
}

export interface Repair {
  value: unknown;
  /** True when the answer did not parse as a whole and had to be taken apart. */
  partial: boolean;
  /** How many objects of a `findings`-like array were kept when the whole answer broke. */
  kept: number;
  /** The part of the answer that did not parse, for a retry prompt. Empty when nothing broke. */
  tail: string;
}

/**
 * extractJson that does not throw away a whole answer over one bad quote. Models sometimes copy a
 * line of code — a PHP line with its own quotes — into a JSON string without escaping them, and the
 * answer stops being valid JSON. Rather than lose the entire batch, this keeps every object that
 * does parse (see rescueArray) and reports `partial`, so the caller can log a real error and ask
 * the model to send the rest again. Throws only when nothing in the answer parses at all.
 */
export function extractJsonRepair(text: string): Repair {
  const cand = candidate(text);
  if (cand !== undefined) {
    try {
      return { value: JSON.parse(cand), partial: false, kept: 0, tail: "" };
    } catch {
      /* fall through to rescue */
    }
  }
  // The answer is broken. Rescue the objects of whichever array of objects it holds.
  for (const key of ["findings", "results", "items", "claims"]) {
    const kept = cand === undefined ? [] : rescueArray(cand, key);
    if (kept.length) {
      // Rebuild an answer that holds at least the `read` list and the objects that survived.
      const read = /"read"\s*:\s*(\[[^\]]*\])/.exec(cand ?? "")?.[1];
      const value = { ...(read ? { read: JSON.parse(read) } : {}), [key]: kept };
      // The tail is everything from the first object that did not survive: enough to show the model
      // what it still has to send, without repeating the whole answer.
      const from = cand === undefined ? "" : cand.slice(cand.indexOf(`"${key}"`));
      return { value, partial: true, kept: kept.length, tail: from };
    }
  }
  throw new Error("no JSON object found in agent output");
}
