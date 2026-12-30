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

export interface ListAnswer {
  /** The last complete answer: an object with the list. Undefined when there is none, or a broken one. */
  value?: Record<string, unknown>;
  /** The entries of the list that could be read. */
  items: unknown[];
  /** The answer has the list, but is not valid JSON: entries may be missing from `items`. */
  broken: boolean;
}

/**
 * An answer of the form {"<key>": [...]}. Models copy lines of code into it and sometimes forget to
 * escape the quotes, which breaks the JSON around them. The entries that are still valid are kept,
 * and `broken` says that others may be lost, so that the caller can ask again.
 */
export function extractList(text: string, key: string): ListAnswer {
  const isAnswer = (v: Record<string, unknown>) => Array.isArray(v[key]);
  const objects: Array<Record<string, unknown>> = [];
  let rest = ""; // the text outside the complete answers
  let from = 0;
  for (let i = text.indexOf("{"); i >= 0; i = text.indexOf("{", i + 1)) {
    const end = objectEnd(text, i);
    if (end < 0) continue;
    try {
      const v = JSON.parse(text.slice(i, end)) as Record<string, unknown>;
      objects.push(v);
      if (isAnswer(v)) {
        rest += `${text.slice(from, i)}\n`;
        from = end;
      }
      i = end - 1;
    } catch {
      /* not JSON: an object inside it may be */
    }
  }
  rest += text.slice(from);
  // A list outside every complete answer is a broken one. A complete object next to it does not make up
  // for it: that can be code which the broken answer quotes.
  const broken = new RegExp(`"${key}"\\s*:\\s*\\[`).test(rest);
  const value = broken ? undefined : objects.findLast(isAnswer);
  return { value, broken, items: value ? (value[key] as unknown[]) : broken ? objects.filter((o) => !isAnswer(o)) : [] };
}

/** Where the object that starts at `start` ends, or -1. */
function objectEnd(text: string, start: number): number {
  let depth = 0;
  let inStr = false;
  for (let j = start; j < text.length; j++) {
    const ch = text[j];
    if (inStr) {
      if (ch === "\\") j++;
      else if (ch === '"') inStr = false;
    } else if (ch === '"') inStr = true;
    else if (ch === "{") depth++;
    else if (ch === "}" && --depth === 0) return j + 1;
  }
  return -1;
}
