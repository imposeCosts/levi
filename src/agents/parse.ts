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
