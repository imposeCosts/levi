/** JSON with comments and trailing commas, as editors accept it. undefined when there is nothing but comments; throws when it is not JSON. */
export function parseJsonc(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    const bare = text.replace(/("(?:[^"\\]|\\.)*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (_m, s) => s ?? "").replace(/("(?:[^"\\]|\\.)*")|,(\s*[}\]])/g, (_m, s, c) => s ?? c);
    return bare.trim() ? JSON.parse(bare) : undefined;
  }
}

/** The same, with null for what cannot be read. */
export function jsonc(text: string): unknown {
  try {
    return parseJsonc(text) ?? null;
  } catch {
    return null;
  }
}
