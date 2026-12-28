/** JSON with comments and trailing commas, as editors accept it. */
export function jsonc(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    const bare = text.replace(/("(?:[^"\\]|\\.)*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (_m, s) => s ?? "").replace(/("(?:[^"\\]|\\.)*")|,(\s*[}\]])/g, (_m, s, c) => s ?? c);
    try {
      return JSON.parse(bare);
    } catch {
      return null;
    }
  }
}
