/** CWE-77, 78 and 88: a value that reaches a command. */
const COMMAND = /^CWE-(77|78|88)\b/;

/**
 * A fix for command injection often checks the value against a pattern of allowed characters. When
 * that pattern accepts "-V", the program behind it still reads the value as an option. Returns the
 * first such pattern that the patch adds, or null. This is a hint for the fixer: whether the value
 * reaches a program at all, only the code says.
 */
export function acceptsOptions(cwe: string[], diff: string): string | null {
  if (!cwe.some((c) => COMMAND.test(c))) return null;
  const added = diff
    .split("\n")
    .filter((l) => l.startsWith("+") && !l.startsWith("+++"))
    .map((l) => l.slice(1));
  // "--" on its own ends the options; a separate look at the first character does the same.
  if (added.some((l) => /["'`]--["'`]|startsWith\(\s*["'`]-|startswith\(\s*["']-|\[0\]\s*[!=]==?\s*["']-/.test(l))) return null;
  for (const line of added) {
    // A whole-value list of characters: ^[…]+$, also with * or {1,253}.
    for (const m of line.matchAll(/\^(\[(?:\\.|[^\]\\])+\])(?:[+*]|\{\d+,?\d*\})(?:\$|\\[zZ])/g)) {
      try {
        // Only the character class, against one character: nothing here can take long.
        if (new RegExp(`^${m[1]}$`).test("-")) return m[0].slice(0, 120);
      } catch {
        /* another language's syntax */
      }
    }
  }
  return null;
}
