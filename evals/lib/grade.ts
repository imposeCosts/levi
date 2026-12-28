/**
 * Comparing a patch with the upstream fix by location: which lines of the
 * vulnerable files each one changes (in the vulnerable file's own line
 * numbers, so both are comparable).
 */
export interface Hunk {
  file: string;
  /** Old-side line numbers removed or changed; for a pure insertion, the line it follows. */
  lines: number[];
}

export function parseHunks(diff: string): Hunk[] {
  const hunks: Hunk[] = [];
  let file = "";
  let cur: Hunk | null = null;
  let old = 0;
  for (const line of diff.split("\n")) {
    if (line.startsWith("diff --git ")) {
      file = /^diff --git a\/(\S+) b\//.exec(line)?.[1] ?? "";
      cur = null;
      continue;
    }
    const h = /^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@/.exec(line);
    if (h) {
      cur = { file, lines: [] };
      hunks.push(cur);
      old = Number(h[1]);
      continue;
    }
    if (!cur || line.startsWith("---") || line.startsWith("+++") || line.startsWith("\\")) continue;
    if (line.startsWith("-")) {
      cur.lines.push(old);
      old++;
    } else if (line.startsWith("+")) {
      // An insertion sits between old-1 and old; count it at both so nearby edits match.
      if (!cur.lines.includes(old - 1)) cur.lines.push(old - 1, old);
    } else {
      old++;
    }
  }
  // A context-only hunk cannot happen in git output, but keep the type honest.
  return hunks.filter((x) => x.lines.length);
}

export interface Location {
  /** Upstream files the patch also changes / all upstream files. */
  files: { hit: number; of: number };
  /** Upstream hunks with a patch change within `slack` lines / all upstream hunks. */
  hunks: { hit: number; of: number };
  /** Lines changed (+ and -), patch vs upstream. */
  size: { patch: number; upstream: number };
  /** Files the patch changes that upstream did not. */
  extraFiles: string[];
}

export function compareLocation(upstream: string, patch: string, slack = 5): Location {
  const up = parseHunks(upstream);
  const mine = parseHunks(patch);
  const upFiles = [...new Set(up.map((h) => h.file))];
  const myFiles = [...new Set(mine.map((h) => h.file))];
  const near = (h: Hunk) => mine.some((m) => m.file === h.file && m.lines.some((l) => h.lines.some((u) => Math.abs(l - u) <= slack)));
  return {
    files: { hit: upFiles.filter((f) => myFiles.includes(f)).length, of: upFiles.length },
    hunks: { hit: up.filter(near).length, of: up.length },
    size: { patch: changedLines(patch), upstream: changedLines(upstream) },
    extraFiles: myFiles.filter((f) => !upFiles.includes(f)),
  };
}

export const changedLines = (diff: string) => diff.split("\n").filter((l) => /^[+-](?![+-]{2} )/.test(l)).length;

/** Is a reported finding at one of the places the upstream fix changed? */
export function findingMatches(upstream: string, file: string | undefined, line: number | undefined, slack = 10): boolean {
  if (!file || !line) return false;
  return parseHunks(upstream).some((h) => h.file === file && h.lines.some((u) => Math.abs(u - line) <= slack));
}
