import { existsSync, copyFileSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { visibleFiles, walkPlain } from "../util/gitignore.js";

/**
 * The scanners read a PHP file as PHP only, so rules for JavaScript never see the scripts in it.
 * levi gives them each script as a file of its own, in which everything keeps its line and column.
 */
const PHP = /\.(php\d?|phtml)$/i;
const MAX_BYTES = 1_000_000; // the scanners skip larger files, too

/** "a.php" becomes "a.php.0.js", "a.php.1.js", ... */
export const phpFileOf = (file: string) => file.replace(/(\.(?:php\d?|phtml))\.\d+\.js$/i, "$1");

/** Spaces, but the line breaks stay. */
const blank = (s: string) => s.replace(/[^\n]/g, " ");
/** A value that PHP fills in. The rules need not know it, but the script must stay valid. */
const value = (s: string) => (s ? `0${blank(s.slice(1))}` : "");

/** Text that PHP sends to the browser, and where in the file it starts. */
interface Part {
  at: number;
  text: string;
}

/** What is in a double-quoted string or heredoc, with its variables replaced. */
function interpolated(s: string, quoted: boolean): string {
  return s.replace(/\\([\s\S])|\{\$(?:[^{}]|\{[^{}]*\})*\}|\$\{[^}]*\}|\$[a-zA-Z_]\w*(?:->\w+|\[[^\]\n]*\])?/g, (m, escaped?: string) => {
    if (escaped === undefined) return value(m);
    if (escaped === "\\" || escaped === "$" || (quoted && escaped === '"')) return ` ${escaped}`;
    return /[nrtvef]/.test(escaped) ? "  " : m;
  });
}

/** Where the PHP code that starts at `from` ends, and the text in its strings. */
function readCode(src: string, from: number, parts: Part[]): number {
  // Strings joined with "." are one text: '<script>var x = "' . $x . '";</script>'
  let chain: { part: Part; depth: number; end: number; open: boolean } | undefined;
  let depth = 0;
  let i = from;
  /** `open` to `next`: with its quotes. `start`: of the text. */
  const literal = (open: number, start: number, text: string, next: number) => {
    if (chain && depth > chain.depth) return; // an argument within the text: "a" . f("b") . "c"
    const gap = chain ? src.slice(chain.end, open) : "";
    if (chain?.open && depth === chain.depth && /^\s*\.(?:[\s\S]*\.)?\s*$/.test(gap)) {
      const between = src.slice(chain.part.at + chain.part.text.length, start);
      chain.part.text += (/^\W*$/.test(gap) ? blank(between) : value(between)) + text;
      chain.end = next;
      return;
    }
    const part = { at: start, text };
    parts.push(part);
    chain = { part, depth, end: next, open: true };
  };
  while (i < src.length) {
    const c = src[i]!;
    if (src.startsWith("?>", i)) return i + 2;
    if (src.startsWith("/*", i)) {
      const end = src.indexOf("*/", i + 2);
      i = end < 0 ? src.length : end + 2;
    } else if (src.startsWith("//", i) || (c === "#" && src[i + 1] !== "[")) {
      const m = /\n|\?>/g;
      m.lastIndex = i;
      i = m.exec(src)?.index ?? src.length;
    } else if (c === '"' || c === "'" || c === "`") {
      let end = i + 1;
      while (end < src.length && src[end] !== c) end += src[end] === "\\" ? 2 : 1;
      const raw = src.slice(i + 1, end);
      if (c !== "`") literal(i, i + 1, c === '"' ? interpolated(raw, true) : raw.replace(/\\([\\'])/g, " $1"), end + 1);
      i = end + 1;
    } else if (src.startsWith("<<<", i)) {
      const m = /<<<[ \t]*(["']?)(\w+)\1\r?\n/y;
      m.lastIndex = i;
      const open = m.exec(src);
      const close = open && new RegExp(`^[ \\t]*${open[2]}\\b`, "gm");
      if (close) close.lastIndex = m.lastIndex;
      const end = close?.exec(src);
      if (!open || !end) {
        i += 3;
        continue;
      }
      const start = i + open[0].length;
      const raw = src.slice(start, end.index);
      literal(i, start, open[1] === "'" ? raw : interpolated(raw, false), end.index + end[0].length);
      i = end.index + end[0].length;
    } else {
      if (/[([{]/.test(c)) depth++;
      if (/[)\]}]/.test(c)) depth--;
      if (chain && (depth < chain.depth || (depth === chain.depth && /[;,=?:]/.test(c)))) chain.open = false;
      i++;
    }
  }
  return i;
}

/** The scripts in a PHP file, each with blanks for what is before it. */
export function phpScripts(src: string): string[] {
  const parts: Part[] = [];
  // Outside <?php the file is HTML, and one text with blanks for the code in it.
  let html = "";
  let i = 0;
  while (i < src.length) {
    const open = /<\?(?:php\b|=)/gi;
    open.lastIndex = i;
    const m = open.exec(src);
    html += src.slice(i, m ? m.index : src.length);
    if (!m) break;
    const end = readCode(src, open.lastIndex, parts);
    const code = src.slice(m.index, end);
    html += /^<\?(=|php\s+(echo|print)\b)/i.test(code) ? value(code) : blank(code);
    i = end;
  }
  parts.unshift({ at: 0, text: html });
  const scripts: Array<{ at: number; text: string }> = [];
  for (const { at, text } of parts)
    for (const m of text.matchAll(/(<script\b([^>]*)>)([\s\S]*?)<\/script\s*>/gi)) {
      const type = /\btype\s*=\s*["']?([^\s"'>]*)/i.exec(m[2]!)?.[1];
      if (/\bsrc\s*=/i.test(m[2]!) || (type && !/^(module|(text|application)\/(x-)?(java|ecma)script)$/i.test(type)) || !m[3]!.trim()) continue;
      scripts.push({ at: at + m.index + m[1]!.length, text: m[3]! });
    }
  return scripts.sort((a, b) => a.at - b.at).map((s) => blank(src.slice(0, s.at)) + s.text);
}

/** Write the scripts of the project's PHP files, or of those in `only`, below `dest`. Returns how many. */
export function writePhpScripts(root: string, dest: string, exclude: string[], only?: string[]): number {
  let n = 0;
  for (const rel of only ?? visibleFiles(root) ?? walkPlain(root)) {
    if (!PHP.test(rel) || rel.split("/").some((d) => exclude.includes(d))) continue;
    const file = path.join(root, rel);
    const st = lstatSync(file, { throwIfNoEntry: false });
    if (!st?.isFile() || st.size > MAX_BYTES) continue;
    const src = readFileSync(file, "utf8");
    if (!/<script\b/i.test(src)) continue;
    for (const [i, text] of phpScripts(src).entries()) {
      const to = path.join(dest, `${rel}.${i}.js`);
      mkdirSync(path.dirname(to), { recursive: true });
      writeFileSync(to, text);
      n++;
    }
  }
  // What the project hides from the scanners stays hidden.
  const ignore = path.join(root, ".semgrepignore");
  if (n && existsSync(ignore)) copyFileSync(ignore, path.join(dest, ".semgrepignore"));
  return n;
}
