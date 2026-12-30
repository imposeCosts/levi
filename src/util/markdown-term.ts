import { visibleLength } from "./log.js";

/** The bit of Markdown agents use in answers, as wrapped terminal text. */
export function renderMarkdown(text: string, o: { width: number; color: boolean }): string {
  const style = (code: number, off: number, s: string) => (o.color ? `\x1b[${code}m${s}\x1b[${off}m` : s);
  const emphasis = (s: string) =>
    s
      // Keep the address: terminals make it clickable, and a label alone would hide where it goes.
      .replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, (_, label: string, url: string) => `${label} (${style(4, 24, url)})`)
      .replace(/\*\*([^*]+)\*\*/g, (_, b: string) => style(1, 22, b))
      .replace(/(^|[\s(])\*([^*\s](?:[^*]*[^*\s])?)\*(?=$|[\s).,:;!?])/g, (_, lead: string, i: string) => lead + style(3, 23, i));
  const inline = (s: string) =>
    s
      .split(/(`[^`]+`)/)
      .map((part, i) => (i % 2 ? style(36, 39, part.slice(1, -1)) : emphasis(part)))
      .join("");
  const pad = (s: string, n: number) => s + " ".repeat(Math.max(0, n - visibleLength(s)));

  let fenced = false;
  const out: string[] = [];
  let table: string[][] = [];
  const flushTable = () => {
    if (table.length === 0) return;
    const [head = [], ...rows] = table.map((r) => r.map(inline));
    table = [];
    const widths = head.map((h, c) => Math.max(visibleLength(h), ...rows.map((r) => visibleLength(r[c] ?? ""))));
    if (widths.reduce((a, b) => a + b + 2, 0) <= o.width) {
      const row = (r: string[]) =>
        widths
          .map((w, c) => pad(r[c] ?? "", w))
          .join("  ")
          .trimEnd();
      out.push(style(1, 22, row(head)), style(2, 22, widths.map((w) => "─".repeat(w)).join("  ")), ...rows.map(row));
    } else {
      // Too wide for columns: one block of "header: value" lines per row.
      out.push(rows.map((r) => head.map((h, c) => `${style(1, 22, h)}: ${r[c] ?? ""}`).join("\n")).join("\n\n"));
    }
  };
  for (const line of text.split("\n")) {
    if (!fenced && /^\s*\|.*\|\s*$/.test(line)) {
      // The |---|---| line only separates the header.
      if (!/^[\s|:-]+$/.test(line))
        table.push(
          line
            .trim()
            .slice(1, -1)
            .split("|")
            .map((c) => c.trim()),
        );
      continue;
    }
    flushTable();
    if (/^\s*```/.test(line)) {
      fenced = !fenced;
      continue;
    }
    if (fenced) {
      out.push(`${style(2, 22, "  │")} ${line}`);
      continue;
    }
    const heading = /^#{1,6}\s+(.*)/.exec(line);
    if (heading) {
      out.push(style(1, 22, heading[1]!.replace(/\*\*/g, "")));
      continue;
    }
    const [, indent = "", marker = "", body = ""] = /^(\s*)((?:[-*]|\d+\.)\s+)?(.*)$/.exec(line)!;
    const first = indent + marker.replace(/^[-*]/, "•");
    const rest = " ".repeat(first.length);
    let current = first;
    let empty = true;
    for (const word of inline(body).split(/\s+/).filter(Boolean)) {
      if (!empty && visibleLength(current) + 1 + visibleLength(word) > o.width) {
        out.push(current);
        current = rest;
        empty = true;
      }
      current += empty ? word : ` ${word}`;
      empty = false;
    }
    out.push(empty && !marker ? "" : current);
  }
  flushTable();
  return out.join("\n");
}
