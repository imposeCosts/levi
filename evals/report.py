#!/usr/bin/env python3
"""One HTML page and a PDF of it from the results of evals/all.py. Works on an unfinished run.

Only scores go in: no patches, so that CWE-bench solutions are never republished.
"""
import html
import json
import shutil
import subprocess
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "evals/results"
OUT = RES / "all"
NAMES = {"c": "C", "cpp": "C++", "go": "Go", "java": "Java", "javascript": "JavaScript", "typescript": "TypeScript", "python": "Python", "rust": "Rust"}
esc = lambda s: html.escape(str(s))


def load(p, default):
    try:
        return json.loads(Path(p).read_text())
    except (OSError, ValueError):
        return default


def interval(k, n):
    if not n:
        return 0.0, 100.0
    z2 = 1.96 ** 2
    mid = (k / n + z2 / (2 * n)) / (1 + z2 / n)
    half = 1.96 * ((k / n) * (1 - k / n) / n + z2 / (4 * n * n)) ** 0.5 / (1 + z2 / n)
    return max(0, mid - half) * 100, min(1, mid + half) * 100


def table(head, rows):
    return "<table><thead><tr>" + "".join(f"<th>{esc(h)}</th>" for h in head) + "</tr></thead><tbody>" + "".join(
        "<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table>"


def bar(k, n):
    pct = 100 * k / n if n else 0
    return f'<div class="bar"><i style="width:{pct:.1f}%"></i></div><span>{k}/{n}' + (f" · {pct:.0f}%" if n else "") + "</span>"


def mark(ok):
    return '<b class="ok">✓ yes</b>' if ok else '<b class="no">✗ no</b>'


def money(x):
    return "–" if x is None else f"${x:.2f}"


def by_language(rows):
    g = defaultdict(list)
    for lang, ok in rows:
        g[lang].append(ok)
    return table(["language", "fixed of graded"], [[esc(l), bar(sum(v), len(v))] for l, v in sorted(g.items())])


suites = []  # (name, fixed, graded, total, cost, body)


def add(name, what, fixed, graded, total, cost, body):
    lo, hi = interval(fixed, graded)
    state = "complete" if graded == total else f"<b>unfinished: {graded} of {total}</b>"
    head = f"<h2>{esc(name)}</h2><p>{what}</p>"
    if graded:
        head += f'<p class="score">{fixed}/{graded} <small>({100 * fixed / graded:.1f}%, 95% interval {lo:.0f}–{hi:.0f}%) · {state} · cost as reported {money(cost)}</small></p>'
    else:
        head += f"<p><b>No results yet</b> (0 of {total}).</p>"
        body = ""
    suites.append((name, fixed, graded, total, cost, head + body))


# PatchEval
ptr = OUT / "patcheval.path"
pe = load(ptr.read_text().strip(), {}).get("results", []) if ptr.exists() else []
g = [r for r in pe if r["outcome"] != "error"]
body = by_language([(r["language"], r["outcome"] == "fixed") for r in g])
right = sum(bool(r.get("rightFile")) for r in g)
body += f"<p>Right file found: {right}/{len(g)}. Not graded because of errors: {len(pe) - len(g)}.</p>"
body += table(["case", "language", "fixed", "time", "cost", "note"], [
    [esc(r["cve"]), esc(r["language"]), mark(r["outcome"] == "fixed"), f"{r.get('seconds', '–')} s", money((r.get("usage") or {}).get("cost_usd")), esc(r.get("why", ""))[:120]] for r in g])
add("PatchEval-Verified", "Fix a described vulnerability in a real project (published CVEs; finding the place is part of it).",
    sum(r["outcome"] == "fixed" for r in g), len(g), 230, sum((r.get("usage") or {}).get("cost_usd") or 0 for r in pe), body)

# CWE-bench
tasks = load(OUT / "cwe-tasks.json", [])
rows, cost = [], 0.0
for t in tasks:
    for f in (RES / "cwe-bench" / f"levi-{t}").glob("*/result.json"):
        r = load(f, {})
        rewards = (r.get("verifier_result") or {}).get("rewards")
        timeout = "AgentTimeout" in str((r.get("exception_info") or {}).get("exception_type"))
        if not rewards and not timeout:
            continue
        ok = bool(rewards) and float(rewards.get("reward", next(iter(rewards.values())))) >= 1
        c = (r.get("agent_result") or {}).get("cost_usd")
        cost += c or 0
        lang = NAMES.get(t.split("-")[0], t.split("-")[0])
        rows.append((t, lang, ok, c, "out of time" if timeout else ""))
        break
body = by_language([(r[1], r[2]) for r in rows]) + table(["task", "language", "fixed", "cost", "note"], [[esc(t), esc(l), mark(ok), money(c), esc(n)] for t, l, ok, c, n in rows])
add("CWE-bench v2 (public set)", "Audit a repository, find its one weakness and fix it without breaking normal use.",
    sum(r[2] for r in rows), len(rows), len(tasks) or 100, cost, body)

# levi's own cases
own = list(load(OUT / "own.json", {}).values())
n_own = len([p for p in (ROOT / "evals/cases").iterdir() if p.is_dir()])
body = table(["case", "CVE", "scanner found it", "fixed", "judge", "cost", "time"], [
    [esc(r["id"]), esc(r["cve"]), "yes" if r["detected"]["matched"] else "no (seeded)", mark(r["fixed"]),
     esc(f"{r['judge']['verdict']} {r['judge']['score']}/3" if r.get("judge") else "–"), money((r.get("usage") or {}).get("cost_usd")), f"{r['seconds']} s"] for r in own])
add("levi's own cases", "Real library CVEs chosen by levi's author, graded by an exploit test and a regression test.",
    sum(r["fixed"] for r in own), len(own), n_own, sum((r.get("usage") or {}).get("cost_usd") or 0 for r in own), body)

# supply-chain agents
ag = load(OUT / "agents.json", [])
body = table(["agent", "case", "expected", "got", "levi's rules alone", "right"], [[esc(r["agent"]), esc(r["id"]), esc(r["expected"]), esc(r["got"]), esc(r["without"]), mark(r["ok"])] for r in ag])
add("Supply-chain agents", "Small test sets by levi's author: do the agents find bad packages, tooling and pipelines without false alarms? Right answers, not fixes.",
    sum(r["ok"] for r in ag), len(ag), len(ag) or 29, None, body)

meta = load(OUT / "meta.json", {})
summary = table(["suite", "result", "covered", "cost"], [[esc(n), bar(f, g_), f"{g_}/{t}", money(c)] for n, f, g_, t, c, _ in suites])
done = all(g_ == t for _, _, g_, t, _, _ in suites)
page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>levi benchmark report</title><style>
body{{font:14px/1.45 system-ui,sans-serif;color:#1b1f24;max-width:1000px;margin:32px auto;padding:0 20px}}
h1{{margin-bottom:4px}} h2{{margin-top:34px;border-bottom:2px solid #d8dee4;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%;margin:10px 0}} th,td{{border-bottom:1px solid #e5e9ee;padding:4px 8px;text-align:left;vertical-align:top}}
tr{{break-inside:avoid}} .score{{font-size:28px;font-weight:600;margin:6px 0}} .score small{{font-size:13px;font-weight:400;color:#57606a}}
.bar{{display:inline-block;width:160px;height:9px;background:#e5e9ee;border-radius:5px;margin-right:8px;overflow:hidden}} .bar i{{display:block;height:100%;background:#2f6fbb}}
.ok{{color:#1a7f37}} .no{{color:#b42318}} .note{{background:#fff8e1;border:1px solid #eadb9a;border-radius:6px;padding:8px 14px}}
*{{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
</style></head><body>
<h1>levi benchmark report</h1>
<p>{'All suites finished.' if done else '<b>Interim: the run is not finished.</b>'} Generated {time.strftime('%Y-%m-%d %H:%M')}.
Backend {esc(meta.get('backend', '–'))}, model <code>{esc(meta.get('model', '–'))}</code> (claude-opus-5-6 when checked at the start). levi commit {esc(meta.get('commit', '–'))}{' with uncommitted changes' if meta.get('dirty') else ''}. Started {esc(meta.get('started', '–'))}. One try per case.</p>
{summary}
<div class="note"><b>Before comparing with published numbers</b><ul>
<li>levi runs outside the benchmark containers, so it cannot run the project's tests while fixing. Other agents can.</li>
<li>CWE-bench here is the 100 public tasks with 1 try each; its leaderboard uses 4 tries. It is <b>not</b> CWE-Bench-AA, whose 120 tasks are private.</li>
<li>PatchEval: an extra step locates the place first, because <code>levi fix</code> needs a file. Errors are left out of the percentage.</li>
<li>Published reference points: PatchEval-Verified 63–84% (all 230 cases, other agents and models); CWE-bench v2 pass@1 67.3% for Claude Opus 5.5 (Collinear's announcement).</li>
<li>The CVEs are public, so a model may know the fixes. The DVWA comparison is not part of this run: it needs a local model server.</li>
</ul></div>
{''.join(s[5] for s in suites)}
</body></html>"""
OUT.mkdir(parents=True, exist_ok=True)
(OUT / "report.html").write_text(page)
chrome = shutil.which("google-chrome") or shutil.which("chromium")
if chrome:
    # An argument list, without a shell.
    # nosemgrep: dangerous-subprocess-use-audit
    subprocess.run([chrome, "--headless", "--disable-gpu", "--no-pdf-header-footer", f"--print-to-pdf={OUT / 'report.pdf'}", (OUT / "report.html").as_uri()],
                   check=False, capture_output=True, timeout=120)
print("report:", OUT / "report.html")
