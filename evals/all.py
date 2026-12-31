#!/usr/bin/env python3
"""Runs every eval of levi, one suite after another, and resumes after usage limits.

    python3 evals/all.py            # safe to stop and start again: finished work is kept

State and logs: evals/results/all/. MODEL and BACKEND choose the agent.
"""
import concurrent.futures as cf
import glob
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "evals/results"
OUT = RES / "all"
BACKEND = os.environ.get("BACKEND", "claude-code")
MODEL = os.environ.get("MODEL", "opus")
ENV = {**os.environ, "TMPDIR": "/var/tmp", "BACKEND": BACKEND, "MODEL": MODEL}
WAIT = 30 * 60          # after a usage limit
MAX_STALE = 24          # rounds without progress before a suite is given up (12 hours of waiting)
MIN_FREE_GB = 20
LIMIT_WORDS = ("limit", "usage", "credit", "429", "overloaded", "log in", "login", "could not work")


def say(msg):
    line = f"{time.strftime('%F %T')} {msg}"
    print(line, flush=True)
    with open(OUT / "progress.log", "a") as f:
        f.write(line + "\n")


def run(cmd, log, timeout=None):
    with open(OUT / log, "ab") as f:
        try:
            # An argument list from this file, without a shell.
            # nosemgrep: dangerous-subprocess-use-audit
            return subprocess.run(cmd, cwd=ROOT, env=ENV, stdout=f, stderr=f, timeout=timeout).returncode
        except subprocess.TimeoutExpired:
            return -1


def report():
    run(["python3", "evals/report.py"], "report.log", 300)


def disk_ok():
    free = shutil.disk_usage("/var/lib/docker").free / 1e9
    if free < MIN_FREE_GB:
        say(f"STOPPED: only {free:.0f} GB free")
    return free >= MIN_FREE_GB


def rounds(name, attempt):
    """attempt() -> (done, left). Repeats until nothing is left, waiting when a round gets nowhere."""
    stale, last = 0, -1
    while disk_ok():
        done, left = attempt()
        report()
        say(f"{name}: {done} done, {left} left")
        if not left:
            return
        stale = stale + 1 if done <= last else 0
        last = max(last, done)
        if stale >= MAX_STALE:
            say(f"{name}: given up, {left} never finished")
            return
        say(f"{name}: waiting {WAIT // 60} min before trying the rest (see the logs for why)")
        time.sleep(WAIT)


def newest(pattern, after):
    files = [f for f in glob.glob(str(RES / pattern)) if os.path.getmtime(f) >= after]
    return max(files, key=os.path.getmtime) if files else None


# ---- levi's own cases -------------------------------------------------------
def own():
    keep = OUT / "own.json"
    done = json.loads(keep.read_text()) if keep.exists() else {}
    ids = sorted(p.name for p in (ROOT / "evals/cases").iterdir() if p.is_dir())

    def attempt():
        todo = [i for i in ids if i not in done]
        if todo:
            t0 = time.time()
            run(["node", "evals/run.ts", *todo, "-b", BACKEND, "-m", MODEL], "own.log")
            f = newest("20*.json", t0)
            for r in json.loads(Path(f).read_text()) if f else []:
                why = f"{r.get('error', '')} {r['patch'].get('reason', '')}".lower()
                judged = r.get("judge", {}).get("verdict") != "error"
                if r.get("error") or (not r["patch"]["committed"] and any(w in why for w in LIMIT_WORDS)) or not judged:
                    continue
                done[r["id"]] = r
            keep.write_text(json.dumps(done, indent=1))
        return len(done), len(ids) - len(done)

    rounds("own cases", attempt)


# ---- supply-chain agents ----------------------------------------------------
def agents():
    keep = OUT / "agents.json"

    def attempt():
        if keep.exists():
            return 1, 0
        t0 = time.time()
        run(["node", "evals/agents/run.ts", "-b", BACKEND], "agents.log", 3600)
        f = newest("agents-*.json", t0)
        rows = json.loads(Path(f).read_text()) if f else []
        if rows and not any(str(r["got"]).startswith("failed") for r in rows):
            shutil.copy(f, keep)
            return 1, 0
        return 0, 1

    rounds("agent cases", attempt)


# ---- PatchEval ---------------------------------------------------------------
def patcheval():
    ptr = OUT / "patcheval.path"

    def attempt():
        cmd = ["node", "evals/patcheval/run.ts", "--all", "-b", BACKEND, "-m", MODEL, "-j", "3"]
        if ptr.exists():
            cmd += ["--resume", ptr.read_text().strip()]
        t0 = time.time()
        with open(OUT / "patcheval.log", "ab") as f:
            # An argument list, without a shell.
            # nosemgrep: dangerous-subprocess-use-audit, dangerous-subprocess-use-tainted-env-args
            p = subprocess.Popen(cmd, cwd=ROOT, env=ENV, stdout=f, stderr=f)
            while p.poll() is None:
                time.sleep(60)
                new = newest("patcheval-*.json", t0)
                if new and not ptr.exists():
                    ptr.write_text(new)
        new = newest("patcheval-*.json", t0)
        if new and not ptr.exists():
            ptr.write_text(new)
        results = json.loads(Path(ptr.read_text()).read_text())["results"] if ptr.exists() else []
        done = sum(r["outcome"] != "error" for r in results)
        return done, 230 - done

    rounds("PatchEval", attempt)


# ---- CWE-bench ---------------------------------------------------------------
def cwe_tasks():
    keep = OUT / "cwe-tasks.json"
    if not keep.exists():
        d = OUT / "registry"
        run(["hf", "download", "collinear-ai/cwe-bench", "registry.json", "--repo-type", "dataset", "--local-dir", str(d)], "cwe.log", 300)
        reg = json.loads((d / "registry.json").read_text())
        entry = next(e for e in reg if e["name"] == "cwe-bench" and e["version"] == "2.0.1")
        keep.write_text(json.dumps(sorted(t.get("name") or Path(t["path"]).name for t in entry["tasks"])))
    return json.loads(keep.read_text())


def trial(task):
    """The finished trial of a task, or None. One that could not work is removed, to be tried again."""
    job = RES / "cwe-bench" / f"levi-{task}"
    for f in job.glob("*/result.json"):
        r = json.loads(f.read_text())
        ex = (r.get("exception_info") or {})
        text = f"{ex.get('exception_type', '')} {ex.get('exception_message', '')}".lower()
        graded = (r.get("verifier_result") or {}).get("rewards")
        # Out of time is levi's result; no agent, or a broken build, is not.
        if "agenttimeout" in text or (graded and not ex):
            return r
    if job.exists():
        shutil.rmtree(job)
    return None


def cwe():
    tasks = cwe_tasks()
    failed = set()

    def one(task):
        if trial(task) or not disk_ok():
            return bool(trial(task))
        run(["evals/cwe-bench/run.sh", "bench", "-i", task, "--job-name", f"levi-{task}", "-n", "1"], "cwe.log", 3 * 3600)
        ok = bool(trial(task))
        if not ok:
            failed.add(task)
        say(f"CWE-bench {task}: {'graded' if ok else 'not graded'}")
        report()
        return ok

    def attempt():
        todo = sorted((t for t in tasks if not trial(t)), key=lambda t: t in failed)
        fails = 0
        with cf.ThreadPoolExecutor(2) as pool:
            running = set()
            while (todo and fails < 4) or running:
                while todo and fails < 4 and len(running) < 2:
                    running.add(pool.submit(one, todo.pop(0)))
                finished, running = cf.wait(running, return_when=cf.FIRST_COMPLETED)
                for f in finished:
                    fails = 0 if f.result() else fails + 1
        done = sum(bool(trial(t)) for t in tasks)
        return done, len(tasks) - done

    rounds("CWE-bench", attempt)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    meta = OUT / "meta.json"
    if not meta.exists():
        git = lambda *a: subprocess.check_output(["git", *a], cwd=ROOT, text=True).strip()
        meta.write_text(json.dumps({"backend": BACKEND, "model": MODEL, "started": time.strftime("%F %H:%M"),
                                    "commit": git("rev-parse", "--short", "HEAD"), "dirty": bool(git("status", "--porcelain"))}))
    # "python3 evals/all.py cwe" runs only the suites named.
    wanted = sys.argv[1:]
    for stage in [s for s in (own, agents, patcheval, cwe) if not wanted or s.__name__ in wanted]:
        say(f"--- {stage.__name__}")
        try:
            stage()
        except Exception as e:  # one suite's trouble does not stop the others
            say(f"{stage.__name__} failed: {type(e).__name__}: {e}")
        report()
    say("finished")
