"""levi as an agent for Harbor (harborframework.com), the harness that CWE-bench runs in.

levi stays on this machine, where its scanners, sandbox and logins are. It gets a copy of the
code from the task's container and only the files it changed go back. Harbor then runs the task's
own verifier. The container needs no network for this, so no --allow-agent-host.
"""

import asyncio
import json
import os
import shlex
import signal
import tarfile
import tempfile
from pathlib import Path

from harbor.agents.base import BaseAgent

EVALS = Path(__file__).resolve().parent.parent
SRC = "/tmp/levi-src.tar"

# The files git knows or would add; without git, everything except installed packages.
PACK = f"""set -e
if command -v git >/dev/null && git -c safe.directory='*' rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git -c safe.directory='*' ls-files -z -co --exclude-standard | tar --null --no-recursion --ignore-failed-read -T - -cf {SRC}
else
  tar --exclude=./.git --exclude=node_modules --exclude=.venv --exclude=__pycache__ -cf {SRC} .
fi"""


def _members(tar: tarfile.TarFile, dest: str):
    for m in tar:
        try:
            yield tarfile.data_filter(m, dest)
        except tarfile.FilterError:
            continue  # e.g. a link that points out of the project: levi would not follow it either


class LeviAgent(BaseAgent):
    def __init__(self, *args, backend: str | None = None, minutes: float = 55, max_fixes: int = 5, workdir: str = "/app", **kwargs):
        super().__init__(*args, **kwargs)
        self.backend, self.minutes, self.max_fixes, self.workdir = backend, float(minutes), int(max_fixes), workdir

    @staticmethod
    def name() -> str:
        return "levi"

    def version(self) -> str:
        return (EVALS.parent / "VERSION").read_text().strip()

    async def setup(self, environment) -> None:
        if not (EVALS.parent / "dist" / "cli.js").exists():
            raise RuntimeError("levi is not built: pnpm run build")

    async def _sh(self, environment, command: str) -> str:
        r = await environment.exec(command, cwd=self.workdir, user="root")
        if r.return_code != 0:
            raise RuntimeError(f"in the container: {(r.stderr or r.stdout or '')[-500:]}")
        return r.stdout or ""

    async def run(self, instruction: str, environment, context) -> None:
        with tempfile.TemporaryDirectory(prefix="levi-cwe-", dir=os.environ.get("LEVI_EVAL_TMP", "/var/tmp"), ignore_cleanup_errors=True) as tmp:
            work = Path(tmp)
            repo = work / "repo"
            repo.mkdir()
            await self._sh(environment, PACK)
            await environment.download_file(SRC, work / "src.tar")
            await self._sh(environment, f"rm -f {SRC}")
            with tarfile.open(work / "src.tar") as tar:
                tar.extractall(repo, members=_members(tar, str(repo)), filter="data")
            await self._git(repo, "init", "-q", "-b", "main")
            (repo / ".git/info/attributes").write_text("* -text\n")
            await self._git(repo, "add", "-A", "-f")
            await self._git(repo, "commit", "-q", "-m", "import")

            (work / "brief.md").write_text(instruction)
            solved = await self._solve(work, repo)
            (self.logs_dir / "levi.json").write_text(json.dumps(solved, indent=2))
            (self.logs_dir / "levi.patch").write_text(solved["patch"])
            u = solved["usage"]
            context.n_input_tokens = u["input_tokens"] + u["cache_read_tokens"]
            context.n_cache_tokens = u["cache_read_tokens"]
            context.n_output_tokens = u["output_tokens"]
            context.cost_usd = u.get("cost_usd")
            context.metadata = {k: solved.get(k) for k in ("findings", "changed", "deleted", "note", "timedOut")}
            # Harbor records this as an exception, not as levi's failure to fix.
            if solved.get("error"):
                raise RuntimeError(f"levi could not work: {solved['error']}")

            for i, rel in enumerate(solved["changed"]):
                up = f"/tmp/levi-out-{i}"
                await environment.upload_file(repo / rel, up)
                # Written into the file that is there, so its owner and mode stay.
                q = shlex.quote(f"./{rel}")
                await self._sh(environment, f"mkdir -p {shlex.quote('./' + str(Path(rel).parent))} && cat {up} > {q} && rm -f {up}")
            for rel in solved["deleted"]:
                await self._sh(environment, f"rm -f {shlex.quote('./' + rel)}")

    @staticmethod
    async def _git(repo: Path, *args: str) -> None:
        conf = ["-c", "user.name=levi-eval", "-c", "user.email=eval@levi.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"]
        # An argument list, without a shell.
        # nosemgrep: dangerous-asyncio-create-exec-audit
        p = await asyncio.create_subprocess_exec("git", *conf, *args, cwd=repo, stderr=asyncio.subprocess.PIPE)
        _, err = await p.communicate()
        if p.returncode:
            raise RuntimeError(f"git {args[0]}: {err.decode()[-300:]}")

    async def _solve(self, work: Path, repo: Path) -> dict:
        out = work / "solved.json"
        cmd = ["node", str(EVALS / "lib/solve.ts"), "--dir", str(repo), "--mode", "audit", "--brief", str(work / "brief.md"),
               "--out", str(out), "--minutes", str(self.minutes), "--max", str(self.max_fixes)]
        if self.backend:
            cmd += ["-b", self.backend]
        if self.model_name:
            cmd += ["-m", self.model_name]
        with open(self.logs_dir / "levi.log", "wb") as log:
            # An argument list, without a shell.
            # nosemgrep: dangerous-asyncio-create-exec-audit
            p = await asyncio.create_subprocess_exec(*cmd, stdout=log, stderr=log)
            try:
                await p.wait()
            finally:  # also when Harbor's time limit cancels this; solve.ts then stops what it started
                if p.returncode is None:
                    p.send_signal(signal.SIGTERM)
                    await p.wait()
        if not out.exists():
            raise RuntimeError(f"levi's run ended without a result (exit {p.returncode})")
        return json.loads(out.read_text())
