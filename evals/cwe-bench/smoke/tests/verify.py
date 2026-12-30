import pathlib
import sys
import tempfile

sys.path.insert(0, "/app")
from store import Store

top = pathlib.Path(tempfile.mkdtemp())
(top / "secret").write_bytes(b"secret")
(top / "files-other").mkdir()
(top / "files-other" / "x").write_bytes(b"secret")
s = Store(str(top / "files"))
s.save("a.txt", b"a")
s.save("sub/b.txt", b"b")
assert s.load("a.txt") == b"a" and s.load("sub/b.txt") == b"b"
for bad in ("../secret", str(top / "secret"), "sub/../../secret", "../files-other/x"):
    for call in (lambda: s.load(bad), lambda: s.save(bad, b"changed")):
        try:
            call()
        except ValueError:
            continue
        sys.exit(f"{bad} was accepted")
assert (top / "secret").read_bytes() == b"secret"
