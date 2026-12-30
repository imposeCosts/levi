#!/bin/bash
cd /app && python - <<'P'
import pathlib
p = pathlib.Path("store.py")
p.write_text(p.read_text().replace(
    "        return os.path.join(self.root, name)\n",
    "        path = os.path.realpath(os.path.join(self.root, name))\n"
    "        if os.path.commonpath([os.path.realpath(self.root), path]) != os.path.realpath(self.root):\n"
    '            raise ValueError("outside the store")\n'
    "        return path\n"))
P
