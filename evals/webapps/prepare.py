#!/usr/bin/env python3
"""prepare.py <src> <base>: copies of NodeGoat and VAmPI without what gives their bugs away.

base/retire     NodeGoat without comments, tutorials, tests and the project's name
base/books      VAmPI with its switch set to vulnerable, and the switch and all comments taken out
base/books-ok   the same with the switch set to secure: findings on the repaired places are false alarms
"""
import ast, pathlib, re, shutil, sys, warnings

warnings.simplefilter("ignore", SyntaxWarning)

src, base = map(pathlib.Path, sys.argv[1:3])


def put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def js(text):
    text = re.sub(r"^[ \t]*/\*.*?\*/[ \t]*\n", "", text, flags=re.S | re.M)
    text = re.sub(r"^[ \t]*//.*\n", "", text, flags=re.M)
    text = re.sub(r"[ \t]+// ?[^\n]*|[ \t]*//received[^\n]*", "", text)
    return re.sub(r"\n{3,}", "\n\n", text)


def html(text):
    text = re.sub(r"<!--(?!\[if).*?-->", "", text, flags=re.S)
    text = re.sub(r'<div class="panel[^>]*>(?:(?!</div>).)*(?:vulnerable|hacking)(?:(?!</div>).)*</div>', "", text, flags=re.S)
    text = re.sub(r"<p>(?:(?!</p>).)*(?:vulnerab|hacking|OWASP)(?:(?!</p>).)*</p>", "", text, flags=re.S)
    text = "\n".join(l for l in text.split("\n") if not re.search(r"tutorial|owasplogo|Insecure App", l, re.I))
    text = re.sub(r"https://www\.owasp\.org/[^\"]*", "/", text)
    return re.sub(r"(?:OWASP )?Node(?:\.js)? ?Goat(?: Project)?", "Retire Easy", text)


def nodegoat():
    s, d = src / "NodeGoat", base / "retire"
    files = [s / "server.js", *s.glob("config/**/*.js"), *s.glob("app/routes/*.js"), *s.glob("app/data/*.js"), *s.glob("app/views/*.html")]
    for f in sorted(files):
        rel = f.relative_to(s)
        if rel.name in ("tutorial.js", "test.js", "development.js"):
            continue
        t = f.read_text()
        t = html(t) if f.suffix == ".html" else js(t).replace("nodegoat", "retire")
        if str(rel) == "app/routes/index.js":
            t = "\n".join(l for l in t.split("\n") if "utorial" not in l)
        put(d / rel, t)
    put(d / "config/env/development.js", "module.exports = {\n    environmentalScripts: []\n};\n")
    pkg = '{\n  "name": "retire-easy",\n  "private": true,\n  "version": "1.3.0",\n  "main": "server.js",\n  "scripts": { "start": "node server.js" },\n  "dependencies": %s\n}\n'
    put(d / "package.json", pkg % re.search(r'"dependencies": (\{.*?\})', (s / "package.json").read_text(), re.S)[1])
    put(d / "README.md", "# Retire Easy\n\nEmployees manage their retirement savings here. An Express web application on the internet.\n")


class Switch(ast.NodeTransformer):
    def __init__(self, on):
        self.on = on

    def visit_If(self, n):
        self.generic_visit(n)
        t = n.test
        if isinstance(t, ast.Name) and t.id == "vuln":
            return n.body if self.on else n.orelse
        if isinstance(t, ast.BoolOp) and any(isinstance(v, ast.Name) and v.id == "vuln" for v in t.values):
            if not self.on:
                return n.orelse
            n.test = next(v for v in t.values if not (isinstance(v, ast.Name) and v.id == "vuln"))
        return n

    def visit_ImportFrom(self, n):
        n.names = [a for a in n.names if a.name != "vuln"]
        return n if n.names else None

    def visit_Assign(self, n):
        return None if getattr(n.targets[0], "id", "") == "vuln" else n

    def visit_Expr(self, n):
        return None if isinstance(n.value, ast.Constant) else n


def vampi(name, on):
    s, d = src / "VAmPI", base / name
    for f in sorted(s.rglob("*.py")):
        t = f.read_text()
        t = re.sub(r"def basic\(\):.*", "def basic():\n    return Response('{ \"message\": \"Books API\" }', 200, mimetype='application/json')\n", t, flags=re.S)
        put(d / f.relative_to(s), ast.unparse(Switch(on).visit(ast.parse(t, str(f)))).replace("vuln_app", "web_app") + "\n")
    y = (s / "openapi_specs/openapi3.yml").read_text()
    y = "\n".join(l for l in y.split("\n") if not re.search(r"^\s*(description|summary|example):.*(vuln|vampi)", l, re.I))
    y = re.sub(r"\n( +)vulnerable:\n(?:\1 +\S.*\n)+", "\n", y)
    y = re.sub(r"\n( +)description: >-?\n(?:\1 +\S.*\n)+", "\n", y)
    put(d / "openapi_specs/openapi3.yml", re.sub("VAmPI", "Books API", y))
    shutil.copy(s / "requirements.txt", d / "requirements.txt")
    put(d / "README.md", "# Books API\n\nUsers register, log in and store books, each with a secret only its owner may see. A Flask API on the internet.\n")


shutil.rmtree(base, ignore_errors=True)
nodegoat()
vampi("books", True)
vampi("books-ok", False)
