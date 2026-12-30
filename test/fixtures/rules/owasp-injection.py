# Examples for rules/owasp-injection.yaml. Vulnerable on purpose; nothing runs this file.
import bson
import jinja2
import ldap
import ldap.filter
import lxml.etree
from fastapi import FastAPI, Request
from flask import Flask, render_template_string, request
from jinja2 import Environment, Template
from ldap3.utils.conv import escape_filter_chars

app = Flask(__name__)
api = FastAPI()


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    # ruleid: levi.python.nosql-query-object
    db.users.find_one({"email": data["email"], "password": data["password"]})
    # ruleid: levi.python.nosql-query-object
    db.users.find({"email": request.json["email"]})
    # ok: levi.python.nosql-query-object
    db.users.find_one({"email": str(data["email"])})
    # ok: levi.python.nosql-query-object
    db.users.find_one({"email": {"$eq": data["email"]}})
    # Form fields are always text.
    # ok: levi.python.nosql-query-object
    db.users.find_one({"email": request.form["email"]})
    # ok: levi.python.nosql-query-object
    text.find(data["word"])
    # ok: levi.python.nosql-query-object
    db.users.update_one({"_id": session["id"]}, {"$set": {"name": data["name"]}})


@api.post("/items")
async def items(req: Request):
    body = await req.json()
    # ruleid: levi.python.nosql-query-object
    db.items.delete_many({"owner": body["owner"]})
    clean = Item.model_validate(body)
    # ok: levi.python.nosql-query-object
    db.items.delete_many({"owner": clean.owner})


@app.route("/where/<owner>")
def where(owner):
    # ruleid: levi.python.nosql-where-code
    db.items.find({"$where": f"this.owner == '{owner}'"})
    # ruleid: levi.python.nosql-where-code
    db.items.find({"a": 1, "$where": "this.x == " + request.args["x"]})
    # ok: levi.python.nosql-where-code
    db.items.find({"$where": "this.a == this.b"})
    # ok: levi.python.nosql-where-code
    db.items.find({"$where": f"this.x == {int(request.args['x'])}"})


@app.route("/people")
def people():
    name = request.args.get("name")
    # ruleid: levi.python.ldap-injection
    con.search_s("ou=people,dc=example", ldap.SCOPE_SUBTREE, f"(cn={name})")
    # ruleid: levi.python.ldap-injection
    con.search_s("ou=" + request.args["unit"], ldap.SCOPE_SUBTREE, "(cn=*)")
    # ruleid: levi.python.ldap-injection
    conn.search("dc=example", "(uid=%s)" % name)
    # ruleid: levi.python.ldap-injection
    conn.search(search_base="dc=example", search_filter="(uid={})".format(name))
    # ok: levi.python.ldap-injection
    con.search_s("dc=example", ldap.SCOPE_SUBTREE, f"(cn={ldap.filter.escape_filter_chars(name)})")
    # ok: levi.python.ldap-injection
    conn.search("dc=example", f"(uid={escape_filter_chars(name)})")
    # ok: levi.python.ldap-injection
    re.search("^[a-z]+$", name)


@api.get("/xml/{user}")
def xml(user: str, page: int, q: str = ""):
    # ruleid: levi.python.xpath-injection
    tree.xpath(f"//user[@name='{user}']")
    # ruleid: levi.python.xpath-injection
    lxml.etree.XPath("//a[. = '" + q + "']")
    # ok: levi.python.xpath-injection
    tree.xpath("//user[@name=$name]", name=user)
    # ok: levi.python.xpath-injection
    tree.xpath(f"//user[{page}]")


@app.route("/hello")
def hello():
    name = request.args["name"]
    # ruleid: levi.python.template-injection
    render_template_string(f"<p>Hello {name}</p>")
    # ruleid: levi.python.template-injection
    Template(request.form["template"]).render()
    env = Environment(autoescape=True)
    # ruleid: levi.python.template-injection
    env.from_string("Hi " + name)
    # ok: levi.python.template-injection
    render_template_string("<p>Hello {{ name }}</p>", name=name)
    # ok: levi.python.template-injection
    Template("Hi {{ name }}").render(name=name)


@api.get("/preview")
async def preview(template: str):
    # ruleid: levi.python.template-injection
    return jinja2.Template(template).render()
