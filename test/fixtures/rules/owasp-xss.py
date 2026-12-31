# Examples for rules/owasp-xss.yaml. Vulnerable on purpose; nothing runs this file.
import html

from django.http import HttpResponse
from django.utils.safestring import mark_safe
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()


@api.get("/hello")
async def hello(name: str, page: int = 1):
    # ok: levi.python.reflected-xss
    HTMLResponse(f"<p>{html.escape(name)}</p>")
    # ok: levi.python.reflected-xss
    HTMLResponse(f"<p>{page}</p>")
    # ruleid: levi.python.reflected-xss
    return HTMLResponse(content=f"<p>{name}</p>")


def view(request):
    # ruleid: levi.python.reflected-xss
    mark_safe(request.GET["bio"])
    # ok: levi.python.reflected-xss
    HttpResponse(request.GET["q"], content_type="application/json")
    # ruleid: levi.python.reflected-xss
    return HttpResponse("<p>" + request.GET["q"] + "</p>")


@app.route("/flask/<name>")
def flask_view(name):
    if request.args.get("json"):
        # ok: levi.python.reflected-xss
        return {"name": name}
    # ruleid: levi.python.reflected-xss
    return f"<h1>Hello {name}</h1>"
