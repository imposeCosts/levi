# Examples for rules/owasp-files-and-requests.yaml. Vulnerable on purpose; nothing runs this file.
import os
from pathlib import Path
from urllib.parse import urlencode, urlparse

import aiohttp
import httpx
import requests
from django.http import HttpResponseRedirect
from django.utils.http import url_has_allowed_host_and_scheme
from fastapi import FastAPI
from fastapi.responses import FileResponse, RedirectResponse
from flask import Flask, redirect, request, send_file, url_for
from werkzeug.utils import secure_filename

app = Flask(__name__)
api = FastAPI()


@app.route("/file/<path:name>")
def file(name):
    # ruleid: levi.python.path-traversal
    open("docs/" + name)
    # ruleid: levi.python.path-traversal
    send_file(os.path.join(ROOT, request.args["file"]))
    # ruleid: levi.python.path-traversal
    (ROOT / request.args["file"]).read_text()
    # ok: levi.python.path-traversal
    open(os.path.join(ROOT, secure_filename(name)))
    # ok: levi.python.path-traversal
    open(f"docs/{int(request.args['page'])}.txt")


@app.route("/page/<name>")
def page(name):
    # Without "path:", a route parameter cannot hold a slash.
    # ok: levi.python.path-traversal
    return open(f"pages/{name}.html").read()


@api.get("/download")
async def download(name: str, size: int = 1):
    # ruleid: levi.python.path-traversal
    return FileResponse(f"/srv/files/{name}")


@api.get("/checked")
async def checked(name: str):
    full = (ROOT / name).resolve()
    if not full.is_relative_to(ROOT):
        raise HTTPException(400)
    # ok: levi.python.path-traversal
    return FileResponse(full)


@app.route("/proxy")
def proxy():
    url = request.args.get("url")
    # ruleid: levi.python.ssrf
    requests.get(url, timeout=5)
    # ruleid: levi.python.ssrf
    requests.request("GET", f"https://{request.args['host']}/status")
    # ruleid: levi.python.ssrf
    httpx.post("http://" + request.form["host"])
    # ok: levi.python.ssrf
    requests.get(f"https://api.example.com/users/{request.args['id']}")
    # ok: levi.python.ssrf
    requests.get("https://api.example.com/users/" + request.args["id"])
    # ok: levi.python.ssrf
    requests.get(f"{API_URL}/users/{request.args['id']}")
    # ok: levi.python.ssrf
    requests.post("https://api.example.com", json=request.json)


@api.get("/fetch")
async def fetch(url: str):
    async with httpx.AsyncClient() as client:
        # ruleid: levi.python.ssrf
        await client.get(url)
    async with aiohttp.ClientSession() as session:
        # ruleid: levi.python.ssrf
        await session.get(url)
        # ok: levi.python.ssrf
        await session.get("https://api.example.com", params={"url": url})


@api.get("/fetch-checked")
async def fetch_checked(url: str):
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        raise HTTPException(400)
    # ok: levi.python.ssrf
    return requests.get(url, allow_redirects=False)


@app.route("/go")
def go():
    # ruleid: levi.python.open-redirect
    redirect(request.args.get("next"))
    # ruleid: levi.python.open-redirect
    redirect("/" + request.args["next"])
    # ok: levi.python.open-redirect
    redirect(url_for("user", id=request.args["id"]))
    # ok: levi.python.open-redirect
    redirect(f"/users/{request.args['id']}")


def django_view(request):
    target = request.GET.get("next", "/")
    # ruleid: levi.python.open-redirect
    return HttpResponseRedirect(target)


def django_checked(request):
    target = request.GET.get("next", "/")
    if not url_has_allowed_host_and_scheme(target, allowed_hosts={request.get_host()}):
        target = "/"
    # ok: levi.python.open-redirect
    return HttpResponseRedirect(target)


def django_own_check(request):
    target = request.GET.get("next")
    if _is_allowed_redirect(target):
        # ok: levi.python.open-redirect
        return redirect(target)
    page = Page.objects.get(slug=request.GET["page"])
    # ok: levi.python.open-redirect
    return redirect(page.get_absolute_url())


def django_long_check(request):
    target = request.GET.get("next")
    if target and _allow_redirect(target):
        # ok: levi.python.open-redirect
        return redirect(target)
    # ok: levi.python.open-redirect
    return redirect(settings.LOGIN_URL + "?" + urlencode({"next": request.GET["next"]}))


def django_function(request):
    # ok: levi.python.open-redirect
    return redirect(get_next_path(request.GET["next"]))


def django_unrelated_check(request):
    if request.user.is_active and request.GET.get("next"):
        # ruleid: levi.python.open-redirect
        return redirect(request.GET["next"])


@api.get("/leave")
async def leave(to: str):
    # ruleid: levi.python.open-redirect
    return RedirectResponse(url=to)
