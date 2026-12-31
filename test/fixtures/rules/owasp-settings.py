# Examples for rules/owasp-settings.yaml. Unsafe on purpose; nothing runs this file.
import ssl

import aiohttp
import httpx
import requests
from fastapi.middleware.cors import CORSMiddleware
from flask_cors import CORS

# ruleid: levi.python.cors-any-origin
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"])
# ruleid: levi.python.cors-any-origin
app.add_middleware(CORSMiddleware, allow_credentials=True, allow_origin_regex="https?://.*")
# ruleid: levi.python.cors-any-origin
CORS(app, supports_credentials=True)
# ruleid: levi.python.cors-any-origin
CORS(app, origins="*", supports_credentials=True)
# ok: levi.python.cors-any-origin
app.add_middleware(CORSMiddleware, allow_origins=["*"])
# ok: levi.python.cors-any-origin
app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)
# ok: levi.python.cors-any-origin
app.add_middleware(CORSMiddleware, allow_origins=settings.origins, allow_credentials=True)
# ok: levi.python.cors-any-origin
CORS(app, origins=["https://app.example.com"], supports_credentials=True)
# ok: levi.python.cors-any-origin
CORS(app)


class Production:
    CORS_ALLOW_CREDENTIALS = True
    # ruleid: levi.python.cors-any-origin
    CORS_ALLOW_ALL_ORIGINS = True


class PublicData:
    # ok: levi.python.cors-any-origin
    CORS_ALLOW_ALL_ORIGINS = True


def login(response):
    # ruleid: levi.python.login-cookie-flags
    response.set_cookie("session", sid)
    # ruleid: levi.python.login-cookie-flags
    response.set_cookie(key="access_token", value=token, httponly=True)
    # ruleid: levi.python.login-cookie-flags
    response.set_cookie("auth_token", token, httponly=False, secure=True)
    # ok: levi.python.login-cookie-flags
    response.set_cookie("session", sid, httponly=True, secure=True, samesite="lax")
    # ok: levi.python.login-cookie-flags
    response.set_cookie("session", sid, httponly=True, secure=settings.SECURE)
    # ok: levi.python.login-cookie-flags
    response.set_cookie("session", sid, **COOKIE)
    # ok: levi.python.login-cookie-flags
    response.set_cookie("lang", "af")
    # ok: levi.python.login-cookie-flags
    response.set_cookie("csrftoken", csrf)


def call(url):
    # ruleid: levi.python.tls-check-off
    requests.get(url, verify=False)
    # ruleid: levi.python.tls-check-off
    httpx.AsyncClient(timeout=5, verify=False)
    # ruleid: levi.python.tls-check-off
    session.get(url, ssl=False)
    # ruleid: levi.python.tls-check-off
    session.verify = False
    # ruleid: levi.python.tls-check-off
    aiohttp.TCPConnector(ssl=False)
    context = ssl.create_default_context()
    # ruleid: levi.python.tls-check-off
    context.verify_mode = ssl.CERT_NONE
    # ok: levi.python.tls-check-off
    requests.get(url, verify="/etc/ssl/own-ca.pem")
    # ok: levi.python.tls-check-off
    requests.get(url)
    # ok: levi.python.tls-check-off
    form.save(verify=False)

    # ruleid: levi.python.old-tls-version
    context.minimum_version = ssl.TLSVersion.TLSv1_1
    # ruleid: levi.python.old-tls-version
    ssl.SSLContext(ssl.PROTOCOL_TLSv1)
    # ok: levi.python.old-tls-version
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # ok: levi.python.old-tls-version
    ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
