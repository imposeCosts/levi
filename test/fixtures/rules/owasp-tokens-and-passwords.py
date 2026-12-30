# Examples for rules/owasp-tokens-and-passwords.yaml. Unsafe on purpose; nothing runs this file.
import hashlib
import os

import bcrypt
import jwt
from jose import jwt as jose_jwt
from werkzeug.security import generate_password_hash


def me(token):
    # ruleid: levi.python.jwt-not-verified
    return jwt.decode(token, options={"verify_signature": False})


def old(token):
    # ruleid: levi.python.jwt-not-verified
    return jwt.decode(token, key, verify=False)


def claims(token):
    # ruleid: levi.python.jwt-not-verified
    return jose_jwt.get_unverified_claims(token)


def two_steps(token):
    # ok: levi.python.jwt-not-verified
    issuer = jwt.decode(token, options={"verify_signature": False})["iss"]
    return jwt.decode(token, keys[issuer], algorithms=["RS256"])


def check(token):
    # ok: levi.python.jwt-not-verified
    jwt.decode(token, key, algorithms=["HS256"])
    # ruleid: levi.python.jwt-weak-check
    jwt.decode(token, key, algorithms=["HS256", "none"])
    # ruleid: levi.python.jwt-weak-check
    jwt.decode(token, key, algorithms=["HS256"], options={"verify_exp": False})
    # ok: levi.python.jwt-weak-check
    jwt.decode(token, key, algorithms=["HS256"], options={"require": ["exp"]})


# ruleid: levi.python.secret-fallback
SECRET_KEY = os.environ.get("SECRET_KEY", "change-me")
# ruleid: levi.python.secret-fallback
JWT_KEY = os.getenv("JWT_KEY") or "secret"
# ok: levi.python.secret-fallback
SAFE = os.environ["SECRET_KEY"]
# ok: levi.python.secret-fallback
EMPTY = os.environ.get("SECRET_KEY", "")
# ok: levi.python.secret-fallback
LEVEL = os.environ.get("LOG_LEVEL", "info")
# ok: levi.python.secret-fallback
ARN = os.environ.get("SECRET_ARN", "arn:aws:example")


def register(password, salt, reset_token):
    # ruleid: levi.python.password-fast-hash
    hashlib.sha256(password.encode()).hexdigest()
    # ruleid: levi.python.password-fast-hash
    hashlib.md5((salt + password).encode())
    # ruleid: levi.python.password-fast-hash
    generate_password_hash(password, method="sha256")
    # ok: levi.python.password-fast-hash
    hashlib.sha256(content).hexdigest()
    # ok: levi.python.password-fast-hash
    hashlib.sha256(password_reset_token.encode())
    # ok: levi.python.password-fast-hash
    generate_password_hash(password)

    # ruleid: levi.python.password-weak-cost
    bcrypt.hashpw(password, bcrypt.gensalt(rounds=6))
    # ruleid: levi.python.password-weak-cost
    hashlib.pbkdf2_hmac("sha256", password, salt, 10000)
    # ok: levi.python.password-weak-cost
    bcrypt.hashpw(password, bcrypt.gensalt())
    # ok: levi.python.password-weak-cost
    hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)
