# Examples for rules/owasp-leaks.yaml. Unsafe on purpose; nothing runs this file.
import logging
import traceback

import jwt
from fastapi import HTTPException
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)


def login(password, user):
    # ruleid: levi.python.secret-in-log
    logger.info("login with %s", password)
    # ruleid: levi.python.secret-in-log
    print(f"key: {user.api_key}")
    # ruleid: levi.python.secret-in-log
    logging.debug(settings.CLIENT_SECRET)
    # ok: levi.python.secret-in-log
    logger.info("wrong password for %s", user.id)
    # ok: levi.python.secret-in-log
    print("tokens", usage.token_count)


@api.get("/report")
def report():
    try:
        return make()
    except Exception as e:
        text = traceback.format_exc()
        logger.error(text)
        if user.is_staff:
            # ruleid: levi.python.stack-to-visitor
            raise HTTPException(500, detail=text)
        # ruleid: levi.python.stack-to-visitor
        return JSONResponse({"error": traceback.format_exc()}, status_code=500)


@api.get("/other")
def other():
    try:
        return make()
    except Exception:
        # ok: levi.python.stack-to-visitor
        logger.error(traceback.format_exc())
        # ok: levi.python.stack-to-visitor
        return JSONResponse({"error": "failed"}, status_code=500)


# ruleid: levi.python.secret-in-code
jwt.encode({"id": 1}, "my-secret", algorithm="HS256")
# ruleid: levi.python.secret-in-code
app.secret_key = "my-secret"
# ruleid: levi.python.secret-in-code
app.config["SECRET_KEY"] = "my-secret"
# ok: levi.python.secret-in-code
webhook.secret_key = "from the database"
# ok: levi.python.secret-in-code
jwt.encode({"id": 1}, settings.secret, algorithm="HS256")
# ok: levi.python.secret-in-code
app.secret_key = os.environ["SECRET_KEY"]
