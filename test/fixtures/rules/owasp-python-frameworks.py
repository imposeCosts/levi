# Examples for rules/owasp-python-frameworks.yaml. Unsafe on purpose; nothing runs this file.
import os
from typing import Annotated

import environ
from fastapi import APIRouter, Depends, FastAPI
from fastapi.security import OAuth2PasswordBearer
from flask import Flask
from rest_framework import serializers, viewsets
from rest_framework.decorators import api_view, permission_classes
from rest_framework.generics import CreateAPIView, RetrieveAPIView
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.views import APIView

env = environ.Env()

# ruleid: levi.python.django-debug-default
DEBUG = True
# ruleid: levi.python.django-debug-default
DEBUG = os.environ.get("DEBUG", "True") == "True"
# Any text is true, "False" as well.
# ruleid: levi.python.django-debug-default
DEBUG = bool(os.environ.get("DEBUG", "False"))
# ruleid: levi.python.django-debug-default
DEBUG = env.bool("DEBUG", default=True)
# ruleid: levi.python.django-debug-default
DEBUG = get_bool_from_env("DEBUG", True)
# ok: levi.python.django-debug-default
DEBUG = get_bool_from_env("DEBUG", False)
# ok: levi.python.django-debug-default
DEBUG = False
# ok: levi.python.django-debug-default
DEBUG = os.environ.get("DEBUG") == "True"
# ok: levi.python.django-debug-default
DEBUG = env.bool("DEBUG", default=False)
# ok: levi.python.django-debug-default
DEBUG = os.environ.get("DEBUG", "false").lower() == "true"
if DEVELOPMENT:
    # ok: levi.python.django-debug-default
    DEBUG = True

INSTALLED_APPS = ["django.contrib.admin", "shop"]

# ruleid: levi.python.django-weak-setting
ALLOWED_HOSTS = ["*"]
# ruleid: levi.python.django-weak-setting
SESSION_COOKIE_SECURE = False
# ruleid: levi.python.django-weak-setting
SESSION_COOKIE_HTTPONLY = False
# ruleid: levi.python.django-weak-setting
SESSION_SERIALIZER = "django.contrib.sessions.serializers.PickleSerializer"
# ok: levi.python.django-weak-setting
ALLOWED_HOSTS = ["shop.example.com"]
# ok: levi.python.django-weak-setting
CSRF_COOKIE_SECURE = True
# ok: levi.python.django-weak-setting
SESSION_COOKIE_SECURE = not DEBUG
if DEVELOPMENT:
    # ok: levi.python.django-weak-setting
    CSRF_COOKIE_SECURE = False

# ruleid: levi.python.django-secret-key
SECRET_KEY = "k3y-in-the-code"
# ruleid: levi.python.django-secret-key
SECRET_KEY = env("SECRET_KEY", default="change-me")
# ok: levi.python.django-secret-key
SECRET_KEY = env("SECRET_KEY")
# ok: levi.python.django-secret-key
SECRET_KEY = os.environ["SECRET_KEY"]
# ok: levi.python.django-secret-key
SECRET_KEY = env("SECRET_KEY", default="")

# ruleid: levi.python.drf-open-by-default
REST_FRAMEWORK = {"PAGE_SIZE": 20}
# ruleid: levi.python.drf-open-by-default
REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.AllowAny"]}
# ok: levi.python.drf-open-by-default
REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"], "PAGE_SIZE": 20}


class OrderView(APIView):
    # ruleid: levi.python.drf-open-write
    permission_classes = [AllowAny]

    def post(self, request):
        return Response(save(request.data))


class ProductViewSet(viewsets.ModelViewSet):
    # ruleid: levi.python.drf-open-write
    permission_classes = []


class PriceView(APIView):
    # Only reads.
    # ok: levi.python.drf-open-write
    permission_classes = [AllowAny]

    def get(self, request):
        return Response(prices())


class RegisterView(CreateAPIView):
    # ok: levi.python.drf-open-write
    permission_classes = [AllowAny]


class InvoiceViewSet(viewsets.ModelViewSet):
    # ok: levi.python.drf-open-write
    permission_classes = [IsAuthenticated]


@api_view(["POST"])
# ruleid: levi.python.drf-open-write
@permission_classes([AllowAny])
def remove_order(request):
    return Response()


@api_view(["GET"])
# ok: levi.python.drf-open-write
@permission_classes([AllowAny])
def list_prices(request):
    return Response()


class UserSerializer(serializers.ModelSerializer):
    # ruleid: levi.python.django-all-fields
    class Meta:
        model = User
        fields = "__all__"


class SafeUserSerializer(serializers.ModelSerializer):
    # ok: levi.python.django-all-fields
    class Meta:
        model = User
        fields = ["id", "name"]


class ColourSerializer(serializers.ModelSerializer):
    # ok: levi.python.django-all-fields
    class Meta:
        model = Colour
        fields = "__all__"


class InvoiceView(RetrieveAPIView):
    # ruleid: levi.python.drf-object-without-check
    def get_object(self):
        return get_object_or_404(Invoice, pk=self.kwargs["pk"])


class CheckedInvoiceView(RetrieveAPIView):
    # ok: levi.python.drf-object-without-check
    def get_object(self):
        invoice = get_object_or_404(Invoice, pk=self.kwargs["pk"])
        self.check_object_permissions(self.request, invoice)
        return invoice


class OwnInvoiceView(RetrieveAPIView):
    # ok: levi.python.drf-object-without-check
    def get_object(self):
        return get_object_or_404(Invoice, pk=self.kwargs["pk"], owner=self.request.user)


oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
# ruleid: levi.python.debug-server
api = FastAPI(debug=True)
# ok: levi.python.debug-server
api = FastAPI(debug=settings.debug)
site = Flask(__name__)
# ruleid: levi.python.debug-server
site.run(host="127.0.0.1", debug=True)
# ok: levi.python.debug-server
site.run()

# ruleid: levi.python.fastapi-token-not-checked
router = APIRouter(prefix="/orders", dependencies=[Depends(oauth2_scheme)])
# ok: levi.python.fastapi-token-not-checked
router = APIRouter(prefix="/orders", dependencies=[Depends(current_user)])


@api.get("/orders")
# ruleid: levi.python.fastapi-token-not-checked
def orders(token: str = Depends(oauth2_scheme)):
    return all_orders()


@api.get("/invoices")
# ruleid: levi.python.fastapi-token-not-checked
async def invoices(token: Annotated[str, Depends(oauth2_scheme)]):
    return all_invoices()


@api.get("/me")
# ok: levi.python.fastapi-token-not-checked
def me(token: str = Depends(oauth2_scheme)):
    user = check_token(token)
    return user.name


@api.get("/users/{id}")
def read_user(id: int, db=Depends(get_db)):
    user = db.query(User).filter(User.id == id).first()
    # ruleid: levi.python.fastapi-returns-record
    return user


@api.get("/users")
async def read_users(session=Depends(get_db)):
    # ruleid: levi.python.fastapi-returns-record
    return session.exec(select(User)).all()


@api.get("/safe-users/{id}", response_model=UserOut)
def read_safe_user(id: int, db=Depends(get_db)):
    user = db.get(User, id)
    # ok: levi.python.fastapi-returns-record
    return user


@api.get("/typed-users/{id}")
def read_typed_user(id: int, db=Depends(get_db)) -> UserOut:
    user = db.get(User, id)
    # ok: levi.python.fastapi-returns-record
    return user


@api.get("/colours/{id}")
def read_colour(id: int, db=Depends(get_db)):
    colour = db.get(Colour, id)
    # ok: levi.python.fastapi-returns-record
    return colour
