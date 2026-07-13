from re import Pattern

ALLOWED_HOSTS = ["*"]
ALLOWED_LOGIN_REDIRECT_HOSTS = ["localhost"]
REQUIRE_HTTPS_LOGIN_REDIRECT_URL = False
SECRET_KEY = "can you keep a secret?"
DEBUG = True
USE_TZ = True
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
    },
}
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": "rfc9068.sqlite",
    },
}
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.messages",
    "django.contrib.sessions",
    "django.contrib.staticfiles",
    "django_rfc9068.DjangoRFC9068Config",
    "tests",
    "rest_framework",
]
AUTHENTICATION_BACKENDS = [
    "django_rfc9068.authentication.create_authentication_backend",
]
ROOT_URLCONF = "tests.urls"
SESSION_ENGINE = "django.contrib.sessions.backends.cache"
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django_rfc9068.middleware.create_token_refresh_middleware",
    "django.contrib.messages.middleware.MessageMiddleware",
]
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": ["tests/templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]
STATIC_URL = "/static/"
STATIC_ROOT = "static"

RFC9068_SCOPE: str = "openid profile email"
RFC9068_CLIENT_ID: str = "django-rfc9068"
# RFC9068_CLIENT_ID: str = "django-rfc9068-with-fast-expiry"
RFC9068_CLIENT_SECRET: str = "C3i5gVZcNmNQLelzYGkw3p1Rg8VWLmjm"
# RFC9068_CLIENT_SECRET: str = "W7XuuuwZCAa3PJkESqOSl56S7YL3hc6c"

# Either specify the discovery url or specify the urls below
RFC9068_DISCOVERY_URL: str = "http://localhost:8002/realms/django-rfc9068/.well-known/openid-configuration"
# RFC9068_AUTH_URL: str = "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/auth"
# RFC9068_TOKEN_URL: str = "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/token"
# RFC9068_JWKS_URL: str = "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/certs"
# RFC9068_END_SESSION_ENDPOINT: str = "http://localhost:8002/realms/django-rfc9068/protocol/openid-connect/logout"

RFC9068_ISSUER: str = "http://localhost:8002/realms/django-rfc9068"
RFC9068_AUDIENCE: str = "django-rfc9068"
RFC9068_POST_LOGOUT_REDIRECT_URI: str = "/admin/login/"
RFC9068_URLS_EXCLUDED_FROM_REFRESH: list[str | Pattern] = [
    "oidc_authentication_request",
    "oidc_authentication_callback",
    "oidc_authentication_logout",
    "admin:index",
    "admin:login",
    "admin:logout",
    "/",
    "/api/",
]
