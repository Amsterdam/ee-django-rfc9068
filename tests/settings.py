SECRET_KEY = "can you keep a secret?"
DEBUG = True
USE_TZ = True
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
    }
}
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
    }
}
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.sites",
    "django_rfc9068",
]
ROOT_URLCONF = "tests.urls"
SESSION_ENGINE = "django.contrib.sessions.backends.cache"
MIDDLEWARE = []
