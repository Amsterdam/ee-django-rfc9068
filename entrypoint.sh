#!/usr/bin/env bash
set -eux

uv sync --locked
uv run ./manage.py collectstatic --no-input
uv run ./manage.py migrate
uv run ./manage.py createsuperuser --no-input --username ff74b3f3-f174-4a28-a059-f776d34ffbc1 --email admin@example.com || true

exec "$@"
