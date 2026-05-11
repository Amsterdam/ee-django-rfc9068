#!/usr/bin/env bash
set -eux

uv sync --locked
uv run ./manage.py migrate
uv run ./manage.py createsuperuser --no-input --username admin --email admin@example.com || true

exec "$@"
