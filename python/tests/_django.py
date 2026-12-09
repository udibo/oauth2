"""Django settings for the adapter tests, and a URLconf per test."""

from __future__ import annotations

import types
from collections.abc import Generator, Sequence
from contextlib import contextmanager
from typing import Any

import django
from django.conf import settings
from django.test.utils import override_settings

if not settings.configured:
    settings.configure(
        DEBUG=False,
        SECRET_KEY="udibo-oauth2-tests",
        ALLOWED_HOSTS=[
            "api.example.com",
            "auth.example.com",
            "app.example.com",
            "localhost",
            "testserver",
        ],
        ROOT_URLCONF="tests._django",
        MIDDLEWARE=["django.middleware.csrf.CsrfViewMiddleware"],
        INSTALLED_APPS=[],
        USE_TZ=True,
        DATABASES={},
    )
    django.setup()

urlpatterns: list[Any] = []


@contextmanager
def urls(patterns: Sequence[Any]) -> Generator[None]:
    """Serve ``patterns`` as the root URLconf for the block."""
    module = types.ModuleType("tests._django_urls")
    module.urlpatterns = list(patterns)  # type: ignore[attr-defined]
    with override_settings(ROOT_URLCONF=module):
        yield
