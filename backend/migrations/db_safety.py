"""Single source of truth for the database a migration runs against.

The application (``app.config``) and Alembic both load configuration through
pydantic-settings, which reads environment variables named exactly like the
settings fields. The only supported migration URL variable is therefore
``DATABASE_URL``.

Anything else (for example ``VA_DATABASE_URL``) is *silently ignored* by
pydantic-settings, which once let a downgrade run against the primary database
while the caller believed it targeted a test copy. This module makes that
impossible:

* :func:`resolve_url` refuses to run when a look-alike override is set.
* :func:`guard_destructive` refuses a downgrade (or an explicit ``drop``) on the
  primary database, and fails closed when the database cannot be identified.
"""

from __future__ import annotations

import os
import re
from typing import Iterable, Optional
from urllib.parse import urlsplit

from sqlalchemy.engine import make_url

# The one supported environment variable for the migration URL.
URL_ENV_VAR = "DATABASE_URL"

# Variables that look like an override but are NOT read by the settings loader.
# Refusing them turns a silent no-op into an explicit error.
UNSUPPORTED_OVERRIDE_PATTERN = re.compile(r"^(?:VA_|POSTGRES_|ALEMBIC_)?DATABASE_URL$")

# The primary (production / user) database name. Guarded against downgrades.
PRIMARY_DATABASE_NAME = "va_scanner"

# Databases that are identifiable-but-not-primary; anything else is allowed.
TEST_DATABASE_MARKERS = ("test", "guard", "migtest", "uat", "tmp", "temp", "disposable")


class MigrationUrlError(RuntimeError):
    """The migration URL configuration is ambiguous or unsupported."""


class UnsafeMigrationError(RuntimeError):
    """A destructive migration was requested against the primary database."""


def unsupported_overrides(environ: Optional[dict] = None) -> Iterable[str]:
    """Return look-alike override variables that are set but not honored."""

    env = os.environ if environ is None else environ
    for name in sorted(env):
        if name == URL_ENV_VAR:
            continue
        if UNSUPPORTED_OVERRIDE_PATTERN.match(name):
            yield name


def resolve_url(settings_url: str, environ: Optional[dict] = None) -> str:
    """Return the single URL a migration may use.

    Raises :class:`MigrationUrlError` when a look-alike variable is set so a
    caller can never believe it overrode the URL when it did not.
    """

    bad = list(unsupported_overrides(environ))
    if bad:
        raise MigrationUrlError(
            "Unsupported database URL override(s) set: "
            + ", ".join(bad)
            + f". Use {URL_ENV_VAR} instead; these variables are ignored by the "
            "settings loader and would silently run against the configured database."
        )
    return settings_url


def database_name(url: str) -> Optional[str]:
    """Return the database name of ``url`` (None when absent)."""

    try:
        return make_url(url).database or None
    except Exception:  # noqa: BLE001 - malformed URL: identity unknown
        try:
            return urlsplit(url).path.lstrip("/") or None
        except Exception:  # noqa: BLE001
            return None


def is_primary(url: str) -> bool:
    """True when ``url`` points at the primary database."""

    return database_name(url) == PRIMARY_DATABASE_NAME


def is_test_database(url: str) -> bool:
    """True when the database name looks like a disposable test database."""

    name = (database_name(url) or "").lower()
    return bool(name) and name != PRIMARY_DATABASE_NAME and any(
        marker in name for marker in TEST_DATABASE_MARKERS
    )


def guard_destructive(url: str, operation: str) -> None:
    """Refuse a destructive migration against the primary database.

    ``operation`` is the Alembic command (``downgrade``, ``drop`` ...). The
    guard fails closed: an unidentifiable database is treated as unsafe.
    """

    name = database_name(url)
    if name is None:
        raise UnsafeMigrationError(
            f"Refusing '{operation}': the target database could not be identified "
            f"from the configured URL. Use {URL_ENV_VAR} with an explicit database."
        )
    if name == PRIMARY_DATABASE_NAME:
        raise UnsafeMigrationError(
            f"Refusing '{operation}' against the primary database '{name}'. "
            "Destructive migration tests must use a disposable test database "
            f"(e.g. va_scanner_test) by setting {URL_ENV_VAR}."
        )
