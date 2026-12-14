"""Alembic environment configuration."""

from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from app.config import settings
from app.models.base import Base
from migrations.db_safety import guard_destructive, resolve_url
from app.models import (  # noqa: F401 — ensure tables are registered in metadata
    Asset,
    AssessmentCampaign,
    CampaignTarget,
    ScanArtifact,
    ScanEvent,
    ScanHost,
    ScanJob,
    ScanPort,
    ScanScriptResult,
    User,
)

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# The single explicit URL: settings.DATABASE_URL (env var DATABASE_URL).
# resolve_url() rejects look-alike overrides such as VA_DATABASE_URL instead of
# silently ignoring them.
_migration_url = resolve_url(settings.DATABASE_URL)

# Refuse destructive commands (downgrade/drop) against the primary database.
# ``cmd_opts.cmd`` is either the Alembic command function or the tuple
# ``(function, positional_args, optional_args)`` (e.g. alembic.command.downgrade).
_cmd = getattr(getattr(config, "cmd_opts", None), "cmd", None)
if isinstance(_cmd, (tuple, list)) and _cmd:
    _cmd = _cmd[0]
_alembic_command = getattr(_cmd, "__name__", "") if callable(_cmd) else str(_cmd or "")
if _alembic_command in {"downgrade", "drop"}:
    guard_destructive(_migration_url, _alembic_command)

config.set_main_option("sqlalchemy.url", _migration_url.replace("%", "%%"))

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    context.configure(
        url=config.get_main_option("sqlalchemy.url"),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection, target_metadata=target_metadata, compare_type=True
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
