"""The Alembic migrations build exactly the schema the models describe, and run both ways.

Tests build their tables straight from the models, so without this check a model change that
forgot its migration would pass every test and then fail on a real deployment. Runs on SQLite by
default and on PostgreSQL when JACKAL_TEST_MIGRATION_DATABASE_URL is set (CI sets it).
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import Enum, create_engine, inspect
from sqlmodel import SQLModel

import app.models  # noqa: F401  (register every table)

BACKEND = Path(__file__).resolve().parents[1]


@pytest.fixture
def database_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    url = os.environ.get("JACKAL_TEST_MIGRATION_DATABASE_URL") or f"sqlite:///{tmp_path}/m.db"
    monkeypatch.setenv("JACKAL_DATABASE_URL", url)
    yield url
    if not url.startswith("sqlite"):
        # Leave the shared server database empty for the next run.
        command.downgrade(_config(), "base")


def _config() -> Config:
    cfg = Config(str(BACKEND / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND / "alembic"))
    return cfg


def _schema_diff(url: str) -> list[Any]:
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn, opts={"compare_type": True})
            return list(compare_metadata(ctx, SQLModel.metadata))
    finally:
        engine.dispose()


def test_migrations_match_the_models(database_url: str) -> None:
    command.upgrade(_config(), "head")
    assert _schema_diff(database_url) == []


def test_migrations_downgrade_to_empty_and_upgrade_again(database_url: str) -> None:
    command.upgrade(_config(), "head")
    command.downgrade(_config(), "base")
    engine = create_engine(database_url)
    try:
        left = set(inspect(engine).get_table_names()) - {"alembic_version"}
    finally:
        engine.dispose()
    assert left == set()
    command.upgrade(_config(), "head")
    assert _schema_diff(database_url) == []


def _model_enums() -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for table in SQLModel.metadata.sorted_tables:
        for column in table.columns:
            if isinstance(column.type, Enum) and column.type.name:
                found.setdefault(column.type.name, set()).update(column.type.enums)
    return found


def test_postgres_enum_types_carry_every_model_value(database_url: str) -> None:
    # compare_metadata doesn't compare enum members, and on PostgreSQL a member the migrations
    # forgot is a runtime failure the first time a row uses it.
    if not database_url.startswith("postgresql"):
        pytest.skip("enum types are a PostgreSQL concept; SQLite stores enums as text")
    command.upgrade(_config(), "head")
    engine = create_engine(database_url)
    try:
        in_db = {e["name"]: set(e["labels"]) for e in inspect(engine).get_enums()}  # type: ignore[attr-defined]
    finally:
        engine.dispose()
    assert in_db == _model_enums()
