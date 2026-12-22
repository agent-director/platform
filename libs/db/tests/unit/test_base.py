"""Base metadata, naming convention, mixins, and the UUIDv7 generator."""

import uuid
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from sqlalchemy import (
    CheckConstraint,
    Column,
    ForeignKey,
    MetaData,
    String,
    Table,
    UniqueConstraint,
    Uuid,
    inspect,
    text,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.schema import CreateIndex, CreateTable

from agent_director_db import base
from agent_director_db.base import (
    NAMING_CONVENTION,
    Base,
    ImportProvenance,
    OwnerScoped,
    Seeded,
    Timestamps,
    UUIDPrimaryKey,
    Versioned,
    mixin_table_args,
    uuid7,
)
from agent_director_db.engine import create_sync
from agent_director_db.enums import TextEnum

PG = postgresql.dialect()


class _TestBase(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class _Users(_TestBase):
    __tablename__ = "users"
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True)


class _Widget(
    UUIDPrimaryKey,
    OwnerScoped,
    Timestamps,
    Versioned,
    Seeded,
    ImportProvenance,
    _TestBase,
):
    __tablename__ = "widgets"


def _table(model: type[Any]) -> Table:
    return cast(Table, model.__table__)


def _ddl(table: Table) -> str:
    return str(CreateTable(table).compile(dialect=PG))


def test_base_uses_the_shared_naming_convention() -> None:
    assert Base.metadata.naming_convention == NAMING_CONVENTION


def test_naming_convention_names_every_constraint_kind() -> None:
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    parent = Table("parents", metadata, Column("id", Uuid, primary_key=True))
    child = Table(
        "children",
        metadata,
        Column("id", Uuid, primary_key=True),
        Column("parent_id", Uuid, ForeignKey("parents.id")),
        Column("slug", String),
        Column("label", String, index=True),
        UniqueConstraint("slug"),
        CheckConstraint("slug <> ''", name="slug_not_empty"),
    )

    ddl = _ddl(child)
    assert "CONSTRAINT pk_children PRIMARY KEY (id)" in ddl
    assert "CONSTRAINT fk_children_parent_id_parents FOREIGN KEY(parent_id)" in ddl
    assert "CONSTRAINT uq_children_slug UNIQUE (slug)" in ddl
    assert "CONSTRAINT ck_children_slug_not_empty CHECK" in ddl
    assert "CONSTRAINT pk_parents PRIMARY KEY (id)" in _ddl(parent)
    index = next(iter(child.indexes))
    assert "CREATE INDEX ix_children_label ON children (label)" in str(
        CreateIndex(index).compile(dialect=PG)
    )


def test_overlong_constraint_name_is_truncated_deterministically() -> None:
    def build() -> str:
        metadata = MetaData(naming_convention=NAMING_CONVENTION)
        table = Table(
            "a_table_with_a_rather_long_name",
            metadata,
            Column("id", Uuid, primary_key=True),
            CheckConstraint(
                "id IS NOT NULL", name="a_check_name_that_overflows_the_limit"
            ),
        )
        return _ddl(table)

    first, second = build(), build()
    assert first == second
    full = "ck_a_table_with_a_rather_long_name_a_check_name_that_overflows_the_limit"
    assert len(full.encode()) > 63
    assert full not in first
    constraint_name = next(
        token for token in first.replace("\n", " ").split() if token.startswith("ck_")
    )
    assert len(constraint_name.encode()) <= 63
    assert constraint_name.startswith("ck_a_table_with_a_rather_long_name_a_check")


def test_uuidv7_uses_the_standard_library_when_present(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sentinel = uuid.UUID(int=(7 << 76) | (0b10 << 62) | 1)
    monkeypatch.setattr(uuid, "uuid7", lambda: sentinel, raising=False)
    assert uuid7() == sentinel


def test_uuidv7_falls_back_to_vendored_generator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(uuid, "uuid7", raising=False)
    value = uuid7()
    assert value.version == 7
    assert value.variant == uuid.RFC_4122


def test_vendored_uuidv7_layout_and_randomness_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(uuid, "uuid7", raising=False)
    calls: list[int] = []

    def fake_urandom(size: int) -> bytes:
        calls.append(size)
        return b"\xff" * size

    monkeypatch.setattr(base.os, "urandom", fake_urandom)
    monkeypatch.setattr(base.time, "time_ns", lambda: 1_700_000_000_123 * 1_000_000)
    value = uuid7()

    assert calls == [10]
    assert value.int >> 80 == 1_700_000_000_123
    assert value.version == 7
    assert value.variant == uuid.RFC_4122
    assert value.int & ((1 << 62) - 1) == (1 << 62) - 1
    assert (value.int >> 64) & 0xFFF == 0xFFF


def test_vendored_uuidv7_is_time_ordered_across_milliseconds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(uuid, "uuid7", raising=False)
    stamps = iter([1_000, 2_000, 3_000])
    monkeypatch.setattr(base.time, "time_ns", lambda: next(stamps) * 1_000_000)
    values = [uuid7() for _ in range(3)]
    assert values == sorted(values)
    assert len({value.int for value in values}) == 3


def test_vendored_generator_matches_current_time() -> None:
    before = int(datetime.now(UTC).timestamp() * 1000)
    value = base._vendored_uuid7()
    after = int(datetime.now(UTC).timestamp() * 1000)
    assert before - 1 <= value.int >> 80 <= after + 1


def test_uuid_primary_key_defaults_to_version_7_uuids() -> None:
    column = _table(_Widget).c.id
    assert column.primary_key
    assert column.default is not None
    generated = cast(Any, column.default).arg(None)
    assert generated.version == 7
    assert column.server_default is not None
    assert str(cast(Any, column.server_default).arg) == "uuidv7()"


def test_owner_scoped_adds_indexed_non_null_fk_to_users() -> None:
    column = _table(_Widget).c.owner_id
    assert column.nullable is False
    foreign_key = next(iter(column.foreign_keys))
    assert foreign_key.target_fullname == "users.id"
    assert any(index.name == "ix_widgets_owner_id" for index in _table(_Widget).indexes)
    assert "CONSTRAINT fk_widgets_owner_id_users FOREIGN KEY(owner_id)" in _ddl(
        _table(_Widget)
    )


def test_timestamps_are_timestamptz_with_now_defaults() -> None:
    for name in ("created_at", "updated_at"):
        column = _table(_Widget).c[name]
        assert column.nullable is False
        assert cast(Any, column.type).timezone is True
        assert "now()" in str(cast(Any, column.server_default).arg)


def test_versioned_uses_version_column_for_optimistic_locking() -> None:
    mapper = inspect(_Widget)
    assert mapper.version_id_col is _table(_Widget).c.version
    assert str(cast(Any, _table(_Widget).c.version.server_default).arg) == "1"


def test_mixin_constraints_are_merged_with_convention_names() -> None:
    ddl = _ddl(_table(_Widget))
    for name in (
        "ck_widgets_seed_all_or_none",
        "ck_widgets_origin_values",
        "ck_widgets_origin_batch_consistent",
    ):
        assert f"CONSTRAINT {name} CHECK" in ddl
    assert len(mixin_table_args(_Widget)) == 3


def test_mixin_constraints_follow_only_the_mixins_in_use() -> None:
    class _LocalBase(DeclarativeBase):
        metadata = MetaData(naming_convention=NAMING_CONVENTION)

    class _OnlySeeded(UUIDPrimaryKey, Seeded, _LocalBase):
        __tablename__ = "only_seeded"

    names = {c.name for c in _table(_OnlySeeded).constraints if c.name}
    assert "ck_only_seeded_seed_all_or_none" in names
    assert not any("origin" in str(name) for name in names)


def test_text_enum_builds_enum_and_named_check() -> None:
    kind = TextEnum("Kind", ["alpha", "beta_2"])
    assert [member.value for member in kind.enum] == ["alpha", "beta_2"]
    assert kind.enum["ALPHA"] == "alpha"
    constraint = kind.check("kind", name="kind_values")
    assert str(constraint.sqltext) == "kind IN ('alpha', 'beta_2')"
    assert constraint.name == "kind_values"


@pytest.mark.parametrize("bad", ["Alpha", "a'b", "", "a b", "1a"])
def test_text_enum_rejects_values_unsafe_for_sql_literals(bad: str) -> None:
    with pytest.raises(ValueError, match="invalid value"):
        TextEnum("Kind", ["ok", bad])


def test_text_enum_rejects_empty_and_duplicate_sets_and_bad_columns() -> None:
    with pytest.raises(ValueError):
        TextEnum("Kind", [])
    with pytest.raises(ValueError):
        TextEnum("Kind", ["a", "a"])
    with pytest.raises(ValueError, match="column"):
        TextEnum("Kind", ["a"]).check("x; DROP", name="n")


def test_mixins_enforce_constraints_in_postgresql(db_env: Any) -> None:
    engine = create_sync(db_env.owner)
    metadata = _TestBase.metadata
    try:
        metadata.create_all(engine)
        owner = uuid.uuid4()
        with Session(engine) as session:
            session.add(_Users(id=owner))
            widget = _Widget(owner_id=owner)
            session.add(widget)
            session.commit()
            assert widget.version == 1
            assert widget.origin == "native"
            assert widget.id.version == 7
            widget.seed_key = "k"
            widget.seed_version = "1"
            widget.seed_content_hash = "h"
            session.commit()
            assert widget.version == 2
        with engine.connect() as connection:
            server_id = connection.execute(text("SELECT uuidv7()")).scalar_one()
            assert server_id.version == 7
        for statement in (
            "INSERT INTO widgets (owner_id, seed_key) VALUES (:o, 'only-key')",
            "INSERT INTO widgets (owner_id, origin) VALUES (:o, 'bogus')",
            "INSERT INTO widgets (owner_id, origin) VALUES (:o, 'import')",
            "INSERT INTO widgets (owner_id, import_batch_id) VALUES (:o, :b)",
        ):
            with pytest.raises(IntegrityError), engine.begin() as connection:
                connection.execute(text(statement), {"o": owner, "b": uuid.uuid4()})
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO widgets (owner_id, origin, import_batch_id) "
                    "VALUES (:o, 'import', :b)"
                ),
                {"o": owner, "b": uuid.uuid4()},
            )
    finally:
        metadata.drop_all(engine)
        engine.dispose()


def test_text_enum_check_renders_a_convention_named_constraint() -> None:
    kind = TextEnum("Kind", ["alpha", "beta"])
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    table = Table(
        "things",
        metadata,
        Column("kind", String),
        kind.check("kind", name="kind_values"),
    )
    assert "CONSTRAINT ck_things_kind_values CHECK (kind IN ('alpha', 'beta'))" in _ddl(
        table
    )


@pytest.mark.parametrize(
    "statement",
    [
        "INSERT INTO widgets (owner_id, seed_version) VALUES (:o, 'v')",
        "INSERT INTO widgets (owner_id, seed_content_hash) VALUES (:o, 'h')",
        "INSERT INTO widgets (owner_id, seed_key, seed_version) VALUES (:o, 'k', 'v')",
        "INSERT INTO widgets (owner_id, seed_key, seed_content_hash) VALUES (:o, 'k', 'h')",
        "INSERT INTO widgets (owner_id, seed_version, seed_content_hash) VALUES (:o, 'v', 'h')",
        "INSERT INTO widgets (owner_id, origin, import_batch_id) VALUES (:o, 'native', :b)",
    ],
)
def test_partial_seed_and_native_with_batch_are_rejected(
    db_env: Any, statement: str
) -> None:
    engine = create_sync(db_env.owner)
    metadata = _TestBase.metadata
    try:
        metadata.create_all(engine)
        owner = uuid.uuid4()
        with engine.begin() as connection:
            connection.execute(text("INSERT INTO users (id) VALUES (:o)"), {"o": owner})
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(text(statement), {"o": owner, "b": uuid.uuid4()})
    finally:
        metadata.drop_all(engine)
        engine.dispose()


def test_fully_seeded_and_fully_unseeded_rows_are_accepted(db_env: Any) -> None:
    engine = create_sync(db_env.owner)
    metadata = _TestBase.metadata
    try:
        metadata.create_all(engine)
        owner = uuid.uuid4()
        with engine.begin() as connection:
            connection.execute(text("INSERT INTO users (id) VALUES (:o)"), {"o": owner})
            connection.execute(
                text("INSERT INTO widgets (owner_id) VALUES (:o)"), {"o": owner}
            )
            connection.execute(
                text(
                    "INSERT INTO widgets (owner_id, seed_key, seed_version,"
                    " seed_content_hash) VALUES (:o, 'k', 'v', 'h')"
                ),
                {"o": owner},
            )
            count = connection.execute(
                text("SELECT count(*) FROM widgets")
            ).scalar_one()
        assert count == 2
    finally:
        metadata.drop_all(engine)
        engine.dispose()
