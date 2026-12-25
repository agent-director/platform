"""Base metadata, naming convention, and mixins."""

import re
import time
from datetime import UTC, datetime
from typing import Any, cast

import pytest
from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    MetaData,
    String,
    Table,
    Text,
    UniqueConstraint,
    Uuid,
    inspect,
    text,
)
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column
from sqlalchemy.schema import CreateIndex, CreateTable

from agent_director_db.base import (
    NAMING_CONVENTION,
    Base,
    ImportProvenance,
    OwnerScoped,
    PrefixedIdPrimaryKey,
    Seeded,
    Timestamps,
    Versioned,
    mixin_table_args,
)
from agent_director_db.engine import create_sync
from agent_director_db.enums import TextEnum
from agent_director_db.ids import make_id
from contracts import uids

PG = postgresql.dialect()


class _TestBase(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class _Users(_TestBase):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(Text, primary_key=True)


class _Widget(
    PrefixedIdPrimaryKey,
    OwnerScoped,
    Timestamps,
    Versioned,
    Seeded,
    ImportProvenance,
    _TestBase,
):
    __tablename__ = "tasks"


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


def test_prefixed_id_primary_key_defaults_to_ids_matching_the_pattern() -> None:
    column = _table(_Widget).c.id
    assert column.primary_key
    assert isinstance(column.type, Text)
    assert column.default is not None
    generated = cast(Any, column.default).arg(None)
    assert re.fullmatch(uids.id_pattern("task"), generated)
    assert column.server_default is None
    check = next(
        c
        for c in _table(_Widget).constraints
        if isinstance(c, CheckConstraint) and c.name == "ck_tasks_id_format"
    )
    assert str(check.sqltext) == f"id ~ '{uids.id_pattern('task')}'"


def test_prefixed_id_primary_key_requires_a_registered_prefix() -> None:
    class _LocalBase(DeclarativeBase):
        metadata = MetaData(naming_convention=NAMING_CONVENTION)

    with pytest.raises(TypeError, match="id_prefix"):

        class _NoPrefix(PrefixedIdPrimaryKey, _LocalBase):
            __tablename__ = "no_prefix"

    with pytest.raises(ValueError, match="unregistered id prefix"):

        class _BadPrefix(PrefixedIdPrimaryKey, _LocalBase):
            __tablename__ = "bad_prefix"
            id_prefix = "nope"

    class _Override(PrefixedIdPrimaryKey, _LocalBase):
        __tablename__ = "unmapped_table"
        id_prefix = "mem"

    assert _table(_Override).c.id.default is not None


def test_a_mapped_table_with_a_mismatched_prefix_is_refused() -> None:
    class _LocalBase(DeclarativeBase):
        metadata = MetaData(naming_convention=NAMING_CONVENTION)

    with pytest.raises(ValueError, match="differs from the prefix"):

        class _Mismatch(PrefixedIdPrimaryKey, _LocalBase):
            __tablename__ = "tasks"
            id_prefix = "run"

    class _Same(PrefixedIdPrimaryKey, _LocalBase):
        __tablename__ = "tasks"
        id_prefix = "task"

    class _Binding(PrefixedIdPrimaryKey, _LocalBase):
        __tablename__ = "project_agent_bindings"

    check = next(
        c
        for c in _table(_Binding).constraints
        if isinstance(c, CheckConstraint) and c.name
    )
    assert "^binding-" in str(check.sqltext)


def test_owner_scoped_adds_a_non_null_fk_to_users_and_no_index_of_its_own() -> None:
    column = _table(_Widget).c.owner_id
    assert column.nullable is False
    foreign_key = next(iter(column.foreign_keys))
    assert foreign_key.target_fullname == "users.id"
    assert not _table(_Widget).indexes
    assert "CONSTRAINT fk_tasks_owner_id_users FOREIGN KEY(owner_id)" in _ddl(
        _table(_Widget)
    )


def test_id_columns_are_c_collated() -> None:
    table = _table(_Widget)
    for name in ("id", "owner_id", "import_batch_id"):
        assert cast(Any, table.c[name].type).collation == "C", name
    assert 'id TEXT COLLATE "C" NOT NULL' in _ddl(table)


def test_timestamps_are_timestamptz_with_now_defaults() -> None:
    for name in ("created_at", "updated_at"):
        column = _table(_Widget).c[name]
        assert column.nullable is False
        assert cast(Any, column.type).timezone is True
        assert "now()" in str(cast(Any, column.server_default).arg)


def test_the_base_limits_the_years_of_every_timestamptz_column() -> None:
    class _TimedBase(Base):
        __abstract__ = True
        metadata = MetaData(naming_convention=NAMING_CONVENTION)

    class _Timed(PrefixedIdPrimaryKey, Timestamps, _TimedBase):
        __tablename__ = "runs"

        ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
        naive: Mapped[datetime | None] = mapped_column(DateTime())

    class _Untimed(PrefixedIdPrimaryKey, _TimedBase):
        __tablename__ = "blocks"

    checks = {
        str(c.name): str(c.sqltext)
        for c in _table(_Timed).constraints
        if isinstance(c, CheckConstraint)
    }
    assert checks["ck_runs_times_representable"] == " AND ".join(
        f"EXTRACT(year FROM {column} AT TIME ZONE 'UTC') BETWEEN 2 AND 9998"
        for column in ("created_at", "ended_at", "updated_at")
    )
    assert "times_representable" not in _ddl(_table(_Untimed))


def test_versioned_uses_version_column_for_optimistic_locking() -> None:
    mapper = inspect(_Widget)
    assert mapper.version_id_col is _table(_Widget).c.version
    assert str(cast(Any, _table(_Widget).c.version.server_default).arg) == "1"


def test_mixin_constraints_are_merged_with_convention_names() -> None:
    ddl = _ddl(_table(_Widget))
    for name in (
        "ck_tasks_seed_all_or_none",
        "ck_tasks_origin_values",
        "ck_tasks_origin_batch_consistent",
        "ck_tasks_import_batch_id_format",
        "ck_tasks_id_format",
    ):
        assert f"CONSTRAINT {name} CHECK" in ddl
    assert len(mixin_table_args(_Widget)) == 5


def test_mixin_constraints_follow_only_the_mixins_in_use() -> None:
    class _LocalBase(DeclarativeBase):
        metadata = MetaData(naming_convention=NAMING_CONVENTION)

    class _OnlySeeded(PrefixedIdPrimaryKey, Seeded, _LocalBase):
        __tablename__ = "blocks"

    names = {c.name for c in _table(_OnlySeeded).constraints if c.name}
    assert "ck_blocks_seed_all_or_none" in names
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


def test_text_enum_accepts_wholly_uppercase_values_but_not_mixed_case() -> None:
    tiers = TextEnum("Tier", ["T0", "T1"])
    assert [member.value for member in tiers.enum] == ["T0", "T1"]
    assert str(tiers.check("tier", name="tier_values").sqltext) == (
        "tier IN ('T0', 'T1')"
    )
    mode = TextEnum("Mode", ["SHADOW", "WOULD_AUTO_MERGE"])
    assert mode.enum["SHADOW"] == "SHADOW"
    for bad in ("Shadow", "sHADOW", "T-0", "0T"):
        with pytest.raises(ValueError, match="invalid value"):
            TextEnum("Mode", ["ok", bad])
    # A column name stays lowercase.
    with pytest.raises(ValueError, match="column"):
        tiers.check("Tier", name="n")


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
        owner = make_id("user")
        with Session(engine) as session:
            session.add(_Users(id=owner))
            widget = _Widget(owner_id=owner)
            session.add(widget)
            session.commit()
            assert widget.version == 1
            assert widget.origin == "native"
            assert re.fullmatch(uids.id_pattern("task"), widget.id)
            widget.seed_key = "k"
            widget.seed_version = "1"
            widget.seed_content_hash = "h"
            session.commit()
            assert widget.version == 2
        for statement in (
            "INSERT INTO tasks (id, owner_id, seed_key) VALUES (:i, :o, 'only-key')",
            "INSERT INTO tasks (id, owner_id, origin) VALUES (:i, :o, 'bogus')",
            "INSERT INTO tasks (id, owner_id, origin) VALUES (:i, :o, 'import')",
            "INSERT INTO tasks (id, owner_id, import_batch_id) VALUES (:i, :o, :b)",
        ):
            with pytest.raises(IntegrityError), engine.begin() as connection:
                connection.execute(
                    text(statement),
                    {"i": make_id("task"), "o": owner, "b": make_id("import")},
                )
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO tasks (id, owner_id, origin, import_batch_id) "
                    "VALUES (:i, :o, 'import', :b)"
                ),
                {"i": make_id("task"), "o": owner, "b": make_id("import")},
            )
    finally:
        metadata.drop_all(engine)
        engine.dispose()


def test_an_orm_update_advances_updated_at_unless_it_is_set(db_env: Any) -> None:
    engine = create_sync(db_env.owner)
    metadata = _TestBase.metadata
    try:
        metadata.create_all(engine)
        owner = make_id("user")
        with Session(engine) as session:
            session.add(_Users(id=owner))
            widget = _Widget(owner_id=owner)
            session.add(widget)
            session.commit()
            created = widget.updated_at
            time.sleep(0.05)
            widget.seed_key, widget.seed_version = "k", "1"
            widget.seed_content_hash = "h"
            session.commit()
            advanced = widget.updated_at
            assert advanced > created
            imported = datetime(2020, 1, 1, tzinfo=UTC)
            widget.seed_content_hash = "other"
            widget.updated_at = imported
            session.commit()
            assert widget.updated_at == imported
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
        "INSERT INTO tasks (id, owner_id, seed_version) VALUES (:i, :o, 'v')",
        "INSERT INTO tasks (id, owner_id, seed_content_hash) VALUES (:i, :o, 'h')",
        "INSERT INTO tasks (id, owner_id, seed_key, seed_version) VALUES (:i, :o, 'k', 'v')",
        "INSERT INTO tasks (id, owner_id, seed_key, seed_content_hash) VALUES (:i, :o, 'k', 'h')",
        "INSERT INTO tasks (id, owner_id, seed_version, seed_content_hash) VALUES (:i, :o, 'v', 'h')",
        "INSERT INTO tasks (id, owner_id, origin, import_batch_id) VALUES (:i, :o, 'native', :b)",
    ],
)
def test_partial_seed_and_native_with_batch_are_rejected(
    db_env: Any, statement: str
) -> None:
    engine = create_sync(db_env.owner)
    metadata = _TestBase.metadata
    try:
        metadata.create_all(engine)
        owner = make_id("user")
        with engine.begin() as connection:
            connection.execute(text("INSERT INTO users (id) VALUES (:o)"), {"o": owner})
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(
                text(statement),
                {"i": make_id("task"), "o": owner, "b": make_id("import")},
            )
    finally:
        metadata.drop_all(engine)
        engine.dispose()


def test_fully_seeded_and_fully_unseeded_rows_are_accepted(db_env: Any) -> None:
    engine = create_sync(db_env.owner)
    metadata = _TestBase.metadata
    try:
        metadata.create_all(engine)
        owner = make_id("user")
        with engine.begin() as connection:
            connection.execute(text("INSERT INTO users (id) VALUES (:o)"), {"o": owner})
            connection.execute(
                text("INSERT INTO tasks (id, owner_id) VALUES (:i, :o)"),
                {"i": make_id("task"), "o": owner},
            )
            connection.execute(
                text(
                    "INSERT INTO tasks (id, owner_id, seed_key, seed_version,"
                    " seed_content_hash) VALUES (:i, :o, 'k', 'v', 'h')"
                ),
                {"i": make_id("task"), "o": owner},
            )
            count = connection.execute(text("SELECT count(*) FROM tasks")).scalar_one()
        assert count == 2
    finally:
        metadata.drop_all(engine)
        engine.dispose()
