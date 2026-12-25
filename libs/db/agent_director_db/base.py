"""Declarative base, naming convention, and shared column mixins."""

from datetime import UTC, datetime
from typing import Any, ClassVar

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    MetaData,
    Table,
    Text,
    func,
    text,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    declared_attr,
    mapped_column,
)
from sqlalchemy.sql.schema import SchemaItem

from agent_director_db.ids import id_check_sql, make_id, prefix_for
from contracts import uids

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_N_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


# The times a row may hold. PostgreSQL also stores ``infinity`` and years that a
# Python ``datetime`` cannot, and one such value makes every read of its row fail.
# The first and last year Python has are left out too, because a session time zone
# can move a time at the edge out of its range.
EARLIEST_TIME = datetime(2, 1, 1, tzinfo=UTC)
END_OF_TIME = datetime(9999, 1, 1, tzinfo=UTC)

# The characters ``str.isspace`` calls whitespace, for a PostgreSQL bracket
# expression. ``[:space:]`` depends on the locale of the database, so the two would
# disagree on some of them.
WHITESPACE_SQL = (
    r"\u0009-\u000D\u001C-\u0020\u0085\u00A0\u1680\u2000-\u200A"
    r"\u2028\u2029\u202F\u205F\u3000"
)


def not_blank_sql(column: str) -> str:
    """The predicate that holds when ``column`` has a character that is not whitespace."""
    return f"{column} ~ '[^{WHITESPACE_SQL}]'"


def is_lowercase_sql(column: str) -> str:
    """The predicate that holds when ``column`` equals its ``str.lower``.

    The collation is built into PostgreSQL. The database's own would fold only
    ASCII letters under the ``C`` locale.
    """
    return f"{column} = lower({column} COLLATE pg_unicode_fast)"


def _representable_times(table: Table) -> CheckConstraint | None:
    """The CHECK that keeps every timestamp of ``table`` in the allowed years."""
    columns = sorted(
        column.name
        for column in table.c
        if isinstance(column.type, DateTime) and column.type.timezone
    )
    if not columns:
        return None
    first, last = EARLIEST_TIME.year, END_OF_TIME.year - 1
    return CheckConstraint(
        " AND ".join(
            f"EXTRACT(year FROM {column} AT TIME ZONE 'UTC') BETWEEN {first} AND {last}"
            for column in columns
        ),
        name="times_representable",
    )


class Base(DeclarativeBase):
    """The declarative base. It adds ``times_representable`` to every table."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        table = cls.__dict__.get("__table__")
        if isinstance(table, Table):
            check = _representable_times(table)
            if check is not None:
                table.append_constraint(check)


# The column type of every first-party id and of every column that holds one.
# Ids are ASCII, so the ``C`` collation orders them bytewise on every server
# locale, and the primary-key and foreign-key indexes serve ``ORDER BY id`` as
# written, without an ``id COLLATE "C"`` sort.
IdText = Text(collation="C")


def mixin_table_args(cls: type) -> tuple[SchemaItem, ...]:
    """Collect the table constraints declared by every mixin in ``cls``'s MRO.

    A model that needs its own ``__table_args__`` returns this tuple plus its own
    items, so mixin constraints are never silently dropped.
    """
    collected: list[SchemaItem] = []
    for klass in reversed(cls.__mro__):
        factory = klass.__dict__.get("_mixin_constraints")
        if factory is not None:
            collected.extend(factory.__func__(cls))
    return tuple(collected)


class _ConstraintMixin:
    """Merges the constraints of the mixins below into one ``__table_args__``."""

    @declared_attr.directive
    @classmethod
    def __table_args__(cls) -> tuple[SchemaItem, ...]:
        return mixin_table_args(cls)


def _declared_prefix(cls: type) -> str:
    """Resolve the id prefix of a model from its table name.

    ``id_prefix`` is an override for a table that ``agent_director_db.ids`` does
    not map. For a mapped table it must equal the mapped prefix.
    """
    table = getattr(cls, "__tablename__", None)
    override = getattr(cls, "id_prefix", None)
    try:
        mapped = prefix_for(table) if isinstance(table, str) else None
    except ValueError:
        mapped = None
    if mapped is not None:
        if override is not None and override != mapped:
            raise ValueError(
                f"{cls.__name__}: id_prefix {override!r} differs from the prefix "
                f"{mapped!r} registered for table {table!r}"
            )
        return mapped
    if not isinstance(override, str):
        raise TypeError(
            f"{cls.__name__} must set id_prefix: table {table!r} has no registered "
            "id prefix"
        )
    return override


class PrefixedIdPrimaryKey(_ConstraintMixin):
    """A TEXT primary key holding ``<id_prefix>-<cuid2>``.

    The prefix is the one ``agent_director_db.ids`` maps to the model's table.
    A model may set ``id_prefix``: it is required for a table that is not
    mapped, and must equal the mapped prefix for one that is. The id is
    generated client-side by ``make_id``, so the column has no server default,
    and a named ``id_format`` CHECK keeps stored ids in the format.
    """

    id_prefix: ClassVar[str]

    @declared_attr
    @classmethod
    def id(cls) -> Mapped[str]:
        prefix = _declared_prefix(cls)
        return mapped_column(IdText, primary_key=True, default=lambda: make_id(prefix))

    @classmethod
    def _mixin_constraints(cls) -> tuple[SchemaItem, ...]:
        return (
            CheckConstraint(
                id_check_sql("id", _declared_prefix(cls)), name="id_format"
            ),
        )


class OwnerScoped:
    """The owning principal of a row.

    The column carries no index of its own: a table declares
    ``UniqueConstraint("owner_id", "id")`` for the composite references that keep
    owners consistent, and that index serves every lookup by owner. A table with
    no such constraint declares an explicit ``ix_<table>_owner_id``.
    """

    @declared_attr
    @classmethod
    def owner_id(cls) -> Mapped[str]:
        return mapped_column(
            IdText,
            ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        )


class Timestamps:
    """``created_at`` and ``updated_at``, both set by the database on insert.

    ``updated_at`` advances on every ORM ``UPDATE`` that does not set it, and an
    explicit value (an import) wins. The column has no trigger, so a writer that
    uses raw SQL must set ``updated_at`` itself.
    """

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class Versioned:
    version: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("1")
    )

    @declared_attr.directive
    @classmethod
    def __mapper_args__(cls) -> dict[str, object]:
        return {"version_id_col": cls.version}


class Seeded(_ConstraintMixin):
    seed_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    seed_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    seed_content_hash: Mapped[str | None] = mapped_column(Text, nullable=True)

    @classmethod
    def _mixin_constraints(cls) -> tuple[SchemaItem, ...]:
        return (
            CheckConstraint(
                "(seed_key IS NULL AND seed_version IS NULL"
                " AND seed_content_hash IS NULL)"
                " OR (seed_key IS NOT NULL AND seed_version IS NOT NULL"
                " AND seed_content_hash IS NOT NULL)",
                name="seed_all_or_none",
            ),
        )


class ImportProvenance(_ConstraintMixin):
    origin: Mapped[str] = mapped_column(
        Text, nullable=False, default="native", server_default=text("'native'")
    )
    import_batch_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    imported_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    @classmethod
    def _mixin_constraints(cls) -> tuple[SchemaItem, ...]:
        return (
            CheckConstraint("origin IN ('native', 'import')", name="origin_values"),
            CheckConstraint(
                "(origin = 'native') = (import_batch_id IS NULL)",
                name="origin_batch_consistent",
            ),
            CheckConstraint(
                id_check_sql(
                    "import_batch_id", uids.FIRST_PARTY_PREFIXES["import_batch"]
                ),
                name="import_batch_id_format",
            ),
        )
