"""Declarative base, naming convention, and shared column mixins."""

import os
import time
import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    MetaData,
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

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_N_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def _vendored_uuid7() -> uuid.UUID:
    """RFC 9562 UUIDv7: 48-bit Unix millisecond timestamp plus 74 random bits."""
    timestamp_ms = time.time_ns() // 1_000_000
    randomness = int.from_bytes(os.urandom(10), "big")
    rand_a = (randomness >> 62) & 0xFFF
    rand_b = randomness & ((1 << 62) - 1)
    value = (
        ((timestamp_ms & ((1 << 48) - 1)) << 80)
        | (0x7 << 76)
        | (rand_a << 64)
        | (0b10 << 62)
        | rand_b
    )
    return uuid.UUID(int=value)


def uuid7() -> uuid.UUID:
    """Return a version-7 UUID, preferring the standard library when it has one."""
    native = getattr(uuid, "uuid7", None)
    if native is not None:
        return native()
    return _vendored_uuid7()


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def mixin_table_args(cls: type) -> tuple[SchemaItem, ...]:
    """Collect the table constraints declared by every mixin in ``cls``'s MRO.

    A model that needs its own ``__table_args__`` returns this tuple plus its own
    items, so mixin constraints are never silently dropped.
    """
    collected: list[SchemaItem] = []
    for klass in reversed(cls.__mro__):
        factory = klass.__dict__.get("_mixin_constraints")
        if factory is not None:
            collected.extend(factory.__func__())
    return tuple(collected)


class _ConstraintMixin:
    """Merges the constraints of the mixins below into one ``__table_args__``."""

    @declared_attr.directive
    @classmethod
    def __table_args__(cls) -> tuple[SchemaItem, ...]:
        return mixin_table_args(cls)


class UUIDPrimaryKey:
    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True,
        default=uuid7,
        server_default=text("uuidv7()"),
    )


class OwnerScoped:
    @declared_attr
    @classmethod
    def owner_id(cls) -> Mapped[uuid.UUID]:
        return mapped_column(
            ForeignKey("users.id"),
            nullable=False,
            index=True,
        )


class Timestamps:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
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

    @staticmethod
    def _mixin_constraints() -> tuple[SchemaItem, ...]:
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
    import_batch_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
    imported_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    @staticmethod
    def _mixin_constraints() -> tuple[SchemaItem, ...]:
        return (
            CheckConstraint("origin IN ('native', 'import')", name="origin_values"),
            CheckConstraint(
                "(origin = 'native') = (import_batch_id IS NULL)",
                name="origin_batch_consistent",
            ),
        )
