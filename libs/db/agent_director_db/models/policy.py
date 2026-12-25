"""OpenAPPA policy and battery storage: definitions and their revision chains.

A policy or a battery is a catalogue definition (``models/catalogue.py``): owned by
a user, never carrying a ``project_id``, available to a project through a binding
row (``models/bindings.py``). The platform stores the inputs and a revision chain;
compiling them into an effective policy is the compiler's job, not the schema's.

Each definition has an append-only chain of revisions holding the TOML source and
its SHA-256. A revision number is the previous number plus one, and a revision is
published once, by stamping ``published_by_user_id`` and ``published_at``. The
current revision of a definition is a view over the published rows, never a
mutable pointer.
"""

from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Integer,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, declared_attr, mapped_column
from sqlalchemy.sql.schema import SchemaItem

from agent_director_db.base import (
    Base,
    IdText,
    ImportProvenance,
    OwnerScoped,
    PrefixedIdPrimaryKey,
    mixin_table_args,
)
from agent_director_db.enums import POLICY_LAYER
from agent_director_db.models.catalogue import CatalogueDefinition
from agent_director_db.models.config_schemas import register_slug, register_text_guard

POLICY_REVISIONS_TABLE = "openappa_policy_revisions"
BATTERY_REVISIONS_TABLE = "openappa_battery_revisions"
SHA256_MATCHES_SQL = (
    "toml_sha256 = encode(sha256(convert_to(toml_source, 'UTF8')), 'hex')"
)


def _owner_fk(column: str, target: str) -> ForeignKeyConstraint:
    """``(owner_id, <column>)`` references ``<target> (owner_id, id)``."""
    return ForeignKeyConstraint(
        ["owner_id", column],
        [f"{target}.owner_id", f"{target}.id"],
        ondelete="RESTRICT",
    )


def _revision_constraints(parent_column: str) -> tuple[SchemaItem, ...]:
    return (
        UniqueConstraint("owner_id", "id"),
        UniqueConstraint(parent_column, "revision"),
        ForeignKeyConstraint(
            ["published_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        CheckConstraint("revision >= 1", name="revision_positive"),
        CheckConstraint("toml_source <> ''", name="toml_source_not_empty"),
        CheckConstraint(SHA256_MATCHES_SQL, name="toml_sha256_matches"),
        # Both publish columns are set together, so a revision is published by
        # someone at some time or not at all.
        CheckConstraint(
            "((published_at IS NULL) = (published_by_user_id IS NULL))",
            name="published_together",
        ),
    )


class OpenappaBattery(CatalogueDefinition, Base):
    """A reusable bundle of policy text, optionally aimed at one integration.

    A global battery is one of the default read-only batteries shipped for the
    standard integrations.
    """

    __tablename__ = "openappa_batteries"

    integration_id: Mapped[str | None] = mapped_column(IdText, nullable=True)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (*mixin_table_args(cls), _owner_fk("integration_id", "integrations"))


class OpenappaPolicy(CatalogueDefinition, Base):
    """A policy at one layer: the global base, a project override or an agent override.

    The global base is the only global layer. An override is never global and
    reaches a project through a binding; an agent override names its agent.
    """

    __tablename__ = "openappa_policies"

    layer: Mapped[str] = mapped_column(Text, nullable=False)
    agent_id: Mapped[str | None] = mapped_column(IdText, nullable=True)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            _owner_fk("agent_id", "agents"),
            POLICY_LAYER.check("layer", name="layer_values"),
            CheckConstraint(
                "((layer = 'agent_override') = (agent_id IS NOT NULL))",
                name="agent_iff_agent_override",
            ),
            CheckConstraint(
                "((layer = 'global_base') = is_global)", name="global_iff_global_base"
            ),
        )


class _RevisionColumns(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance):
    """Columns every revision table shares. A revision is never updated.

    The one exception is the publish stamp, set once on a revision that has none.
    ``revision`` is a plain integer: a trigger requires it to be the previous
    number of the same definition plus one.
    """

    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    toml_source: Mapped[str] = mapped_column(Text, nullable=False)
    toml_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    published_by_user_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class OpenappaPolicyRevision(_RevisionColumns, Base):
    """One revision of a policy's TOML source. Append-only."""

    __tablename__ = POLICY_REVISIONS_TABLE

    policy_id: Mapped[str] = mapped_column(IdText, nullable=False)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            *_revision_constraints("policy_id"),
            _owner_fk("policy_id", "openappa_policies"),
        )


class OpenappaBatteryRevision(_RevisionColumns, Base):
    """One revision of a battery's TOML source. Append-only."""

    __tablename__ = BATTERY_REVISIONS_TABLE

    battery_id: Mapped[str] = mapped_column(IdText, nullable=False)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            *_revision_constraints("battery_id"),
            _owner_fk("battery_id", "openappa_batteries"),
        )


for _model in (OpenappaPolicy, OpenappaBattery):
    register_slug(_model, "slug")
    register_text_guard(_model, "name", "description")
