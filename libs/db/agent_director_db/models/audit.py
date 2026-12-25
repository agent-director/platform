"""Durable decision records and the audit trail. Both are append-only.

``decisions.subject_id`` and ``audit_events.project_id``, ``run_id`` and
``subject_id`` are pointers with a format ``CHECK`` and no foreign key, so a
record outlives the row it names (a deleted project, a reaped run). Every
foreign key a record does have is ``ON DELETE RESTRICT``, and nothing cascades
into the audit trail.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, declared_attr, mapped_column
from sqlalchemy.sql.schema import SchemaItem

from agent_director_db.base import (
    Base,
    IdText,
    ImportProvenance,
    OwnerScoped,
    PrefixedIdPrimaryKey,
    mixin_table_args,
    not_blank_sql,
)
from agent_director_db.enums import ACTOR_KIND, CLIENT_SURFACE, DECISION_KIND
from agent_director_db.ids import first_party_id_sql, id_check_sql
from agent_director_db.models.config_schemas import (
    AuditDetails,
    register_config_schema,
)
from contracts import uids


class Decision(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """A durable record of a decision about a subject. Append-only.

    ``project_id`` is empty for a global decision, which can name no run.
    ``subject_type`` holds a table name and ``subject_id`` an id of any
    first-party prefix; the pair is a pointer and has no foreign key. The
    prompt, the research and the long reasoning live outside the database where
    they are large, behind the ``*_object_key`` columns.
    """

    __tablename__ = "decisions"

    project_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    decision_kind: Mapped[str] = mapped_column(Text, nullable=False)
    subject_type: Mapped[str] = mapped_column(Text, nullable=False)
    subject_id: Mapped[str] = mapped_column(IdText, nullable=False)
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    actor_kind: Mapped[str] = mapped_column(Text, nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    surface: Mapped[str] = mapped_column(Text, nullable=False)
    run_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    prompt_object_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    reasoning: Mapped[str | None] = mapped_column(Text, nullable=True)
    research_object_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            # Not enforced while ``project_id`` is empty (a global decision).
            ForeignKeyConstraint(
                ["owner_id", "project_id"],
                ["projects.owner_id", "projects.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["project_id", "run_id"],
                ["runs.project_id", "runs.id"],
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            Index("ix_decisions_project_id_run_id", "project_id", "run_id"),
            UniqueConstraint("project_id", "id"),
            DECISION_KIND.check("decision_kind", name="decision_kind_values"),
            ACTOR_KIND.check("actor_kind", name="actor_kind_values"),
            CLIENT_SURFACE.check("surface", name="surface_values"),
            CheckConstraint(first_party_id_sql("subject_id"), name="subject_id_format"),
            CheckConstraint(not_blank_sql("reason"), name="reason_not_blank"),
            CheckConstraint(
                "((actor_kind = 'human') = (actor_user_id IS NOT NULL))",
                name="human_actor_has_user",
            ),
            # A composite foreign key is not enforced while ``project_id`` is empty.
            CheckConstraint(
                "run_id IS NULL OR project_id IS NOT NULL", name="run_needs_project"
            ),
        )


class AuditEvent(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """One entry of the audit trail. Append-only.

    ``project_id`` and ``run_id`` are format-checked pointers with no foreign
    key, so an entry survives the deletion of the project or the reaping of the
    run it names. ``subject_type`` holds a table name and ``subject_id`` an id of
    any first-party prefix. ``details`` is free-form but guarded: a key that
    names a credential and a URL with userinfo are rejected.
    """

    __tablename__ = "audit_events"

    project_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    event_type: Mapped[str] = mapped_column(Text, nullable=False)
    actor_kind: Mapped[str] = mapped_column(Text, nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    # A plain foreign key, not owner-consistent: the owner of an audit row is the
    # tenant of its subject, and the acting identity (a platform admin, a
    # break-glass session) can belong to another owner. An audit write must never
    # fail on an owner mismatch.
    actor_identity_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("user_identities.id", ondelete="RESTRICT"), nullable=True
    )
    surface: Mapped[str] = mapped_column(Text, nullable=False)
    subject_type: Mapped[str | None] = mapped_column(Text, nullable=True)
    subject_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False, server_default=text("'{}'::jsonb")
    )
    run_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            UniqueConstraint("owner_id", "id"),
            Index(
                "ix_audit_events_project_id_occurred_at", "project_id", "occurred_at"
            ),
            Index(
                "ix_audit_events_event_type_occurred_at", "event_type", "occurred_at"
            ),
            # The table is never purged, so without this the delete of an identity
            # scans the whole trail.
            Index("ix_audit_events_actor_identity_id", "actor_identity_id"),
            ACTOR_KIND.check("actor_kind", name="actor_kind_values"),
            CLIENT_SURFACE.check("surface", name="surface_values"),
            CheckConstraint(
                id_check_sql("project_id", uids.FIRST_PARTY_PREFIXES["project"]),
                name="project_id_format",
            ),
            CheckConstraint(
                id_check_sql("run_id", uids.FIRST_PARTY_PREFIXES["run"]),
                name="run_id_format",
            ),
            CheckConstraint(first_party_id_sql("subject_id"), name="subject_id_format"),
            CheckConstraint(
                "((actor_kind = 'human') = (actor_user_id IS NOT NULL))",
                name="human_actor_has_user",
            ),
            CheckConstraint(
                "jsonb_typeof(details) = 'object'", name="details_is_object"
            ),
        )


register_config_schema(AuditEvent, "details", AuditDetails)
