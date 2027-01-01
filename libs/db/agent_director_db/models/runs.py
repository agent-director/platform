"""Runs and their ordered event stream.

A run belongs to a project: ``(owner_id, project_id)`` references
``projects (owner_id, id)``, and the task, the fork parent and every event
reference their parents through ``(project_id, <parent>_id)``, so a row can never
point into another project. A run changes state while it executes; its events are
append-only.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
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
    Timestamps,
    mixin_table_args,
)
from agent_director_db.enums import RUN_STATUS, WORKFLOW_PROFILE
from agent_director_db.models.config_schemas import (
    RunEventRow,
    is_run_event_type,
    register_row_schema,
    register_text_rule,
    register_value_rule,
)
from contracts.run_events import is_node_path, is_run_object_key

# The inline payload cap, in bytes of the text form PostgreSQL gives the value; a
# larger payload or the encrypted detail of a failure is stored out of line and
# referenced through ``payload_object_key``. The stored size is no measure: it
# depends on whether the value was compressed already when the row was written,
# so a dump could hold a row that its restore refuses.
PAYLOAD_MAX_BYTES = 65536
_TERMINAL = " OR ".join(
    f"status = '{status}'" for status in ("succeeded", "failed", "cancelled")
)


def is_event_seq(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _project_fk() -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["owner_id", "project_id"],
        ["projects.owner_id", "projects.id"],
        ondelete="RESTRICT",
    )


class Run(PrefixedIdPrimaryKey, OwnerScoped, Timestamps, ImportProvenance, Base):
    """One execution of a workflow, or an interactive session, in a project.

    ``task_id`` is empty for an interactive run. ``parent_run_id`` points at the
    run this one was forked from, which must be stored first (a trigger), so
    parents never form a cycle. ``workflow_version`` is the definition's
    ``version`` at dispatch. State and position change as the run executes;
    identity, parentage and the workflow binding never do. Large state lives
    outside the database, behind ``state_object_key``.
    """

    __tablename__ = "runs"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    task_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    temporal_workflow_id: Mapped[str] = mapped_column(Text, nullable=False)
    temporal_run_id: Mapped[str] = mapped_column(Text, nullable=False)
    parent_run_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    workflow_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    workflow_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    workflow_profile: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'pending'")
    )
    current_node_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    state_object_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    ended_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    tainted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            _project_fk(),
            ForeignKeyConstraint(
                ["project_id", "task_id"],
                ["tasks.project_id", "tasks.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["project_id", "parent_run_id"],
                ["runs.project_id", "runs.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["owner_id", "workflow_id"],
                ["workflows.owner_id", "workflows.id"],
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            Index("ix_runs_project_id_parent_run_id", "project_id", "parent_run_id"),
            Index("ix_runs_project_id_task_id", "project_id", "task_id"),
            UniqueConstraint("project_id", "id"),
            UniqueConstraint("temporal_workflow_id", "temporal_run_id"),
            RUN_STATUS.check("status", name="status_values"),
            WORKFLOW_PROFILE.check("workflow_profile", name="workflow_profile_values"),
            CheckConstraint(
                "((workflow_id IS NULL) = (workflow_version IS NULL))",
                name="workflow_version_matches_workflow",
            ),
            CheckConstraint(
                "workflow_version IS NULL OR workflow_version >= 1",
                name="workflow_version_positive",
            ),
            CheckConstraint(
                "parent_run_id IS DISTINCT FROM id", name="parent_is_not_self"
            ),
            # A terminal status and an end time go together.
            CheckConstraint(
                f"(({_TERMINAL}) = (ended_at IS NOT NULL))",
                name="ended_at_matches_status",
            ),
        )


class RunEvent(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """One event of a run's ordered stream. Append-only.

    ``seq`` orders the stream from 1 (write-time validation refuses less, which
    no reader would return); allocating it without a collision is the writer's
    contract, and ``UNIQUE (run_id, seq)`` rejects a duplicate. Write-time
    validation holds ``event_type`` and ``payload`` to ``RUN_EVENT_PAYLOADS``
    (``contracts.run_events``), ``node_key`` to a node path, and
    ``payload_object_key`` and the objects that a payload names to object keys of
    this run. A payload above the inline cap or the encrypted detail of a failure
    is stored outside the database and named by ``payload_object_key``.
    """

    __tablename__ = "run_events"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    run_id: Mapped[str] = mapped_column(IdText, nullable=False)
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_type: Mapped[str] = mapped_column(Text, nullable=False)
    node_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False, server_default=text("'{}'::jsonb")
    )
    payload_object_key: Mapped[str | None] = mapped_column(Text, nullable=True)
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
            _project_fk(),
            ForeignKeyConstraint(
                ["project_id", "run_id"],
                ["runs.project_id", "runs.id"],
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("run_id", "seq"),
            Index("ix_run_events_project_id_run_id", "project_id", "run_id"),
            CheckConstraint(
                "jsonb_typeof(payload) = 'object'", name="payload_is_object"
            ),
            CheckConstraint(
                f"octet_length(payload::text) <= {PAYLOAD_MAX_BYTES}",
                name="payload_size",
            ),
        )


register_row_schema(
    RunEvent,
    ("payload",),
    RunEventRow,
    inputs=("event_type", "run_id", "payload_object_key"),
    validate_on_inputs=True,
)
register_value_rule(RunEvent, "seq", "positive integer", is_event_seq)
register_text_rule(RunEvent, "event_type", "run event type", is_run_event_type)
register_text_rule(RunEvent, "node_key", "node path", is_node_path)
register_text_rule(RunEvent, "payload_object_key", "run object key", is_run_object_key)
