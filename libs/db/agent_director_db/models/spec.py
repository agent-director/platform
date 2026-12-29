"""Specification ladder schema: tasks, artifacts, approvals, phase transitions.

Every row is owned by a project, so each table carries ``project_id`` and
references its parents through ``(project_id, <parent>_id)``: a child can never
point at a parent in another project. ``(owner_id, project_id)`` references
``projects (owner_id, id)``, so the owner of every row is the owner of its
project. Artifacts, phases, approvals and transitions are append-only; the
revision that creates them installs the triggers and grants.
"""

from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, declared_attr, mapped_column
from sqlalchemy.sql.schema import SchemaItem

from agent_director_db.base import (
    Base,
    IdText,
    ImportProvenance,
    OwnerScoped,
    PrefixedIdPrimaryKey,
    Timestamps,
    Versioned,
    mixin_table_args,
)
from agent_director_db.enums import (
    ACTOR_KIND,
    APPROVAL_ACTION,
    APPROVER_KIND,
    ARTIFACT_CLASS,
    ARTIFACT_KIND,
    AUTO_ADVANCE_BASIS,
    CHANGE_CLASS,
    CLIENT_SURFACE,
    DOOR_CLASS,
    LADDER_PHASE,
    TASK_ORIGIN,
    WORKFLOW_PROFILE,
)
from agent_director_db.ids import not_an_id_sql
from agent_director_db.models.config_schemas import register_slug

_SLUG_FORMAT = "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'"
_OVERRIDE_COLUMNS = (
    "auto_advance_questions_to_research_override",
    "auto_advance_research_to_design_override",
    "auto_advance_design_to_outline_override",
    "auto_advance_outline_to_implement_override",
)
_ANY_OVERRIDE = " OR ".join(f"{column} IS NOT NULL" for column in _OVERRIDE_COLUMNS)


def _project_fk() -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["owner_id", "project_id"],
        ["projects.owner_id", "projects.id"],
        ondelete="RESTRICT",
    )


class Task(
    PrefixedIdPrimaryKey, OwnerScoped, Timestamps, Versioned, ImportProvenance, Base
):
    """A unit of work that climbs the specification ladder.

    The id is generated client-side (there is no server default), and a root task
    is its own lineage root, so the caller sets ``lineage_root_id`` to the same
    id in the same ``INSERT``; a raw SQL insert must pass ``id`` explicitly.
    ``task_origin`` is the :class:`~agent_director_db.enums.TaskOrigin`; the
    ``origin`` column is the import provenance every record carries.

    A parent must be inserted before its children, in an earlier statement or
    earlier in the same multi-row INSERT or flush; a child that comes first is
    rejected with 23503.
    """

    __tablename__ = "tasks"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    title: Mapped[str] = mapped_column(Text, nullable=False)
    task_origin: Mapped[str] = mapped_column(Text, nullable=False)
    workflow_profile: Mapped[str] = mapped_column(Text, nullable=False)
    workflow_profile_overridden_by_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    parent_task_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    lineage_root_id: Mapped[str] = mapped_column(IdText, nullable=False)
    change_class: Mapped[str | None] = mapped_column(Text, nullable=True)
    auto_advance_questions_to_research_override: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True
    )
    auto_advance_research_to_design_override: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True
    )
    auto_advance_design_to_outline_override: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True
    )
    auto_advance_outline_to_implement_override: Mapped[bool | None] = mapped_column(
        Boolean, nullable=True
    )
    auto_advance_overridden_by_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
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
                ["project_id", "parent_task_id"],
                ["tasks.project_id", "tasks.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["project_id", "lineage_root_id"],
                ["tasks.project_id", "tasks.id"],
                ondelete="RESTRICT",
                deferrable=True,
                initially="DEFERRED",
            ),
            UniqueConstraint("owner_id", "id"),
            Index("ix_tasks_project_id_parent_task_id", "project_id", "parent_task_id"),
            Index(
                "ix_tasks_project_id_lineage_root_id", "project_id", "lineage_root_id"
            ),
            UniqueConstraint("project_id", "id"),
            # The target of a reference that must name a lineage root.
            UniqueConstraint("project_id", "id", "lineage_root_id"),
            TASK_ORIGIN.check("task_origin", name="task_origin_values"),
            WORKFLOW_PROFILE.check("workflow_profile", name="workflow_profile_values"),
            CHANGE_CLASS.check("change_class", name="change_class_values"),
            # The database cannot see whether a workflow is read-only, so this
            # check restricts light profiles by origin only. Enforcing that
            # external_event and schedule tasks use a light profile only for
            # read-only workflows is not implemented here and belongs to
            # standing task intake. A BEFORE UPDATE trigger on tasks blocks
            # downgrading external_event and schedule tasks from full.
            CheckConstraint(
                "workflow_profile = 'full' OR task_origin IN "
                "('operator', 'external_event', 'schedule')",
                name="light_profile_allowed_origin",
            ),
            CheckConstraint(
                "parent_task_id IS NOT NULL OR lineage_root_id = id",
                name="root_is_own_lineage_root",
            ),
            CheckConstraint(
                "parent_task_id IS DISTINCT FROM id", name="parent_is_not_self"
            ),
            CheckConstraint(
                f"(({_ANY_OVERRIDE}) = (auto_advance_overridden_by_user_id IS NOT NULL))",
                name="override_has_attribution",
            ),
        )


class SpecArtifact(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """One revision of a ladder artifact; a revision is a new ``seq``, never an edit.

    Append-only. The only permitted update records that the artifact was advanced
    past automatically (``auto_advanced`` false to true with its actor kind).
    """

    __tablename__ = "spec_artifacts"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    task_id: Mapped[str] = mapped_column(IdText, nullable=False)
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    artifact_class: Mapped[str] = mapped_column(Text, nullable=False)
    slug: Mapped[str] = mapped_column(Text, nullable=False)
    shadow_repo_path: Mapped[str] = mapped_column(Text, nullable=False)
    content_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    blob_object_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by_actor_kind: Mapped[str] = mapped_column(Text, nullable=False)
    created_by_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    auto_advanced: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    auto_advanced_actor_kind: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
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
                ["project_id", "task_id"],
                ["tasks.project_id", "tasks.id"],
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("project_id", "id"),
            # The target of a transition's gate: an artifact of the same task.
            UniqueConstraint("project_id", "task_id", "id"),
            UniqueConstraint("task_id", "seq"),
            ARTIFACT_KIND.check("kind", name="kind_values"),
            ARTIFACT_CLASS.check("artifact_class", name="artifact_class_values"),
            ACTOR_KIND.check(
                "created_by_actor_kind", name="created_by_actor_kind_values"
            ),
            ACTOR_KIND.check(
                "auto_advanced_actor_kind", name="auto_advanced_actor_kind_values"
            ),
            CheckConstraint(
                "artifact_class = 'result'", name="artifact_class_is_result"
            ),
            CheckConstraint(_SLUG_FORMAT, name="slug_format"),
            CheckConstraint(not_an_id_sql("slug"), name="slug_not_an_id"),
            CheckConstraint("seq BETWEEN 1 AND 99", name="seq_range"),
            CheckConstraint(
                "shadow_repo_path = task_id || '/' || lpad(seq::text, 2, '0')"
                " || '-' || kind || '-' || slug || '.md'",
                name="shadow_repo_path_format",
            ),
            CheckConstraint(
                "content_sha256 ~ '^[0-9a-f]{64}$'", name="content_sha256_format"
            ),
            CheckConstraint(
                "((created_by_actor_kind = 'human') = (created_by_user_id IS NOT NULL))",
                name="human_creator_has_user",
            ),
            CheckConstraint(
                "((auto_advanced) = (auto_advanced_actor_kind IS NOT NULL))",
                name="auto_advanced_has_actor",
            ),
        )


class SpecArtifactPhase(OwnerScoped, ImportProvenance, Base):
    """A phase of an outline artifact, from its typed frontmatter. No id."""

    __tablename__ = "spec_artifact_phases"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    artifact_id: Mapped[str] = mapped_column(IdText, primary_key=True)
    position: Mapped[int] = mapped_column(Integer, primary_key=True)
    change_class: Mapped[str] = mapped_column(Text, nullable=False)
    door_class: Mapped[str] = mapped_column(Text, nullable=False)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            _project_fk(),
            ForeignKeyConstraint(
                ["project_id", "artifact_id"],
                ["spec_artifacts.project_id", "spec_artifacts.id"],
                ondelete="RESTRICT",
            ),
            CHANGE_CLASS.check("change_class", name="change_class_values"),
            DOOR_CLASS.check("door_class", name="door_class_values"),
            Index("ix_spec_artifact_phases_owner_id", "owner_id"),
            Index(
                "ix_spec_artifact_phases_project_id_artifact_id",
                "project_id",
                "artifact_id",
            ),
        )


class SpecArtifactApproval(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """An approval of an artifact, or the revoke of one. Append-only.

    ``action`` says which. The approver of a human row is ``user_id``; a virtual
    developer has no identity here, so all of them are one approver. A revoke ends
    every approval the same approver made of the artifact up to and including its
    ``decided_at``, and needs one (a trigger). ``effective_spec_artifact_approvals``
    lists the approvals in force. It leaves out rows with ``origin = 'import'``:
    they are never fresh attestations, and an imported revoke withdraws nothing.
    """

    __tablename__ = "spec_artifact_approvals"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    artifact_id: Mapped[str] = mapped_column(IdText, nullable=False)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    actor_kind: Mapped[str] = mapped_column(Text, nullable=False)
    user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    surface: Mapped[str] = mapped_column(Text, nullable=False)
    decided_at: Mapped[datetime] = mapped_column(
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
                ["project_id", "artifact_id"],
                ["spec_artifacts.project_id", "spec_artifacts.id"],
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            Index(
                "ix_spec_artifact_approvals_project_id_artifact_id",
                "project_id",
                "artifact_id",
            ),
            APPROVAL_ACTION.check("action", name="action_values"),
            CLIENT_SURFACE.check("surface", name="surface_values"),
            APPROVER_KIND.check("actor_kind", name="actor_kind_values"),
            CheckConstraint(
                "((actor_kind = 'human') = (user_id IS NOT NULL))",
                name="human_has_user",
            ),
        )


class PhaseTransition(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """A move of a task from one ladder phase to another. Append-only.

    ``gated_artifact_id`` is an artifact of the same task. ``run_id`` names the run
    that made the move, when one did: a run of the same task, or a run of the
    project that has no task (a trigger).
    """

    __tablename__ = "phase_transitions"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    task_id: Mapped[str] = mapped_column(IdText, nullable=False)
    run_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    from_phase: Mapped[str] = mapped_column(Text, nullable=False)
    to_phase: Mapped[str] = mapped_column(Text, nullable=False)
    gated_artifact_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    auto_advanced: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    auto_advance_basis: Mapped[str | None] = mapped_column(Text, nullable=True)
    actor_kind: Mapped[str] = mapped_column(Text, nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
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
                ["project_id", "task_id"],
                ["tasks.project_id", "tasks.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["project_id", "task_id", "gated_artifact_id"],
                [
                    "spec_artifacts.project_id",
                    "spec_artifacts.task_id",
                    "spec_artifacts.id",
                ],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["project_id", "run_id"],
                ["runs.project_id", "runs.id"],
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            Index("ix_phase_transitions_project_id_run_id", "project_id", "run_id"),
            Index(
                "ix_phase_transitions_project_id_task_id_gated_artifact_id",
                "project_id",
                "task_id",
                "gated_artifact_id",
            ),
            LADDER_PHASE.check("from_phase", name="from_phase_values"),
            LADDER_PHASE.check("to_phase", name="to_phase_values"),
            AUTO_ADVANCE_BASIS.check(
                "auto_advance_basis", name="auto_advance_basis_values"
            ),
            ACTOR_KIND.check("actor_kind", name="actor_kind_values"),
            CheckConstraint(
                "((auto_advanced) = (auto_advance_basis IS NOT NULL))",
                name="auto_advanced_has_basis",
            ),
            # Publish is never auto-advanced by a project or task flag.
            CheckConstraint(
                "to_phase <> 'publish' OR NOT auto_advanced"
                " OR auto_advance_basis = 'graduation_6_7b'",
                name="publish_not_auto_advanced",
            ),
            CheckConstraint(
                "((actor_kind = 'human') = (actor_user_id IS NOT NULL))",
                name="human_actor_has_user",
            ),
        )


register_slug(SpecArtifact, "slug")
