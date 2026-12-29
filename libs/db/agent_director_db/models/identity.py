"""Identity schema: users, surface identities, projects, their members, areas and repos.

``users`` is the owner principal and carries no ``owner_id``. Every other row is
scoped to the owner that holds it, and every reference between owner-scoped rows
is a composite foreign key on ``(owner_id, ...)``, so no row can point at another
tenant's row.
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
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, declared_attr, mapped_column
from sqlalchemy.sql.schema import SchemaItem

from agent_director_db.base import (
    WHITESPACE_SQL,
    Base,
    IdText,
    ImportProvenance,
    OwnerScoped,
    PrefixedIdPrimaryKey,
    Timestamps,
    Versioned,
    is_lowercase_sql,
    mixin_table_args,
)
from agent_director_db.enums import (
    PLATFORM_ROLE,
    PROJECT_ROLE,
    PROJECT_STATE,
    USER_IDENTITY_SURFACE,
    WORKFLOW_PROFILE,
)
from agent_director_db.ids import not_an_id_sql
from agent_director_db.models.config_schemas import (
    ValidationPipeline,
    clone_url_is_valid,
    register_config_schema,
    register_login,
    register_slug,
    register_text_rule,
)

_SLUG_FORMAT = "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'"
# Not empty, no whitespace at either end, and no ``/``: ``<owner login>/<slug>``
# names a project.
_LOGIN_FORMAT = f"login ~ '^[^{WHITESPACE_SQL}/]([^/]*[^{WHITESPACE_SQL}/])?$'"
_EXTERNAL_ID_TRIMMED = f"external_id ~ '^[^{WHITESPACE_SQL}](.*[^{WHITESPACE_SQL}])?$'"
_TAILNET_NORMAL_FORM = (
    f"{is_lowercase_sql('tailnet')} AND tailnet ~ '^[^{WHITESPACE_SQL}]+$'"
    r" AND tailnet !~ '\.$'"
)
_CLONE_URL_NO_QUERY_OR_CONTROL = (
    rf"clone_url !~ '[?#\\{WHITESPACE_SQL}\u0001-\u001F\u007F-\u009F]'"
)


class User(PrefixedIdPrimaryKey, Timestamps, Versioned, ImportProvenance, Base):
    """A platform user; the owner principal, so it has no ``owner_id``."""

    __tablename__ = "users"

    login: Mapped[str] = mapped_column(Text, nullable=False)
    display_name: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    is_break_glass: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    platform_role: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'viewer'")
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            UniqueConstraint("login"),
            CheckConstraint(is_lowercase_sql("login"), name="login_lowercase"),
            CheckConstraint(_LOGIN_FORMAT, name="login_format"),
            CheckConstraint(not_an_id_sql("login"), name="login_not_an_id"),
            PLATFORM_ROLE.check("platform_role", name="platform_role_values"),
        )


class UserIdentity(
    PrefixedIdPrimaryKey, OwnerScoped, Timestamps, ImportProvenance, Base
):
    """An external identity on a client surface that maps to one platform user.

    ``owner_id`` is the principal that owns the row; ``user_id`` is the user the
    identity maps to. The two are independent: one owner holds identities for
    several users, so no constraint ties them together.
    """

    __tablename__ = "user_identities"

    user_id: Mapped[str] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    surface: Mapped[str] = mapped_column(Text, nullable=False)
    external_id: Mapped[str] = mapped_column(Text, nullable=False)
    tailnet: Mapped[str | None] = mapped_column(Text, nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint(
                "surface", "tailnet", "external_id", postgresql_nulls_not_distinct=True
            ),
            USER_IDENTITY_SURFACE.check("surface", name="surface_values"),
            CheckConstraint(
                "surface NOT IN ('tailscale', 'cli') OR "
                + is_lowercase_sql("external_id"),
                name="external_id_normalized",
            ),
            CheckConstraint(_EXTERNAL_ID_TRIMMED, name="external_id_trimmed"),
            CheckConstraint(_TAILNET_NORMAL_FORM, name="tailnet_normal_form"),
            CheckConstraint(
                "((surface = 'tailscale') = (tailnet IS NOT NULL))",
                name="tailnet_iff_tailscale",
            ),
        )


class Project(
    PrefixedIdPrimaryKey, OwnerScoped, Timestamps, Versioned, ImportProvenance, Base
):
    """A project: the unit that tasks, runs and bindings belong to."""

    __tablename__ = "projects"

    slug: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    state: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'active'")
    )
    archived_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    goals: Mapped[str | None] = mapped_column(Text, nullable=True)
    validation_pipeline: Mapped[list[dict[str, str]]] = mapped_column(
        JSONB(none_as_null=True), nullable=False, server_default=text("'[]'::jsonb")
    )
    default_workflow_profile: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'full'")
    )
    auto_advance_questions_to_research: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    auto_advance_research_to_design: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )
    auto_advance_design_to_outline: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    auto_advance_outline_to_implement: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("owner_id", "slug"),
            CheckConstraint(_SLUG_FORMAT, name="slug_format"),
            CheckConstraint(not_an_id_sql("slug"), name="slug_not_an_id"),
            PROJECT_STATE.check("state", name="state_values"),
            CheckConstraint(
                "((state = 'archived') = (archived_at IS NOT NULL))",
                name="archived_at_matches_state",
            ),
            CheckConstraint(
                "jsonb_typeof(validation_pipeline) = 'array'",
                name="validation_pipeline_is_array",
            ),
            WORKFLOW_PROFILE.check(
                "default_workflow_profile", name="default_workflow_profile_values"
            ),
        )


class ProjectMember(OwnerScoped, Timestamps, ImportProvenance, Base):
    """A user's role in a project. A join table, so it has no id."""

    __tablename__ = "project_members"

    project_id: Mapped[str] = mapped_column(IdText, primary_key=True)
    user_id: Mapped[str] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), primary_key=True
    )
    role: Mapped[str] = mapped_column(Text, nullable=False)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            ForeignKeyConstraint(
                ["owner_id", "project_id"],
                ["projects.owner_id", "projects.id"],
                ondelete="RESTRICT",
            ),
            PROJECT_ROLE.check("role", name="role_values"),
            Index("ix_project_members_owner_id", "owner_id"),
        )


class ProjectArea(OwnerScoped, Timestamps, ImportProvenance, Base):
    """An area whose accounts a project may use. A join table, so it has no id.

    A project without a row can bind no account. More than one row makes a mixed
    project, whose tools may read in one area and write in another.
    """

    __tablename__ = "project_areas"

    project_id: Mapped[str] = mapped_column(IdText, primary_key=True)
    area_id: Mapped[str] = mapped_column(IdText, primary_key=True)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            ForeignKeyConstraint(
                ["owner_id", "project_id"],
                ["projects.owner_id", "projects.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["owner_id", "area_id"],
                ["data_areas.owner_id", "data_areas.id"],
                ondelete="RESTRICT",
            ),
            Index("ix_project_areas_owner_id", "owner_id"),
        )


class RepoBinding(
    PrefixedIdPrimaryKey, OwnerScoped, Timestamps, Versioned, ImportProvenance, Base
):
    """A repository bound to a project; an ordered set per project."""

    __tablename__ = "repo_bindings"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    slug: Mapped[str] = mapped_column(Text, nullable=False)
    clone_url: Mapped[str] = mapped_column(Text, nullable=False)
    default_branch: Mapped[str] = mapped_column(Text, nullable=False)
    role_label: Mapped[str | None] = mapped_column(Text, nullable=True)
    position: Mapped[int] = mapped_column(Integer, nullable=False)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            ForeignKeyConstraint(
                ["owner_id", "project_id"],
                ["projects.owner_id", "projects.id"],
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("project_id", "id"),
            UniqueConstraint("project_id", "slug"),
            UniqueConstraint(
                "project_id", "position", deferrable=True, initially="DEFERRED"
            ),
            CheckConstraint(_SLUG_FORMAT, name="slug_format"),
            CheckConstraint(not_an_id_sql("slug"), name="slug_not_an_id"),
            CheckConstraint("clone_url ~ '^(https|ssh)://'", name="clone_url_scheme"),
            CheckConstraint(
                "clone_url !~ '^https://[^/?#]*@'"
                " AND clone_url !~ '^ssh://[^/?#]*:[^/?#]*@'",
                name="clone_url_no_credentials",
            ),
            CheckConstraint(
                _CLONE_URL_NO_QUERY_OR_CONTROL, name="clone_url_no_query_or_control"
            ),
        )


register_login(User, "login")
register_slug(Project, "slug")
register_slug(RepoBinding, "slug")
register_text_rule(RepoBinding, "clone_url", "clone URL", clone_url_is_valid)
register_config_schema(Project, "validation_pipeline", ValidationPipeline)
