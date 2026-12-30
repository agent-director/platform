"""Per-entity project bindings: which catalogue definitions a project can use.

A definition never carries a ``project_id``; availability is a binding row. Each
catalogue entity has its own ``project_<entity>_bindings`` table, declared as an
explicit class below and listed in ``BINDING_ENTITIES``.
"""

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, ClassVar

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Computed,
    ForeignKeyConstraint,
    Text,
    UniqueConstraint,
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
    Versioned,
    mixin_table_args,
)
from agent_director_db.enums import IntegrationAccess, enum_check
from agent_director_db.models import (  # noqa: F401 - registers the tables
    accounts,
    catalogue,
    policy,
)
from agent_director_db.models.catalogue import (
    owner_fk,
    register_tool_name,
    tool_name_checks,
)
from agent_director_db.models.config_schemas import (
    EmptyBindingConfig,
    IntegrationBindingConfig,
    register_config_schema,
)

_TABLE = re.compile(r"^project_([a-z][a-z_]*)_bindings$")


def entity_column(table: str) -> str:
    """Return the foreign key column of ``project_<entity>_bindings``."""
    match = _TABLE.fullmatch(table)
    if match is None:
        raise ValueError(f"{table!r} is not a project binding table")
    return f"{match.group(1)}_id"


def default_binding_name(slug: str, overridden_slug: str | None = None) -> str:
    """The name of a tool binding for which nobody chose one.

    It is the integration's ``slug``. An override takes the slug of the global it
    overrides (``overridden_slug``), so a block that requires the global finds it.
    """
    return slug if overridden_slug is None else overridden_slug


class BindingMixin(
    PrefixedIdPrimaryKey, OwnerScoped, Timestamps, Versioned, ImportProvenance
):
    """Columns and constraints of a ``project_<entity>_bindings`` table.

    A subclass names its table and the entity table it binds::

        class ProjectAgentBinding(BindingMixin, Base):
            __tablename__ = "project_agent_bindings"
            __binding_entity__ = "agents"

    The ``<entity>_id`` column is added here, from the table name. A project binds
    a definition once, unless the class sets ``__unique_entity__`` to false.
    """

    __tablename__: str
    __binding_entity__: ClassVar[str]
    __unique_entity__: ClassVar[bool] = True

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    auto_created: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    config: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False, server_default=text("'{}'::jsonb")
    )

    def __init_subclass__(cls, **kwargs: Any) -> None:
        # The entity column is named after the table, so it is added before the
        # declarative scan that ``Base.__init_subclass__`` runs next.
        setattr(
            cls, entity_column(cls.__tablename__), mapped_column(IdText, nullable=False)
        )
        super().__init_subclass__(**kwargs)

    @classmethod
    def _mixin_constraints(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        column = entity_column(cls.__tablename__)
        return (
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("project_id", "id"),
            *(
                (UniqueConstraint("project_id", column),)
                if cls.__unique_entity__
                else ()
            ),
            ForeignKeyConstraint(
                ["owner_id", "project_id"],
                ["projects.owner_id", "projects.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["owner_id", column],
                [f"{cls.__binding_entity__}.owner_id", f"{cls.__binding_entity__}.id"],
                ondelete="RESTRICT",
            ),
            CheckConstraint("jsonb_typeof(config) = 'object'", name="config_is_object"),
        )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return mixin_table_args(cls)


class ProjectIntegrationBinding(BindingMixin, Base):
    """An integration bound to a project, with its own settings and credential.

    A project may bind one integration several times, each time under another
    ``name``. ``access`` is stored and not enforced here. ``account_id`` is who the
    tool acts as: a binding without an account has no credential, and one with an
    account but no credential cannot be used. ``credential_set`` is generated, for a
    reader that may not know which credential it is.
    """

    __tablename__ = "project_integration_bindings"
    __binding_entity__ = "integrations"
    __unique_entity__ = False

    name: Mapped[str] = mapped_column(Text, nullable=False)
    access: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'read'")
    )

    account_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    credential_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    credential_set: Mapped[bool] = mapped_column(
        Boolean, Computed("credential_id IS NOT NULL", persisted=True), nullable=False
    )
    # The default is the canonical form of an empty ``IntegrationBindingConfig``,
    # so a row written without a config round-trips byte for byte.
    config: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True),
        nullable=False,
        server_default=text("""'{"settings": {}}'::jsonb"""),
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            UniqueConstraint("project_id", "name"),
            *tool_name_checks(),
            enum_check(IntegrationAccess, "access", name="access_values"),
            owner_fk("account_id", "outside_accounts"),
            owner_fk("credential_id", "credentials"),
        )


class ProjectLogicalModelBinding(BindingMixin, Base):
    __tablename__ = "project_logical_model_bindings"
    __binding_entity__ = "logical_models"


class ProjectInstructionProfileBinding(BindingMixin, Base):
    __tablename__ = "project_instruction_profile_bindings"
    __binding_entity__ = "instruction_profiles"


class ProjectVariantBinding(BindingMixin, Base):
    __tablename__ = "project_variant_bindings"
    __binding_entity__ = "variants"


class ProjectAgentBinding(BindingMixin, Base):
    __tablename__ = "project_agent_bindings"
    __binding_entity__ = "agents"


class ProjectBlockBinding(BindingMixin, Base):
    __tablename__ = "project_block_bindings"
    __binding_entity__ = "blocks"


class ProjectWorkflowBinding(BindingMixin, Base):
    __tablename__ = "project_workflow_bindings"
    __binding_entity__ = "workflows"


class ProjectOpenappaPolicyBinding(BindingMixin, Base):
    __tablename__ = "project_openappa_policy_bindings"
    __binding_entity__ = "openappa_policies"


class ProjectOpenappaBatteryBinding(BindingMixin, Base):
    __tablename__ = "project_openappa_battery_bindings"
    __binding_entity__ = "openappa_batteries"


BINDING_ENTITIES: Mapping[str, type[BindingMixin]] = MappingProxyType(
    {
        "integrations": ProjectIntegrationBinding,
        "logical_models": ProjectLogicalModelBinding,
        "instruction_profiles": ProjectInstructionProfileBinding,
        "variants": ProjectVariantBinding,
        "agents": ProjectAgentBinding,
        "blocks": ProjectBlockBinding,
        "workflows": ProjectWorkflowBinding,
        "openappa_policies": ProjectOpenappaPolicyBinding,
        "openappa_batteries": ProjectOpenappaBatteryBinding,
    }
)
"""Entity table name to the binding class of ``project_<entity>_bindings``.

Every binding class is listed here; the registry self-test compares it with the
binding tables on ``Base.metadata``.
"""

for _entity, _binding in BINDING_ENTITIES.items():
    register_config_schema(
        _binding,
        "config",
        IntegrationBindingConfig if _entity == "integrations" else EmptyBindingConfig,
    )
register_tool_name(ProjectIntegrationBinding)
