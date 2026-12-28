"""Outside accounts: who an agent acts as in another service, and their areas.

An account is not a sign-in to the platform; those are in ``models/identity.py``.
``owner_id`` is the tenant that keeps the row, and ``represents_user_id`` the person
that a ``person`` account belongs to, who may be another user. The secret is not
here: a credential names its account.

A data area, such as work or personal, limits which projects may use an account
(``ProjectArea`` in ``models/identity.py``).
"""

from sqlalchemy import CheckConstraint, ForeignKey, Text, UniqueConstraint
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
from agent_director_db.enums import ACCOUNT_KIND
from agent_director_db.models.catalogue import (
    NAME_MAX,
    max_length_check,
    non_blank_check,
    owner_fk,
    slug_checks,
)
from agent_director_db.models.config_schemas import register_slug, register_text_guard


class DataArea(
    PrefixedIdPrimaryKey, OwnerScoped, Timestamps, Versioned, ImportProvenance, Base
):
    """A kind of data that is kept apart from others, such as work or personal."""

    __tablename__ = "data_areas"

    slug: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("owner_id", "slug"),
            *slug_checks(),
            non_blank_check("name"),
            max_length_check("name", NAME_MAX),
        )


class OutsideAccount(
    PrefixedIdPrimaryKey, OwnerScoped, Timestamps, Versioned, ImportProvenance, Base
):
    """An account in an outside service: a person's, a bot's or a service account.

    Of its own columns only ``slug`` and ``name`` can change. An account that moves to
    another area is a new account, so data that was read with the old one keeps its
    label.
    """

    __tablename__ = "outside_accounts"

    slug: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    provider: Mapped[str] = mapped_column(Text, nullable=False)
    kind: Mapped[str] = mapped_column(Text, nullable=False)
    represents_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    area_id: Mapped[str] = mapped_column(IdText, nullable=False)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("owner_id", "slug"),
            owner_fk("area_id", "data_areas"),
            *slug_checks(),
            *slug_checks("provider"),
            non_blank_check("name"),
            max_length_check("name", NAME_MAX),
            ACCOUNT_KIND.check("kind", name="kind_values"),
            CheckConstraint(
                "((kind = 'person') = (represents_user_id IS NOT NULL))",
                name="person_represents_a_user",
            ),
        )


for _model in (DataArea, OutsideAccount):
    register_slug(_model, "slug")
    register_text_guard(_model, "name")
register_slug(OutsideAccount, "provider")
