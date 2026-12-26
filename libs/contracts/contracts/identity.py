"""Users, identities, sessions, projects and memberships, and who may do what.

The permission matrix is meant to be the one source for the API, to enforce it,
and for the web interface, to hide controls by it. `effective_permissions` is the
only implementation of the rules that combine a role, an identity and a
capability ceiling.

Request models trim and normalise what they accept. Response models take what
the database holds, which can be older or wider than what a request may send.
"""

import re
from collections.abc import Mapping
from datetime import timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Any, Literal, Self, cast

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StringConstraints,
    ValidationInfo,
    field_validator,
    model_validator,
)
from pydantic.config import JsonDict

from contracts.conventions import PageQuery
from contracts.definitions import Slug
from contracts.uids import ProjectId, UserId, UserIdentityId

# Roles and permissions


class PlatformRole(StrEnum):
    """A user's role on the platform as a whole.

    A platform role grants nothing inside a project; a project needs a
    membership.
    """

    admin = "admin"
    operator = "operator"
    viewer = "viewer"


class ProjectRole(StrEnum):
    """A user's role in one project."""

    admin = "admin"
    member = "member"
    observer = "observer"


PLATFORM_ROLE_RANK: Mapping[PlatformRole, int] = MappingProxyType(
    {PlatformRole.viewer: 0, PlatformRole.operator: 1, PlatformRole.admin: 2}
)
"""Orders the platform roles. Compare roles by rank, never by declaration order."""

PROJECT_ROLE_RANK: Mapping[ProjectRole, int] = MappingProxyType(
    {ProjectRole.observer: 0, ProjectRole.member: 1, ProjectRole.admin: 2}
)
"""Orders the project roles. Compare roles by rank, never by declaration order."""


class IdentitySurface(StrEnum):
    """Where an identity comes from."""

    tailscale = "tailscale"
    cli = "cli"
    acp = "acp"
    slack = "slack"
    break_glass = "break_glass"


class Permission(StrEnum):
    """One thing a caller may do.

    `platform.*` and `session.view` come from the platform role. `project.*` and
    `approvals.decide` come from the role in that project, so holding a platform
    role never grants them.
    """

    session_view = "session.view"
    platform_users_view = "platform.users.view"
    platform_users_manage = "platform.users.manage"
    platform_memberships_manage = "platform.memberships.manage"
    platform_projects_list_all = "platform.projects.list_all"
    platform_projects_create = "platform.projects.create"
    platform_catalog_view = "platform.catalog.view"
    platform_catalog_manage = "platform.catalog.manage"
    platform_usage_view = "platform.usage.view"
    platform_admin_jobs_view = "platform.admin_jobs.view"
    platform_admin_jobs_manage = "platform.admin_jobs.manage"
    platform_legacy_config_manage = "platform.legacy_config.manage"
    project_view = "project.view"
    project_operate = "project.operate"
    project_usage_view = "project.usage.view"
    project_members_manage = "project.members.manage"
    project_manage = "project.manage"
    approvals_decide = "approvals.decide"


PLATFORM_ROLE_PERMISSIONS: Mapping[PlatformRole, frozenset[Permission]] = (
    MappingProxyType(
        {
            PlatformRole.admin: frozenset(
                {
                    Permission.session_view,
                    Permission.platform_users_view,
                    Permission.platform_users_manage,
                    Permission.platform_memberships_manage,
                    Permission.platform_projects_list_all,
                    Permission.platform_projects_create,
                    Permission.platform_catalog_view,
                    Permission.platform_catalog_manage,
                    Permission.platform_usage_view,
                    Permission.platform_admin_jobs_view,
                    Permission.platform_admin_jobs_manage,
                    Permission.platform_legacy_config_manage,
                }
            ),
            PlatformRole.operator: frozenset(
                {
                    Permission.session_view,
                    Permission.platform_users_view,
                    Permission.platform_catalog_view,
                    Permission.platform_catalog_manage,
                    Permission.platform_usage_view,
                }
            ),
            PlatformRole.viewer: frozenset(
                {Permission.session_view, Permission.platform_catalog_view}
            ),
        }
    )
)
"""What each platform role grants. No entry is a permission inside a project."""

PROJECT_ROLE_PERMISSIONS: Mapping[ProjectRole, frozenset[Permission]] = (
    MappingProxyType(
        {
            ProjectRole.admin: frozenset(
                {
                    Permission.project_view,
                    Permission.project_operate,
                    Permission.project_usage_view,
                    Permission.project_members_manage,
                    Permission.project_manage,
                    Permission.approvals_decide,
                }
            ),
            ProjectRole.member: frozenset(
                {
                    Permission.project_view,
                    Permission.project_operate,
                    Permission.project_usage_view,
                }
            ),
            ProjectRole.observer: frozenset({Permission.project_view}),
        }
    )
)
"""What each project role grants, in the project of the membership only."""

BREAK_GLASS_STRIPPED: frozenset[Permission] = frozenset(
    {
        Permission.platform_users_manage,
        Permission.platform_memberships_manage,
        Permission.project_members_manage,
        Permission.platform_admin_jobs_manage,
        Permission.platform_legacy_config_manage,
    }
)
"""The permissions a break-glass session never holds.

They are those that can create, raise or attest a role or identity, also through
an import that grants roles, and the one for the legacy configuration routes.
"""


class CapabilityCeiling(BaseModel):
    """The highest roles that the caller's Tailscale capability lets them use.

    A role above the ceiling counts as the ceiling for as long as the request
    comes from that device. The stored role does not change.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_platform_role: PlatformRole
    max_project_role: ProjectRole


NO_CAPABILITY = CapabilityCeiling(
    max_platform_role=PlatformRole.viewer, max_project_role=ProjectRole.observer
)
"""The ceiling of a Tailscale caller to whom no platform capability is granted."""


def effective_permissions(
    *,
    platform_role: PlatformRole,
    project_role: ProjectRole | None,
    surface: IdentitySurface,
    verified: bool,
    ceiling: CapabilityCeiling | None,
) -> frozenset[Permission]:
    """Return what a caller may do, in one project when `project_role` is given.

    `project_role` is None for a caller who is not a member, which leaves only
    the permissions of the platform role. The capability ceiling lowers each
    role. An unverified identity can only observe. A break-glass session loses
    `BREAK_GLASS_STRIPPED`. Only a verified identity that is not a break-glass
    session can decide approvals. Any `verified` other than `True` counts as
    unverified.

    The result does not consider whether the user is active: refuse an inactive
    user before calling this.

    Raises `ValueError` for an unknown surface, for a Tailscale identity without
    a ceiling and for any other identity with one. Pass `NO_CAPABILITY` for a
    Tailscale caller without a capability.
    """
    try:
        # A plain string that is no surface would otherwise count as one that
        # has neither a ceiling nor the limits of a break-glass session.
        surface = IdentitySurface(surface)
    except ValueError:
        raise ValueError("unknown identity surface") from None
    # A text such as "false" is truthy, so it must not pass as a verification.
    verified = verified is True
    if surface == IdentitySurface.tailscale:
        if ceiling is None:
            raise ValueError("a tailscale identity needs a capability ceiling")
    elif ceiling is not None:
        raise ValueError("only a tailscale identity has a capability ceiling")

    ceilings = [] if ceiling is None else [ceiling]
    if not verified:
        ceilings.append(NO_CAPABILITY)
    for limit in ceilings:
        platform_role = min(
            platform_role, limit.max_platform_role, key=PLATFORM_ROLE_RANK.__getitem__
        )
        if project_role is not None:
            project_role = min(
                project_role, limit.max_project_role, key=PROJECT_ROLE_RANK.__getitem__
            )

    granted = PLATFORM_ROLE_PERMISSIONS[platform_role]
    if project_role is not None:
        granted |= PROJECT_ROLE_PERMISSIONS[project_role]
    if surface == IdentitySurface.break_glass:
        granted -= BREAK_GLASS_STRIPPED
    # The clamp above already takes this permission from an unverified identity. The
    # check stays, so that a later change to the clamp cannot give it back.
    if not verified or surface == IdentitySurface.break_glass:
        granted -= {Permission.approvals_decide}
    return granted


# Field types of requests

# A type that trims its text is matched after trimming. Its pattern still allows
# whitespace at both ends, for clients that check the published schema before they
# send.
_NO_CONTROL = r"^\s*[^\x00-\x1f\x7f-\x9f]+\s*$"


# Characters that show nothing although `str.isprintable` accepts them: the
# default-ignorable code points of Unicode, and U+2800 BRAILLE PATTERN BLANK.
_BLANK = re.compile(
    r"[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180d\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]"
)


def _require_visible(value: str) -> str:
    """Refuse characters that show nothing, which make two names look the same.

    Different letters that look alike still pass.
    """
    if not value.isprintable() or _BLANK.search(value):
        raise ValueError("must not contain invisible characters")
    return value


def _require_length(value: str, limit: int) -> str:
    """Check the length again, because lowercasing can make a text longer."""
    if len(value) > limit:
        raise ValueError(f"must be at most {limit} characters once lowercased")
    return value


_LOGIN_LENGTH = 320
_EXTERNAL_ID_LENGTH = 256

# Both patterns refuse U+212A KELVIN SIGN, which lowercases to an ASCII `k`. A
# pattern is matched before the text is lowercased.
Login = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        min_length=1,
        max_length=_LOGIN_LENGTH,
        pattern=r"^\s*[^\s\x00-\x1f\x7f-\x9f/\u212a]+\s*$",
    ),
    AfterValidator(_require_visible),
    AfterValidator(lambda value: _require_length(value, _LOGIN_LENGTH)),
]
"""A login, trimmed and lowercased.

It holds no whitespace, control or invisible character and no `/`. A login with
the form of a platform id passes here. `createUser` refuses it with the error code
`login_reserved`, and `inviteMember` answers 204 as for every other login.
"""

Tailnet = Annotated[
    str,
    StringConstraints(
        max_length=253,
        pattern=(
            r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
            r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$"
        ),
    ),
]
"""The DNS name of a tailnet, in lower case and with at least one dot."""

ExternalId = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=_EXTERNAL_ID_LENGTH,
        pattern=r"^\s*[^\x00-\x1f\x7f-\x9f\u212a]+\s*$",
    ),
    AfterValidator(_require_visible),
]
"""The trimmed id of an account on another surface.

It holds no control or invisible character.
"""

# U+2028 LINE SEPARATOR, U+2029 PARAGRAPH SEPARATOR and the characters that change
# the direction of the text around them.
_LINE_OR_DIRECTION = re.compile(r"[\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")


def _require_readable(value: str) -> str:
    """Refuse a name that shows nothing or that disturbs the text around it.

    Joiners and variation selectors are allowed next to visible characters, because
    some names and emoji need them.
    """
    if _LINE_OR_DIRECTION.search(value):
        raise ValueError(
            "must not contain a line separator or a character that changes the text "
            "direction"
        )
    if not any(
        char.isprintable() and not char.isspace() and not _BLANK.match(char)
        for char in value
    ):
        raise ValueError("must contain a visible character")
    return value


_DisplayText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, min_length=1, max_length=256, pattern=_NO_CONTROL
    ),
    AfterValidator(_require_readable),
]
_NAME_NOTE = (
    "Whitespace at the ends is removed. It needs a visible character, and holds no "
    "line break and no character that changes the text direction."
)

# PostgreSQL text cannot hold a NUL. Other control characters, such as line
# breaks, are part of a longer text.
_Goals = Annotated[str, StringConstraints(max_length=10_000, pattern=r"^[^\x00]*$")]


def _optional_not_null(schema: JsonDict) -> None:
    """Describe a field of a partial update that may be left out but not be null."""
    del schema["default"]
    branches = cast(list[JsonDict], schema.pop("anyOf"))
    (kept,) = (branch for branch in branches if branch != {"type": "null"})
    schema.update(kept)


def _no_default(schema: JsonDict) -> None:
    """Leave the null default out, because sending null is not leaving it out."""
    del schema["default"]


def _refuse_null(value: Any) -> Any:
    if value is None:
        raise ValueError("must not be null; leave the field out to keep its value")
    return value


# Users and identities


class UserSummary(BaseModel):
    """A user as other resources refer to them."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: UserId
    login: str
    display_name: str = Field(description="The name to show. It can be empty.")
    platform_role: PlatformRole = Field(
        description=(
            "The stored platform role, for display. It is not what decides what "
            "the user may do; for the caller, `permissions` is."
        )
    )


class SurfaceIdentity(BaseModel):
    """An account on some surface that maps to a user.

    Verification is an administrator's attestation that the account belongs to
    the user, not cryptographic proof of control. An unverified identity can
    only observe.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: UserIdentityId
    surface: IdentitySurface
    tailnet: str | None = Field(
        description="The tailnet of a Tailscale identity; null on any other surface."
    )
    external_id: str = Field(
        description=(
            "The id of the account on its surface. Never read it as a platform id, "
            "even when it looks like one."
        )
    )
    verified_at: AwareDatetime | None = Field(
        description="When an administrator attested the identity; null if unverified."
    )


class SurfaceIdentityList(BaseModel):
    """Every identity of one user. The list is not paged."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[SurfaceIdentity]


class SurfaceIdentityLink(BaseModel):
    """An account to link to a user.

    Only an administrator links identities. The new identity is unverified.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    # Before `external_id`: its validator reads the surface, and Pydantic
    # validates fields in this order whatever the order of the input.
    surface: Literal["cli", "acp", "slack"]
    external_id: ExternalId = Field(
        description=(
            "The id of the account on its surface. Whitespace at the ends is "
            "removed, and for `cli` the id is lowercased. It holds no control or "
            "invisible character."
        )
    )

    @field_validator("external_id")
    @classmethod
    def _lowercase_cli(cls, value: str, info: ValidationInfo) -> str:
        if info.data.get("surface") != "cli":
            return value
        return _require_length(value.lower(), _EXTERNAL_ID_LENGTH)


class UserAdminView(BaseModel):
    """A user as an administrator sees them."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: UserId
    login: str
    display_name: str = Field(description="The name to show. It can be empty.")
    platform_role: PlatformRole = Field(
        description="The stored platform role, for display."
    )
    is_active: bool
    created_at: AwareDatetime
    identities: list[SurfaceIdentity]


class UserList(BaseModel):
    """One page of users."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[UserAdminView]
    next_cursor: str | None


class UserQuery(PageQuery):
    """Query parameters of the user list."""

    q: str | None = Field(
        default=None,
        max_length=100,
        pattern=r"^[^\x00-\x1f\x7f-\x9f]*$",
        description=(
            "Return only users whose login or display name starts with this text, "
            "ignoring case."
        ),
    )
    role: PlatformRole | None = Field(
        default=None, description="Return only users with this stored platform role."
    )
    active: bool | None = Field(
        default=None, description="Return only active users, or only inactive ones."
    )


class UserCreate(BaseModel):
    """A user to create, together with their verified Tailscale identity."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    login: Login = Field(
        description=(
            "The Tailscale login. It is trimmed and lowercased, and holds no "
            "whitespace, control or invisible character and no `/`."
        )
    )
    tailnet: Tailnet | None = Field(
        default=None,
        description=(
            "The tailnet of the login. Left out or null: the tailnet this server "
            "is configured for, which is also the only value it accepts."
        ),
    )
    display_name: _DisplayText | None = Field(
        default=None,
        description=(
            f"The name to show. {_NAME_NOTE} Left out or null: the login is used."
        ),
    )
    platform_role: PlatformRole = PlatformRole.viewer


class UserUpdate(BaseModel):
    """Changes to a user. A field that is left out keeps its value."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    display_name: _DisplayText | None = Field(
        default=None,
        description=f"The name to show. {_NAME_NOTE}",
        json_schema_extra=_optional_not_null,
    )
    platform_role: PlatformRole | None = Field(
        default=None,
        description="The new platform role.",
        json_schema_extra=_optional_not_null,
    )
    is_active: StrictBool | None = Field(
        default=None,
        description="Whether the user may use the platform.",
        json_schema_extra=_optional_not_null,
    )

    _not_null = field_validator("display_name", "platform_role", "is_active")(
        _refuse_null
    )


# The session


class IdentityContext(BaseModel):
    """The identity that a request was made with."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    surface: IdentitySurface
    tailnet: str | None = Field(
        description="The tailnet of a Tailscale identity; null on any other surface."
    )
    external_id: str = Field(
        description=(
            "The id of the account on its surface. Never read it as a platform id, "
            "even when it looks like one."
        )
    )
    verified: bool = Field(description="An unverified identity can only observe.")
    capability_ceiling: CapabilityCeiling | None = Field(
        description="Set for a Tailscale identity; null on any other surface."
    )


class SessionInfo(BaseModel):
    """The session that a request belongs to."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    break_glass: bool = Field(
        description="True for an emergency session, which cannot change who has access."
    )
    expires_at: AwareDatetime | None = Field(
        description="When the session ends; null when it has no end of its own."
    )


class ProjectMembership(BaseModel):
    """A project the caller is a member of."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    project_id: ProjectId
    project_slug: Slug
    project_name: str
    role: ProjectRole = Field(
        description=(
            "The stored role in the project, for display. `project_permissions` "
            "decides what the caller may do."
        )
    )


class MeResponse(BaseModel):
    """The caller: who they are, how they signed in and what they may do.

    `permissions` and `project_permissions` take the capability ceiling, the
    verification and the kind of session into account. The roles in `user` and
    `memberships` are the stored ones and do not.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    user: UserSummary
    identity: IdentityContext
    session: SessionInfo
    memberships: list[ProjectMembership]
    permissions: list[Permission] = Field(
        description="What the caller may do outside projects, sorted."
    )
    project_permissions: dict[ProjectId, list[Permission]] = Field(
        description=(
            "What the caller may do inside each project they are a member of, by "
            "project id. Each list is sorted and does not repeat `permissions`."
        )
    )


# Projects and members


class ProjectState(StrEnum):
    """Whether a project is in use."""

    active = "active"
    archived = "archived"


class ProjectSummary(BaseModel):
    """A project."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: ProjectId
    slug: Slug
    name: str
    state: ProjectState
    goals: str | None = Field(
        description="Null when none are set, and always when `my_role` is null."
    )
    my_role: ProjectRole | None = Field(
        description=(
            "The caller's stored role, for display; null when they are not a member. "
            "`project_permissions` of the session decides what they may do."
        )
    )

    @model_validator(mode="after")
    def _hide_goals(self) -> Self:
        if self.my_role is None and self.goals is not None:
            raise ValueError("goals must be null when my_role is null")
        return self


class ProjectList(BaseModel):
    """One page of projects."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[ProjectSummary]
    next_cursor: str | None


class ProjectCreate(BaseModel):
    """A project to create. It starts without members."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    slug: Slug
    name: _DisplayText = Field(description=f"The name to show. {_NAME_NOTE}")
    goals: _Goals | None = None


class ProjectUpdate(BaseModel):
    """Changes to a project. A field that is left out keeps its value."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: _DisplayText | None = Field(
        default=None,
        description=f"The name to show. {_NAME_NOTE}",
        json_schema_extra=_optional_not_null,
    )
    goals: _Goals | None = Field(
        default=None,
        description="The goals of the project. Null removes them.",
        json_schema_extra=_no_default,
    )

    _not_null = field_validator("name")(_refuse_null)


class ProjectMemberUser(BaseModel):
    """A user as the members of a project see them, without their platform role."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: UserId
    login: str
    display_name: str = Field(description="The name to show. It can be empty.")


class ProjectMember(BaseModel):
    """A user's membership of a project."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    user: ProjectMemberUser
    role: ProjectRole = Field(
        description="The stored role in the project, for display."
    )
    added_at: AwareDatetime


class ProjectMemberList(BaseModel):
    """One page of a project's members."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[ProjectMember]
    next_cursor: str | None


class ProjectMemberUpsert(BaseModel):
    """The role to give a user in a project, whether or not they are a member."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    role: ProjectRole


class MemberQuery(PageQuery):
    """Query parameters of a project's member list."""

    role: ProjectRole | None = Field(
        default=None, description="Return only members with this stored role."
    )


# Invitations

INVITATION_TTL = timedelta(days=7)
"""How long an invitation can be accepted."""


class ProjectInvitationCreate(BaseModel):
    """A person to invite to a project.

    The response never tells whether the login belongs to a user.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    login: Login = Field(
        description=(
            "The login of the person. It is trimmed and lowercased, and holds no "
            "whitespace, control or invisible character and no `/`."
        )
    )
    role: ProjectRole = Field(
        description="The role the person gets if they accept the invitation."
    )


class ProjectInvitationWithdraw(BaseModel):
    """The person whose open invitation to a project is withdrawn.

    The response never tells whether there was one.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    login: Login = Field(
        description=(
            "The login that was invited. It is trimmed and lowercased, and holds no "
            "whitespace, control or invisible character and no `/`."
        )
    )


class ProjectInvitation(BaseModel):
    """An open invitation of the caller to a project.

    The project and the caller identify it, so it has no id of its own.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    project_id: ProjectId
    project_slug: Slug
    project_name: str
    role: ProjectRole = Field(description="The role the caller gets by accepting.")
    invited_by: str = Field(description="The login of the person who invited.")
    invited_at: AwareDatetime
    expires_at: AwareDatetime = Field(
        description="When the invitation can no longer be accepted, after 7 days."
    )


class ProjectInvitationList(BaseModel):
    """One page of the caller's open invitations."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[ProjectInvitation]
    next_cursor: str | None


# Path parameters


class UserPath(BaseModel):
    """Names a user."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    user_id: UserId


class UserIdentityPath(BaseModel):
    """Names an identity of a user."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    user_id: UserId
    identity_id: UserIdentityId


class ProjectPath(BaseModel):
    """Names a project."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    project_id: ProjectId


class ProjectMemberPath(BaseModel):
    """Names a member of a project."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    project_id: ProjectId
    user_id: UserId
