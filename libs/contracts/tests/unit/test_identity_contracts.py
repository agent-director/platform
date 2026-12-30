"""Tests for the identity, project and membership contracts."""

import dataclasses
import itertools
import sys
from collections.abc import Callable
from datetime import timedelta
from typing import Annotated, Any, cast

import pytest
from jsonschema import Draft202012Validator
from pydantic import BaseModel, TypeAdapter, ValidationError

from contracts import admin_jobs, identity
from contracts.conventions import format_validation_detail
from contracts.identity import (
    BREAK_GLASS_STRIPPED,
    INVITATION_TTL,
    NO_CAPABILITY,
    PLATFORM_ROLE_PERMISSIONS,
    PLATFORM_ROLE_RANK,
    PROJECT_ROLE_PERMISSIONS,
    PROJECT_ROLE_RANK,
    CapabilityCeiling,
    ExternalId,
    IdentitySurface,
    Login,
    MemberQuery,
    MeResponse,
    Permission,
    PlatformRole,
    ProjectCreate,
    ProjectInvitation,
    ProjectInvitationCreate,
    ProjectInvitationWithdraw,
    ProjectList,
    ProjectMember,
    ProjectMemberUpsert,
    ProjectRole,
    ProjectState,
    ProjectSummary,
    ProjectUpdate,
    SurfaceIdentity,
    SurfaceIdentityLink,
    SurfaceIdentityList,
    Tailnet,
    UserAdminView,
    UserCreate,
    UserQuery,
    UserSummary,
    UserUpdate,
    effective_permissions,
)

USER = "user-aexample0000000000000001"
IDENTITY = "ident-aexample0000000000000001"
PROJECT = "project-aexample0000000000000001"
TIME = "2026-01-05T09:00:00Z"
FULL = CapabilityCeiling(
    max_platform_role=PlatformRole.admin, max_project_role=ProjectRole.admin
)

# The permission matrix, restated


VIEWER = {"session.view", "platform.catalog.view"}
OPERATOR = {
    "session.view",
    "platform.users.view",
    "platform.catalog.view",
    "platform.catalog.manage",
    "platform.usage.view",
}
ADMIN = {
    "session.view",
    "platform.users.view",
    "platform.users.manage",
    "platform.memberships.manage",
    "platform.projects.list_all",
    "platform.projects.create",
    "platform.catalog.view",
    "platform.catalog.manage",
    "platform.usage.view",
    "platform.admin_jobs.view",
    "platform.admin_jobs.manage",
    "platform.legacy_config.manage",
    "platform.permissions.revoke",
}
PROJECT_OBSERVER = {"project.view"}
PROJECT_MEMBER = {"project.view", "project.operate", "project.usage.view"}
PROJECT_ADMIN = {
    "project.view",
    "project.operate",
    "project.usage.view",
    "project.members.manage",
    "project.manage",
    "approvals.decide",
}
STRIPPED = {
    "platform.users.manage",
    "platform.memberships.manage",
    "project.members.manage",
    "platform.admin_jobs.manage",
    "platform.legacy_config.manage",
}


def test_the_role_matrix_equals_the_table() -> None:
    assert dict(PLATFORM_ROLE_PERMISSIONS) == {
        "admin": ADMIN,
        "operator": OPERATOR,
        "viewer": VIEWER,
    }
    assert dict(PROJECT_ROLE_PERMISSIONS) == {
        "admin": PROJECT_ADMIN,
        "member": PROJECT_MEMBER,
        "observer": PROJECT_OBSERVER,
    }
    assert BREAK_GLASS_STRIPPED == STRIPPED


def test_every_permission_is_granted_by_exactly_one_kind_of_role() -> None:
    assert set(Permission) == ADMIN | PROJECT_ADMIN
    assert not ADMIN & PROJECT_ADMIN


def test_enum_values_and_ranks() -> None:
    assert [*PlatformRole] == ["admin", "operator", "viewer"]
    assert [*ProjectRole] == ["admin", "member", "observer"]
    assert [*IdentitySurface] == ["tailscale", "cli", "acp", "slack", "break_glass"]
    assert [*ProjectState] == ["active", "archived"]
    assert dict(PLATFORM_ROLE_RANK) == {"viewer": 0, "operator": 1, "admin": 2}
    assert dict(PROJECT_ROLE_RANK) == {"observer": 0, "member": 1, "admin": 2}


@pytest.mark.parametrize(
    "mapping",
    [
        PLATFORM_ROLE_RANK,
        PROJECT_ROLE_RANK,
        PLATFORM_ROLE_PERMISSIONS,
        PROJECT_ROLE_PERMISSIONS,
    ],
)
def test_the_matrix_is_read_only(mapping: Any) -> None:
    with pytest.raises(TypeError):
        mapping["admin"] = mapping["admin"]


# effective_permissions


def ceiling(platform: str, project: str) -> CapabilityCeiling:
    return CapabilityCeiling(
        max_platform_role=PlatformRole(platform), max_project_role=ProjectRole(project)
    )


def allowed(
    platform: str,
    project: str | None = None,
    *,
    surface: str = "tailscale",
    verified: bool = True,
    limit: CapabilityCeiling | None = None,
) -> frozenset[Permission]:
    return effective_permissions(
        platform_role=PlatformRole(platform),
        project_role=None if project is None else ProjectRole(project),
        surface=cast(IdentitySurface, surface),
        verified=verified,
        ceiling=limit,
    )


@pytest.mark.parametrize(
    ("found", "expected"),
    [
        pytest.param(allowed("admin", limit=FULL), ADMIN, id="admin"),
        pytest.param(allowed("operator", limit=FULL), OPERATOR, id="operator"),
        pytest.param(allowed("viewer", limit=FULL), VIEWER, id="viewer"),
        pytest.param(
            allowed("viewer", "admin", limit=FULL),
            VIEWER | PROJECT_ADMIN,
            id="viewer-and-project-admin",
        ),
        pytest.param(
            allowed("admin", limit=ceiling("viewer", "admin")),
            VIEWER,
            id="admin-capped-to-viewer",
        ),
        pytest.param(
            allowed("admin", limit=ceiling("operator", "admin")),
            OPERATOR,
            id="admin-capped-to-operator",
        ),
        pytest.param(
            allowed("viewer", "admin", limit=ceiling("admin", "member")),
            VIEWER | PROJECT_MEMBER,
            id="project-admin-capped-to-member",
        ),
        pytest.param(
            allowed("admin", "admin", limit=NO_CAPABILITY),
            VIEWER | PROJECT_OBSERVER,
            id="no-capability",
        ),
        pytest.param(
            allowed("admin", surface="slack", verified=False),
            VIEWER,
            id="unverified-slack-admin",
        ),
        pytest.param(
            allowed("admin", "admin", verified=False, limit=FULL),
            VIEWER | PROJECT_OBSERVER,
            id="unverified-tailscale-admin",
        ),
        pytest.param(
            allowed("admin", "admin", surface="cli"),
            ADMIN | PROJECT_ADMIN,
            id="verified-cli-admin",
        ),
        pytest.param(
            allowed("admin", "admin", surface="break_glass"),
            (ADMIN | PROJECT_ADMIN) - STRIPPED - {"approvals.decide"},
            id="break-glass-admin",
        ),
    ],
)
def test_effective_permissions(found: frozenset[str], expected: set[str]) -> None:
    assert found == expected


@pytest.mark.parametrize("verified", ["false", "true", 1, None], ids=repr)
def test_only_true_counts_as_verified(verified: Any) -> None:
    assert allowed("admin", "admin", surface="cli", verified=verified) == (
        VIEWER | PROJECT_OBSERVER
    )


def test_no_capability_is_the_lowest_ceiling() -> None:
    assert NO_CAPABILITY.model_dump() == {
        "max_platform_role": "viewer",
        "max_project_role": "observer",
    }


@pytest.mark.parametrize(
    ("surface", "limit", "message"),
    [
        ("tailscale", None, "a tailscale identity needs a capability ceiling"),
        ("cli", FULL, "only a tailscale identity has a capability ceiling"),
        ("break_glass", FULL, "only a tailscale identity has a capability ceiling"),
        ("ui", None, "unknown identity surface"),
        ("api", None, "unknown identity surface"),
        ("Break_Glass", None, "unknown identity surface"),
    ],
)
def test_a_surface_and_ceiling_that_do_not_belong_together_are_refused(
    surface: str, limit: CapabilityCeiling | None, message: str
) -> None:
    with pytest.raises(ValueError) as caught:
        allowed("viewer", surface=surface, limit=limit)
    assert str(caught.value) == message


CEILINGS = [
    CapabilityCeiling(max_platform_role=platform, max_project_role=project)
    for platform, project in itertools.product(PlatformRole, ProjectRole)
]
PROJECT_ROLES: list[ProjectRole | None] = [None, *ProjectRole]
ROLES = list(itertools.product(PlatformRole, PROJECT_ROLES))


@pytest.mark.parametrize("surface", IdentitySurface)
def test_a_lower_ceiling_or_no_verification_never_adds_a_permission(
    surface: IdentitySurface,
) -> None:
    limits = CEILINGS if surface == "tailscale" else [None]
    for (role, project), limit in itertools.product(ROLES, limits):
        verified = allowed(role, project, surface=surface, limit=limit)
        unverified = allowed(
            role, project, surface=surface, verified=False, limit=limit
        )
        assert unverified <= verified
        assert unverified <= VIEWER | PROJECT_OBSERVER
        if project is None:
            assert not verified & PROJECT_ADMIN
        if limit is None:
            continue
        for lower in CEILINGS:
            if (
                PLATFORM_ROLE_RANK[lower.max_platform_role]
                <= PLATFORM_ROLE_RANK[limit.max_platform_role]
                and PROJECT_ROLE_RANK[lower.max_project_role]
                <= PROJECT_ROLE_RANK[limit.max_project_role]
            ):
                for flag, upper in ((True, verified), (False, unverified)):
                    assert (
                        allowed(
                            role, project, surface=surface, verified=flag, limit=lower
                        )
                        <= upper
                    )


@pytest.mark.parametrize("verified", [True, False])
def test_break_glass_never_exceeds_an_uncapped_tailscale_identity(
    verified: bool,
) -> None:
    for role, project in ROLES:
        emergency = allowed(role, project, surface="break_glass", verified=verified)
        assert emergency <= allowed(role, project, verified=verified, limit=FULL)
        assert not emergency & (STRIPPED | {"approvals.decide"})


# Field types

LOGIN: TypeAdapter[str] = TypeAdapter(Login)
EXTERNAL_ID: TypeAdapter[str] = TypeAdapter(ExternalId)
TAILNET: TypeAdapter[str] = TypeAdapter(Tailnet)

INVISIBLE = {
    "zero-width-space": "a\N{ZERO WIDTH SPACE}b",
    "right-to-left-override": "a\N{RIGHT-TO-LEFT OVERRIDE}b",
    "byte-order-mark": "a\N{ZERO WIDTH NO-BREAK SPACE}b",
}
KELVIN = "mi\N{KELVIN SIGN}e"
# The Default_Ignorable_Code_Point property of Unicode, and characters that are
# blank by name, such as the empty braille cell, or in some fonts.
SHOWS_NOTHING = [
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x2800, 0x2800),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0xFFFC, 0xFFFC),
    (0x13441, 0x13442),
    (0x16FE4, 0x16FE4),
    (0x1BCA0, 0x1BCA3),
    (0x1D159, 0x1D159),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
]
# Lowercases to two characters.
DOTTED_I = "\N{LATIN CAPITAL LETTER I WITH DOT ABOVE}"


def error_types(validate: Callable[[], object]) -> list[str]:
    with pytest.raises(ValidationError) as caught:
        validate()
    return [item["type"] for item in caught.value.errors()]


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (" Alice@Example.com ", "alice@example.com"),
        ("a\n", "a"),
        ("a" * 320, "a" * 320),
        (
            "\N{LATIN CAPITAL LETTER E WITH ACUTE}ve",
            "\N{LATIN SMALL LETTER E WITH ACUTE}ve",
        ),
        # The API refuses this one with an error code of its own.
        (USER, USER),
        (USER.upper(), USER),
    ],
)
def test_login_is_normalised(value: str, expected: str) -> None:
    assert LOGIN.validate_python(value) == expected


@pytest.mark.parametrize(
    ("value", "type_"),
    [
        ("", "string_too_short"),
        ("  ", "string_too_short"),
        ("a" * 321, "string_too_long"),
        ("a b", "string_pattern_mismatch"),
        ("a/b", "string_pattern_mismatch"),
        ("a\nb", "string_pattern_mismatch"),
        ("\x1fa", "string_pattern_mismatch"),
        ("a\x00", "string_pattern_mismatch"),
        ("a\x7f", "string_pattern_mismatch"),
        ("a\x80b", "string_pattern_mismatch"),
        ("a\x85b", "string_pattern_mismatch"),
        (KELVIN, "string_pattern_mismatch"),
        *[(value, "value_error") for value in INVISIBLE.values()],
    ],
)
def test_login_refuses(value: str, type_: str) -> None:
    assert error_types(lambda: LOGIN.validate_python(value)) == [type_]


def test_login_refuses_every_whitespace_character() -> None:
    accepted = []
    for char in filter(str.isspace, map(chr, range(sys.maxunicode + 1))):
        try:
            LOGIN.validate_python(f"a{char}b")
        except ValidationError:
            continue
        accepted.append(char)
    assert accepted == []


@pytest.mark.parametrize(
    ("adapter", "also_refused"),
    [(LOGIN, " /\N{KELVIN SIGN}"), (EXTERNAL_ID, "\N{KELVIN SIGN}")],
)
def test_only_characters_that_show_something_are_accepted(
    adapter: TypeAdapter[str], also_refused: str
) -> None:
    blank = {chr(code) for low, high in SHOWS_NOTHING for code in range(low, high + 1)}
    printable = set(filter(str.isprintable, map(chr, range(sys.maxunicode + 1))))
    refused = set()
    for char in blank | printable:
        try:
            adapter.validate_python(f"a{char}b")
        except ValidationError:
            refused.add(char)
    assert refused == blank | set(also_refused)


def test_the_length_is_checked_again_after_lowercasing() -> None:
    assert LOGIN.validate_python(DOTTED_I * 160) == (DOTTED_I * 160).lower()
    with pytest.raises(ValidationError) as caught:
        LOGIN.validate_python(DOTTED_I * 161)
    assert format_validation_detail(caught.value.errors()) == (
        "Value error, must be at most 320 characters once lowercased"
    )

    def link(surface: str, count: int) -> str:
        payload = {"surface": surface, "external_id": DOTTED_I * count}
        return SurfaceIdentityLink.model_validate(payload).external_id

    assert len(link("cli", 128)) == 256
    assert link("slack", 256) == DOTTED_I * 256
    with pytest.raises(ValidationError) as caught:
        link("cli", 129)
    assert format_validation_detail(caught.value.errors()) == (
        "external_id: Value error, must be at most 256 characters once lowercased"
    )


# The types that trim their text.
TRIMMED: dict[str, Any] = {
    "login": Login,
    "external-id": ExternalId,
    "display-text": identity._DisplayText,
    "project-owner": admin_jobs._ProjectOwner,
}
# Every whitespace and control character is below 0x3100. Beyond that a sample does.
CHARACTERS = [*range(0x3100), *range(0x3100, sys.maxunicode + 1, 97)]


@pytest.mark.parametrize("trimmed", TRIMMED.values(), ids=list(TRIMMED))
def test_whitespace_in_a_pattern_changes_no_verdict(trimmed: Any) -> None:
    constraints, *checks = trimmed.__metadata__
    pattern = constraints.pattern.replace(r"^\s*", "^").replace(r"\s*$", "$")
    assert len(pattern) == len(constraints.pattern) - 6
    strict = dataclasses.replace(constraints, pattern=pattern)
    adapters: tuple[TypeAdapter[str], ...] = (
        TypeAdapter(trimmed),
        TypeAdapter(Annotated[str, strict, *checks]),
    )

    def verdict(adapter: TypeAdapter[str], text: str) -> str | None:
        try:
            return adapter.validate_python(text)
        except ValidationError:
            return None

    changed = []
    for char in map(chr, CHARACTERS):
        for text in (char, f"{char}ab", f"a{char}b", f"ab{char}"):
            found, expected = (verdict(adapter, text) for adapter in adapters)
            if found != expected:
                changed.append(text)
    assert changed == []


@pytest.mark.parametrize("trimmed", TRIMMED.values(), ids=list(TRIMMED))
@pytest.mark.parametrize(
    ("text", "valid"),
    [
        (" Alice@Example.com ", True),
        ("\talice\n", True),
        ("alice", True),
        ("a\nb", False),
        ("", False),
    ],
)
def test_the_schema_takes_what_the_model_trims(
    trimmed: Any, text: str, valid: bool
) -> None:
    adapter: TypeAdapter[str] = TypeAdapter(trimmed)
    assert Draft202012Validator(adapter.json_schema()).is_valid(text) is valid
    if valid:
        adapter.validate_python(text)
    else:
        with pytest.raises(ValidationError):
            adapter.validate_python(text)


@pytest.mark.parametrize("text", ["a b", " ", "a/b"])
def test_the_login_schema_refuses_what_the_model_refuses(text: str) -> None:
    assert not Draft202012Validator(LOGIN.json_schema()).is_valid(text)


@pytest.mark.parametrize(
    ("model", "field", "pattern"),
    [
        (UserCreate, "login", r"^\s*[^\s\x00-\x1f\x7f-\x9f/\u212a]+\s*$"),
        (SurfaceIdentityLink, "external_id", r"^\s*[^\x00-\x1f\x7f-\x9f\u212a]+\s*$"),
    ],
)
def test_the_schema_shows_the_pattern_of_the_normalised_types(
    model: type[BaseModel], field: str, pattern: str
) -> None:
    schema = model.model_json_schema()["properties"][field]
    assert (schema["pattern"], schema["minLength"]) == (pattern, 1)


@pytest.mark.parametrize("adapter", [LOGIN, EXTERNAL_ID])
@pytest.mark.parametrize("value", INVISIBLE.values(), ids=list(INVISIBLE))
def test_the_message_for_invisible_text_does_not_show_it(
    adapter: TypeAdapter[str], value: str
) -> None:
    with pytest.raises(ValidationError) as caught:
        adapter.validate_python(value)
    assert format_validation_detail(caught.value.errors()) == (
        "Value error, must not contain invisible characters"
    )


@pytest.mark.parametrize(
    "value",
    ["example.com", "tail0-1.ts.net", "a.b", "x" * 63 + ".net"],
)
def test_tailnet_accepts_a_dns_name(value: str) -> None:
    assert TAILNET.validate_python(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "localhost",
        "Example.com",
        "-a.com",
        "a-.com",
        "a..com",
        "example.com.",
        " example.com",
        "exa mple.com",
        "example.com\n",
        "x" * 64 + ".net",
        ".".join(["x" * 50] * 5),
    ],
)
def test_tailnet_refuses(value: str) -> None:
    with pytest.raises(ValidationError):
        TAILNET.validate_python(value)


@pytest.mark.parametrize(
    ("surface", "expected"),
    [("cli", "mixed case"), ("acp", "Mixed Case"), ("slack", "Mixed Case")],
)
def test_only_a_cli_external_id_is_lowercased(surface: str, expected: str) -> None:
    payload = {"external_id": " Mixed Case ", "surface": surface}
    assert SurfaceIdentityLink.model_validate(payload).external_id == expected


@pytest.mark.parametrize(
    ("value", "type_"),
    [
        (" ", "string_too_short"),
        ("a" * 257, "string_too_long"),
        ("a\x00b", "string_pattern_mismatch"),
        ("a\nb", "string_pattern_mismatch"),
        ("a\x85b", "string_pattern_mismatch"),
        (KELVIN, "string_pattern_mismatch"),
        *[(value, "value_error") for value in INVISIBLE.values()],
    ],
)
@pytest.mark.parametrize("surface", ["cli", "acp", "slack"])
def test_external_id_refuses(surface: str, value: str, type_: str) -> None:
    payload = {"surface": surface, "external_id": value}
    assert error_types(lambda: SurfaceIdentityLink.model_validate(payload)) == [type_]


@pytest.mark.parametrize("surface", ["tailscale", "break_glass", "email"])
def test_only_some_surfaces_can_be_linked(surface: str) -> None:
    payload = {"surface": surface, "external_id": "A"}
    assert error_types(lambda: SurfaceIdentityLink.model_validate(payload)) == [
        "literal_error"
    ]


# Requests


def test_user_create_defaults() -> None:
    assert UserCreate.model_validate({"login": "Bob"}).model_dump() == {
        "login": "bob",
        "tailnet": None,
        "display_name": None,
        "platform_role": "viewer",
    }


NOT_NULL = "must not be null; leave the field out to keep its value"


@pytest.mark.parametrize(
    ("model", "field"),
    [
        (UserUpdate, "display_name"),
        (UserUpdate, "platform_role"),
        (UserUpdate, "is_active"),
        (ProjectUpdate, "name"),
    ],
)
def test_null_is_not_a_way_to_leave_a_field_out(
    model: type[BaseModel], field: str
) -> None:
    with pytest.raises(ValidationError) as caught:
        model.model_validate({field: None})
    assert format_validation_detail(caught.value.errors()) == (
        f"{field}: Value error, {NOT_NULL}"
    )
    schema = model.model_json_schema()
    assert "anyOf" not in schema["properties"][field]
    assert "default" not in schema["properties"][field]
    assert field not in schema.get("required", [])


@pytest.mark.parametrize("value", ["off", "yes", "true", 1, 0.0], ids=repr)
def test_is_active_is_a_json_boolean(value: object) -> None:
    with pytest.raises(ValidationError) as caught:
        UserUpdate.model_validate({"is_active": value})
    assert format_validation_detail(caught.value.errors()) == (
        "is_active: Input should be a valid boolean"
    )


def test_the_schema_of_an_optional_field_keeps_its_type() -> None:
    schema = UserUpdate.model_json_schema()["properties"]
    assert schema["is_active"]["type"] == "boolean"
    assert schema["platform_role"]["$ref"] == "#/$defs/PlatformRole"
    assert schema["display_name"]["maxLength"] == 256


@pytest.mark.parametrize("model", [UserUpdate, ProjectUpdate])
def test_an_empty_update_changes_nothing(model: type[BaseModel]) -> None:
    assert model.model_validate({}).model_fields_set == set()


def test_an_update_lists_the_fields_that_were_sent() -> None:
    update = UserUpdate.model_validate({"display_name": " Bob ", "is_active": False})
    assert update.model_fields_set == {"display_name", "is_active"}
    assert (update.display_name, update.is_active) == ("Bob", False)


def test_null_goals_clear_them() -> None:
    update = ProjectUpdate.model_validate({"goals": None})
    assert update.goals is None
    assert update.model_fields_set == {"goals"}
    # A client that fills in defaults would clear the goals by accident.
    assert "default" not in ProjectUpdate.model_json_schema()["properties"]["goals"]


@pytest.mark.parametrize(
    ("model", "payload"),
    [
        (UserCreate, {"login": "bob", "display_name": "a\x00"}),
        (UserUpdate, {"display_name": "a\x00"}),
        (ProjectCreate, {"slug": "a", "name": "a\x00"}),
        (ProjectCreate, {"slug": "a", "name": "a", "goals": "a\x00"}),
        (ProjectUpdate, {"name": "a\x00"}),
        (ProjectUpdate, {"goals": "a\x00"}),
        (UserQuery, {"q": "a\x00"}),
    ],
)
def test_a_nul_is_refused(model: type[BaseModel], payload: dict[str, str]) -> None:
    assert error_types(lambda: model.model_validate(payload)) == [
        "string_pattern_mismatch"
    ]


@pytest.mark.parametrize(
    ("name", "valid"),
    [
        ("a", True),
        ("a" * 256, True),
        ("a" * 257, False),
        ("", False),
        (" ", False),
        ("a\nb", False),
        # Joiners and variation selectors are part of some names and emoji.
        ("a\N{ZERO WIDTH JOINER}b", True),
        ("a\N{ZERO WIDTH NON-JOINER}b", True),
        ("\N{HEAVY BLACK HEART}\N{VARIATION SELECTOR-16}", True),
        ("a b", True),
    ],
)
def test_the_name_of_a_user_or_project(name: str, valid: bool) -> None:
    for model, payload in (
        (UserUpdate, {"display_name": name}),
        (ProjectUpdate, {"name": name}),
    ):
        if valid:
            model.model_validate(payload)
        else:
            with pytest.raises(ValidationError):
                model.model_validate(payload)


LINE_OR_DIRECTION = [0x061C, 0x200E, 0x200F, *range(0x2028, 0x202F)]
LINE_OR_DIRECTION += range(0x2066, 0x206A)


def refusals(name: str) -> set[str]:
    """Return the messages for `name` in every field that takes a shown name."""
    found = set()
    for model, payload in (
        (UserCreate, {"login": "bob", "display_name": name}),
        (UserUpdate, {"display_name": name}),
        (ProjectCreate, {"slug": "a", "name": name}),
        (ProjectUpdate, {"name": name}),
    ):
        with pytest.raises(ValidationError) as caught:
            model.model_validate(payload)
        found |= {item["msg"] for item in caught.value.errors()}
    return found


@pytest.mark.parametrize("code", LINE_OR_DIRECTION, ids=hex)
def test_a_name_does_not_change_the_text_around_it(code: int) -> None:
    assert refusals(f"a{chr(code)}b") == {
        (
            "Value error, must not contain a line separator or a character that "
            "changes the text direction"
        )
    }


@pytest.mark.parametrize(
    "name",
    [
        "\N{ZERO WIDTH JOINER}",
        "\N{ZERO WIDTH SPACE}",
        "\N{VARIATION SELECTOR-16}",
        "\N{HANGUL FILLER}",
        "\N{BRAILLE PATTERN BLANK} \N{BRAILLE PATTERN BLANK}",
    ],
    ids=ascii,
)
def test_a_name_shows_something(name: str) -> None:
    assert refusals(name) == {"Value error, must contain a visible character"}


def test_goals_hold_several_lines_and_have_a_limit() -> None:
    assert ProjectUpdate(goals="a\n\tb").goals == "a\n\tb"
    ProjectUpdate(goals="a" * 10_000)
    assert error_types(lambda: ProjectUpdate(goals="a" * 10_001)) == ["string_too_long"]


def test_queries() -> None:
    page = {"cursor": None, "limit": 50}
    assert UserQuery().model_dump() == {**page, "q": None, "role": None, "active": None}
    assert MemberQuery().model_dump() == {**page, "role": None}
    assert UserQuery(q="").q == ""
    UserQuery(q="a" * 100)
    assert error_types(lambda: UserQuery(q="a" * 101)) == ["string_too_long"]
    assert UserQuery.model_validate({"active": "false"}).active is False


# Ids and slugs


@pytest.mark.parametrize(
    "value",
    [
        "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
        PROJECT,
        USER + "\n",
        USER.upper(),
        USER[:-1],
    ],
)
def test_a_user_id_is_only_a_user_id(value: str) -> None:
    payload = {
        "id": value,
        "login": "bob",
        "display_name": "Bob",
        "platform_role": "viewer",
    }
    assert error_types(lambda: UserSummary.model_validate(payload)) == [
        "string_pattern_mismatch"
    ]


def test_an_id_is_never_a_slug() -> None:
    raised = error_types(
        lambda: ProjectCreate.model_validate({"slug": PROJECT, "name": "a"})
    )
    assert raised == ["value_error"]
    membership = {"project_slug": PROJECT, "role": "admin"}
    payload = me(memberships=[{**ME["memberships"][0], **membership}])
    assert error_types(lambda: MeResponse.model_validate(payload)) == ["value_error"]


# Responses

ME: dict[str, Any] = {
    "user": {
        "id": USER,
        "login": "bob",
        "display_name": "Bob",
        "platform_role": "admin",
    },
    "identity": {
        "surface": "cli",
        "tailnet": None,
        "external_id": "bob",
        "verified": True,
        "capability_ceiling": None,
    },
    "session": {"break_glass": False, "expires_at": None},
    "memberships": [
        {
            "project_id": PROJECT,
            "project_slug": "payments",
            "project_name": "Payments",
            "role": "observer",
        }
    ],
    "permissions": ["session.view"],
    "project_permissions": {PROJECT: ["project.view"]},
}


def me(**changes: Any) -> dict[str, Any]:
    return {**ME, **changes}


def test_me_response_round_trip() -> None:
    parsed = MeResponse.model_validate(ME)
    assert parsed.model_dump(mode="json") == ME
    assert MeResponse.model_validate_json(parsed.model_dump_json(), strict=True) == (
        parsed
    )


@pytest.mark.parametrize("key", ["payments", USER, PROJECT + "\n"])
def test_project_permissions_are_keyed_by_project_id(key: str) -> None:
    payload = me(project_permissions={key: ["project.view"]})
    assert error_types(lambda: MeResponse.model_validate(payload)) == [
        "string_pattern_mismatch"
    ]


@pytest.mark.parametrize("login", ["a b", "Alice", "x" * 400, "a\N{ZERO WIDTH SPACE}"])
def test_a_response_takes_a_login_that_a_request_may_not_send(login: str) -> None:
    summary = UserSummary.model_validate(
        {"id": USER, "login": login, "display_name": "", "platform_role": "viewer"}
    )
    assert (summary.login, summary.display_name) == (login, "")


def test_a_response_takes_a_stored_identity_and_project() -> None:
    stored = {
        "id": IDENTITY,
        "surface": "tailscale",
        "tailnet": "one-label",
        "external_id": "a" * 300,
        "verified_at": None,
    }
    listed = SurfaceIdentityList.model_validate({"items": [stored] * 60})
    assert len(listed.items) == 60
    assert SurfaceIdentity.model_validate(stored).tailnet == "one-label"
    project = {
        "id": PROJECT,
        "slug": "payments",
        "name": "",
        "state": "active",
        "goals": "a" * 20_000,
        "my_role": "observer",
    }
    assert ProjectSummary.model_validate(project).name == ""


@pytest.mark.parametrize("goals", [None, "", "a"])
@pytest.mark.parametrize("role", [None, "observer"])
def test_goals_are_only_for_members(goals: str | None, role: str | None) -> None:
    project = {
        "id": PROJECT,
        "slug": "payments",
        "name": "Payments",
        "state": "active",
        "goals": goals,
        "my_role": role,
    }
    if role is None and goals is not None:
        with pytest.raises(ValidationError) as caught:
            ProjectSummary.model_validate(project)
        assert format_validation_detail(caught.value.errors()) == (
            "Value error, goals must be null when my_role is null"
        )
    else:
        assert ProjectSummary.model_validate(project).goals == goals


def test_a_time_needs_an_offset() -> None:
    user = {"id": USER, "login": "bob", "display_name": "Bob"}
    member = {"user": user, "role": "member", "added_at": "2026-01-05T09:00:00"}
    assert error_types(lambda: ProjectMember.model_validate(member)) == [
        "timezone_aware"
    ]
    ProjectMember.model_validate({**member, "added_at": TIME})


# Invitations


def test_an_invitation_lasts_seven_days() -> None:
    assert INVITATION_TTL == timedelta(days=7)


def test_an_invitation_names_a_person_by_login() -> None:
    sent = ProjectInvitationCreate.model_validate(
        {"login": " Bob@Example.com ", "role": "member"}
    )
    assert sent.model_dump() == {"login": "bob@example.com", "role": "member"}
    assert error_types(
        lambda: ProjectInvitationCreate.model_validate({"login": "bob"})
    ) == ["missing"]
    # Refusing it would answer differently for a login that cannot have a user.
    reserved = ProjectInvitationCreate.model_validate({"login": USER, "role": "admin"})
    assert reserved.login == USER


def test_a_withdrawal_takes_every_login_that_an_invitation_takes() -> None:
    sent = ProjectInvitationWithdraw.model_validate({"login": " Bob@Example.com "})
    assert sent.model_dump() == {"login": "bob@example.com"}
    assert ProjectInvitationWithdraw.model_validate({"login": USER}).login == USER
    assert error_types(
        lambda: ProjectInvitationWithdraw.model_validate(
            {"login": "a", "role": "admin"}
        )
    ) == ["extra_forbidden"]


def test_an_open_invitation_round_trip() -> None:
    invitation = {
        "project_id": PROJECT,
        "project_slug": "payments",
        "project_name": "Payments",
        "role": "member",
        # A stored login can be one that a request may not send.
        "invited_by": "a b",
        "invited_at": TIME,
        "expires_at": "2026-01-12T09:00:00Z",
    }
    parsed = ProjectInvitation.model_validate(invitation)
    assert parsed.model_dump(mode="json") == invitation


# Every model

MODELS = [
    member
    for member in vars(identity).values()
    if isinstance(member, type)
    and issubclass(member, BaseModel)
    and member.__module__ == identity.__name__
]
REQUEST_MODELS = {
    "SurfaceIdentityLink",
    "UserCreate",
    "UserUpdate",
    "ProjectCreate",
    "ProjectUpdate",
    "ProjectMemberUpsert",
    "ProjectInvitationCreate",
    "ProjectInvitationWithdraw",
    "UserQuery",
    "MemberQuery",
}


@pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
def test_models_are_frozen_and_only_requests_have_defaults(
    model: type[BaseModel],
) -> None:
    assert model.model_config.get("frozen") is True
    assert model.model_config.get("extra") == "forbid"
    if model.__name__ not in REQUEST_MODELS:
        assert all(field.is_required() for field in model.model_fields.values())


def test_an_unknown_field_is_refused() -> None:
    assert {ProjectList, UserAdminView, ProjectMemberUpsert} <= set(MODELS)
    payload = {"role": "admin", "user_id": USER}
    assert error_types(lambda: ProjectMemberUpsert.model_validate(payload)) == [
        "extra_forbidden"
    ]


@pytest.mark.parametrize("padded", ["\x85alice", " " + "x" * 320, "x" * 320 + " "])
def test_the_api_accepts_padding_that_a_schema_check_can_refuse(padded: str) -> None:
    assert TypeAdapter(Login).validate_python(padded) == padded.strip()
