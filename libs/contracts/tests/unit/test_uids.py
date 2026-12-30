"""Tests for the id prefix registry and the per-entity id aliases."""

import re
from typing import Any, get_args

import pytest
from pydantic import StringConstraints, TypeAdapter, ValidationError

from contracts import uids

BODY = "a" + "b1" * 11 + "c"

ALIASES = {
    name: value
    for name, value in vars(uids).items()
    if name.endswith("Id") and not name.startswith("_")
}
ALL_PREFIXES = sorted(
    {*uids.FIRST_PARTY_PREFIXES.values(), *uids.EXTERNAL_PROXY_PREFIXES.values()}
)


def _pattern(alias: Any) -> str:
    base, *metadata = get_args(alias)
    assert base is str
    (constraints,) = [m for m in metadata if isinstance(m, StringConstraints)]
    assert constraints.pattern is not None
    return str(constraints.pattern)


def test_body_is_a_letter_then_23_lowercase_alphanumerics() -> None:
    assert uids.CUID2_BODY_PATTERN == "[a-z][a-z0-9]{23}"
    assert len(BODY) == 24


def test_registries_are_read_only() -> None:
    for registry in (uids.FIRST_PARTY_PREFIXES, uids.EXTERNAL_PROXY_PREFIXES):
        assert not hasattr(registry, "__setitem__")


def test_there_is_one_alias_per_first_party_entity() -> None:
    assert len(ALIASES) == len(uids.FIRST_PARTY_PREFIXES)
    patterns = sorted(_pattern(alias) for alias in ALIASES.values())
    expected = sorted(
        uids.id_pattern(prefix) for prefix in uids.FIRST_PARTY_PREFIXES.values()
    )
    assert patterns == expected


@pytest.mark.parametrize(
    ("alias", "entity", "prefix"),
    [
        ("BundleId", "bundle", "bundle"),
        ("BreakGlassTokenId", "break_glass_token", "bgtoken"),
        ("BreakGlassSessionId", "break_glass_session", "bgsess"),
    ],
)
def test_unmapped_entities_have_their_prefix_and_alias(
    alias: str, entity: str, prefix: str
) -> None:
    assert uids.FIRST_PARTY_PREFIXES[entity] == prefix
    assert _pattern(ALIASES[alias]) == uids.id_pattern(prefix)
    adapter = TypeAdapter(ALIASES[alias])
    assert adapter.validate_python(f"{prefix}-{BODY}") == f"{prefix}-{BODY}"
    with pytest.raises(ValidationError):
        adapter.validate_python(f"user-{BODY}")


@pytest.mark.parametrize(
    ("alias", "entity", "prefix"),
    [
        ("IntegrationRevisionId", "integration_revision", "integrev"),
        ("IntegrationToolId", "integration_tool", "tool"),
        ("IntegrationToolApprovalId", "integration_tool_approval", "toolok"),
        ("IntegrationActivationId", "integration_activation", "toolact"),
    ],
)
def test_tool_registry_entities_have_their_prefix_and_alias(
    alias: str, entity: str, prefix: str
) -> None:
    assert uids.FIRST_PARTY_PREFIXES[entity] == prefix
    assert _pattern(ALIASES[alias]) == uids.id_pattern(prefix)
    adapter = TypeAdapter(ALIASES[alias])
    assert adapter.validate_python(f"{prefix}-{BODY}") == f"{prefix}-{BODY}"
    with pytest.raises(ValidationError):
        adapter.validate_python(f"user-{BODY}")


@pytest.mark.parametrize("name", sorted(ALIASES))
def test_alias_pattern_is_the_registered_id_pattern(name: str) -> None:
    pattern = _pattern(ALIASES[name])
    match = re.fullmatch(r"\^([a-z0-9]+)-\[a-z\]\[a-z0-9\]\{23\}\$", pattern)
    assert match
    prefix = match.group(1)
    assert prefix in uids.FIRST_PARTY_PREFIXES.values()
    assert pattern == uids.id_pattern(prefix)

    adapter = TypeAdapter(ALIASES[name])
    assert adapter.validate_python(f"{prefix}-{BODY}") == f"{prefix}-{BODY}"
    assert adapter.json_schema()["pattern"] == pattern
    other = "zzzz" if prefix != "zzzz" else "yyyy"
    for rejected in (
        f"{other}-{BODY}",
        f"{prefix}-{BODY[:23]}",
        f"{prefix}-{BODY}x",
        f"{prefix}-1{BODY[1:]}",
        f"{prefix}-{BODY.upper()}",
        f"{prefix}_{BODY}",
        f"{prefix}-{BODY}\n",
        BODY,
        "",
    ):
        with pytest.raises(ValidationError):
            adapter.validate_python(rejected)


def test_id_pattern_is_anchored() -> None:
    assert uids.id_pattern("user") == "^user-[a-z][a-z0-9]{23}$"
    assert uids.id_pattern("gh") == "^gh-[a-z][a-z0-9]{23}$"


@pytest.mark.parametrize("prefix", ["", "nope", "user-", "USER", "us"])
def test_id_pattern_refuses_an_unregistered_prefix(prefix: str) -> None:
    with pytest.raises(ValueError, match="unregistered id prefix"):
        uids.id_pattern(prefix)


@pytest.mark.parametrize("prefix", ALL_PREFIXES)
def test_is_registered_id_covers_every_registered_prefix(prefix: str) -> None:
    assert uids.is_registered_id(f"{prefix}-{BODY}")


@pytest.mark.parametrize(
    "value",
    [
        "",
        BODY,
        "user",
        "user-",
        "user-abc",
        f"nope-{BODY}",
        f"user-{BODY[:23]}",
        f"user-{BODY}x",
        f"user-1{BODY[1:]}",
        f"User-{BODY}",
        f"xuser-{BODY}",
        f"user-{BODY}\n",
        f"user--{BODY}",
    ],
)
def test_is_registered_id_rejects_everything_else(value: str) -> None:
    assert not uids.is_registered_id(value)


def test_module_defines_no_classes() -> None:
    classes = [
        name
        for name, value in vars(uids).items()
        if isinstance(value, type) and value.__module__ == uids.__name__
    ]
    assert classes == []
