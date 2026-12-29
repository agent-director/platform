"""Canonical schemas for toolkit definitions.

A toolkit describes its integrations, models, instruction profiles, variants,
agents, blocks and workflows as YAML files. Each file is validated against the
``Authored*`` model for its kind, and the same models back the exported JSON
Schemas. The models are the authoritative definition; a JSON Schema check is a
partial pre-check.

Definitions are untrusted input. Every model rejects unknown fields, secret-like
keys and URLs that embed credentials. Every definition model also rejects NUL
and lone surrogate characters, and values shaped like well-known credentials
unless a subclass turns the value scan off.
"""

import math
import re
from collections.abc import Iterator, Mapping
from contextvars import ContextVar
from typing import Annotated, Any, ClassVar, Literal, NamedTuple, Self, TypeVar

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    JsonValue,
    ModelWrapValidatorHandler,
    StringConstraints,
    WithJsonSchema,
    field_validator,
    model_validator,
)

from contracts.conditions import MAX_LENGTH, ConditionError, parse
from contracts.enums import (
    BlockKind,
    InstructionCategory,
    IntegrationAccess,
    IntegrationKind,
    TransportKind,
    WorkflowNodeKind,
)
from contracts.uids import is_registered_id

_T = TypeVar("_T")

# Secret guard

_FORBIDDEN_KEY = re.compile(
    r"^(token|secret|password|passwd|api[_-]?key|auth|authorization|cookie"
    r"|headers?|private[_-]?key|secret[_-]?key|access[_-]?key"
    r"|credentials?|bearer|passphrase)$",
    re.IGNORECASE,
)
_FORBIDDEN_KEY_SUFFIXES = (
    "_token",
    "_secret",
    "_password",
    "_passwd",
    "_api_key",
    "_apikey",
    "_private_key",
    "_secret_key",
    "_access_key",
    "_credential",
    "_credentials",
    "_passphrase",
)
# The boundaries inside a camelCase key, such as ``client|Secret``, ``API|Key``.
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")

_INVALID_CHARACTER = re.compile(r"[\x00\ud800-\udfff]")
"""Matches a NUL or a lone surrogate, which no definition may contain."""

_USERINFO = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^/?#\s@]*@\S*")
_SECRET_VALUE_PATTERNS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)

# A path is a chain of (parent, part) links so that a rendered string is only
# built when an error is raised.
_Path = tuple[Any, str] | None


def _render_path(path: _Path) -> str:
    parts: list[str] = []
    while path is not None:
        path, part = path
        parts.append(part)
    return "".join(reversed(parts)).lstrip(".") or "<root>"


def _names_credential(key: str) -> bool:
    return _FORBIDDEN_KEY.search(key) is not None or key.lower().endswith(
        _FORBIDDEN_KEY_SUFFIXES
    )


def _snake_case(key: str) -> str:
    return _CAMEL_BOUNDARY.sub("_", key).replace("-", "_").lower()


def is_forbidden_key(key: str) -> bool:
    """Return True when a mapping key names a credential.

    The key is tested as written and in snake case, so ``x-api-key`` and
    ``clientSecret`` count as ``x_api_key`` and ``client_secret``.
    """
    return _names_credential(key) or _names_credential(_snake_case(key))


def _walk(root: object) -> Iterator[tuple[_Path, str | None, object, bool]]:
    """Yield ``(path, key, value, checked)`` for every node under ``root``.

    ``key`` is the mapping key or explicitly set field name that leads to the
    value, or None. ``checked`` is False when the key is not subject to the key
    rule: it is below a field that its model lists in ``__free_key_fields__``.
    """
    stack: list[tuple[_Path, str | None, object, bool]] = [(None, None, root, True)]
    while stack:
        path, key, value, checked = stack.pop()
        yield path, key, value, checked
        if isinstance(value, BaseModel):
            exempt: frozenset[str] = (
                value.__free_key_fields__
                if isinstance(value, GuardedModel)
                else frozenset()
            )
            for name, item in value:
                stack.append(
                    (
                        (path, f".{name}"),
                        name if name in value.model_fields_set else None,
                        item,
                        checked and name not in exempt,
                    )
                )
        elif isinstance(value, Mapping):
            for k, item in value.items():
                stack.append(
                    (
                        (path, f".{k}"),
                        k if isinstance(k, str) else None,
                        item,
                        checked,
                    )
                )
        elif isinstance(value, (list, tuple, set, frozenset)):
            for index, item in enumerate(value):
                stack.append(((path, f"[{index}]"), None, item, checked))


def guard_keys_and_urls(value: _T) -> _T:
    """Reject secret-like keys and URL userinfo anywhere under ``value``.

    Messages name the location and the rule, never the offending value.
    """
    for path, key, item, checked in _walk(value):
        if checked and key is not None and is_forbidden_key(key):
            raise ValueError(f"forbidden secret-like key at {_render_path(path)}")
        if isinstance(item, str) and _USERINFO.fullmatch(item.strip()):
            raise ValueError(f"URL userinfo is not allowed at {_render_path(path)}")
    return value


def _reject_invalid_characters(value: object) -> None:
    """Reject NUL and lone surrogates in any string value or mapping key."""
    for path, key, item, _ in _walk(value):
        if isinstance(item, str) and _INVALID_CHARACTER.search(item):
            raise ValueError(f"invalid character at {_render_path(path)}")
        if isinstance(key, str) and path is not None and _INVALID_CHARACTER.search(key):
            raise ValueError(f"invalid character in a key at {_render_path(path[0])}")


def scan_secret_values(value: object) -> None:
    """Raise ValueError when any string under ``value`` looks like a credential."""
    for path, _, item, _ in _walk(value):
        if isinstance(item, str) and any(
            pattern.search(item) for pattern in _SECRET_VALUE_PATTERNS
        ):
            raise ValueError(f"secret-shaped value at {_render_path(path)}")


class GuardedModel(BaseModel):
    """Base for models that must never carry credentials.

    Unknown fields are rejected. A mapping key that names a credential (for
    example ``api_key``, ``clientSecret`` or ``db-credentials``) is rejected at
    any depth, and so is a string that is a URL with embedded credentials. Keys
    such as ``node_key`` and ``idempotency_key`` are accepted.

    A subclass lists in ``__free_key_fields__`` the fields that hold JSON Schemas.
    Their keys are property names, such as ``token``, so the key rule does not
    apply below them, also when the model is nested in another guarded model.
    Every other rule still does.

    Validation errors from this model omit the rejected input. A plain
    ``BaseModel`` that wraps it still echoes input in its own errors, and
    ``ValidationError.errors()`` includes input unless asked not to. Objects the
    guard cannot iterate, such as dataclass instances, are not inspected.
    """

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    __free_key_fields__: ClassVar[frozenset[str]] = frozenset()

    @model_validator(mode="before")
    @classmethod
    def _reject_forbidden_keys(cls, data: object) -> object:
        if isinstance(data, Mapping):
            for key in data:
                if isinstance(key, str) and is_forbidden_key(key):
                    raise ValueError(f"forbidden secret-like key at {key}")
        return data

    @model_validator(mode="after")
    def _guard(self) -> Self:
        return guard_keys_and_urls(self)


_validating: ContextVar[bool] = ContextVar("definition_validating", default=False)


class DefinitionModel(GuardedModel):
    """Base for toolkit definitions.

    Adds a scan of every string value for credential-shaped tokens, such as
    access tokens and private key headers, and a check that no string or mapping
    key holds a NUL or a lone surrogate. Both run once, over the whole
    tree, after field validation of the outermost definition and before any
    ``mode="after"`` validator declared on a subclass. A subclass validator
    must therefore not introduce new text. A definition that a ``before`` or
    field validator validates separately is not scanned on its own; it is
    covered only if it is stored in the outer definition. A subclass can set
    ``__value_scan__`` to False to skip the credential scan; the key rule, URL
    rule, character check and length caps still apply.
    """

    __value_scan__: ClassVar[bool] = True

    @model_validator(mode="wrap")
    @classmethod
    def _scan_values(
        cls, data: object, handler: ModelWrapValidatorHandler[Self]
    ) -> Self:
        if _validating.get():
            return handler(data)
        token = _validating.set(True)
        try:
            model = handler(data)
        finally:
            _validating.reset(token)
        _reject_invalid_characters(model)
        if cls.__value_scan__:
            scan_secret_values(model)
        return model


# Field types

ENDPOINT_URL_PATTERN = (
    r"https://[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
    r"(?::(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}"
    r'|655[0-2][0-9]|6553[0-5]))?(?:/[!"$->@-\[\]-~]*)?'
)
"""The shape of an endpoint URL, to be used with a full match.

The port, when present, is 1 to 65535 without leading zeros.

The path holds printable ASCII except the backslash, ``?`` and ``#``, so a URL
has no query string or fragment, and every regular expression engine agrees on
what is accepted. Other characters must be percent-encoded.
"""

ENDPOINT_IP_HOST_PATTERN = r"https://(?:[^/:]*\.)?(?:[0-9]+|0[xX][0-9A-Fa-f]*)(?::|/|$)"
"""Matches, from the start of a URL, a host whose last label is a number.

Decimal, hexadecimal and short forms such as ``127.1`` or ``0x7f000001`` resolve
as IPv4 addresses, so an endpoint URL that matches this is rejected.
"""

_ENDPOINT_URL = re.compile(ENDPOINT_URL_PATTERN)
_IP_HOST = re.compile(ENDPOINT_IP_HOST_PATTERN)


def _check_endpoint_url(value: str) -> str:
    if _ENDPOINT_URL.fullmatch(value) is None or _IP_HOST.match(value):
        raise ValueError(
            "must be an https URL with a DNS host name, an optional port from 1 to "
            "65535 and an optional printable ASCII path, without credentials, a "
            "backslash, a query string or a fragment"
        )
    return value


EndpointUrlStr = Annotated[
    str,
    AfterValidator(_check_endpoint_url),
    WithJsonSchema(
        {
            "type": "string",
            "pattern": f"^{ENDPOINT_URL_PATTERN}$",
            "not": {"pattern": f"^{ENDPOINT_IP_HOST_PATTERN}"},
        }
    ),
]
"""An https URL with a DNS host name, kept exactly as written."""


def _require_finite(value: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """Reject NaN and infinity, which JSON cannot hold."""
    for path, _, item, _ in _walk(value):
        if isinstance(item, float) and not math.isfinite(item):
            raise ValueError(f"non-finite number at {_render_path(path)}")
    return value


_JsonObject = Annotated[dict[str, JsonValue], AfterValidator(_require_finite)]

JsonPassthrough = Annotated[_JsonObject, AfterValidator(guard_keys_and_urls)]
"""A JSON object that is passed through unchanged but still screened for secrets."""


def _reject_registered_id(value: str) -> str:
    """Keep slugs and ids disjoint: a registered id is never a slug."""
    if is_registered_id(value):
        raise ValueError("slug must not be an id")
    return value


Slug = Annotated[
    str,
    StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$"),
    AfterValidator(_reject_registered_id),
]
_NON_BLANK = r"[^ \t\r\n]"
Name = Annotated[str, StringConstraints(pattern=_NON_BLANK, max_length=256)]
"""1 to 256 characters, at least one of them not a space, tab or line break."""

BUILTIN_TOOL_SOURCE = "platform"
"""The name kept for the tools the platform provides.

It stands in place of the integration in a tool reference.
"""

TOOL_NAME_PATTERN = r"[A-Za-z0-9_.-]{1,128}"
"""The name of a tool, as in a tool reference. It is not anchored."""

TOOL_REF_PATTERN = rf"^[a-z0-9][a-z0-9-]{{0,62}}/{TOOL_NAME_PATTERN}@[1-9][0-9]{{0,5}}$"
"""The shape of a tool reference, ``<integration>/<tool>@<major version>``.

The pattern is anchored. A Python caller uses ``re.fullmatch``, because ``$`` also
matches before a final newline. ``parse_tool_ref`` is the only parser.
"""

# The same form as REPOSITORY in tools/scripts/image_inventory.py: no port, tag
# or digest.
IMAGE_REPOSITORY_PATTERN = (
    r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+"
    r"(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)+$"
)
"""The shape of a container image name, anchored like ``TOOL_REF_PATTERN``."""

MAX_IMAGE_REPOSITORY = 255


def _check_image_repository(value: str) -> str:
    if len(value) > MAX_IMAGE_REPOSITORY:
        raise ValueError(f"must be at most {MAX_IMAGE_REPOSITORY} characters")
    if re.fullmatch(IMAGE_REPOSITORY_PATTERN, value) is None:
        raise ValueError(
            "must be a lowercase image name that starts with a registry host, for "
            "example ghcr.io/owner/tool, without a port, tag or digest"
        )
    return value


ImageRepository = Annotated[
    str,
    AfterValidator(_check_image_repository),
    WithJsonSchema(
        {
            "type": "string",
            "pattern": IMAGE_REPOSITORY_PATTERN,
            "maxLength": MAX_IMAGE_REPOSITORY,
        }
    ),
]
"""A container image name with a registry host and without a port, tag or digest."""


class ToolRefParts(NamedTuple):
    """A tool reference split into its three parts."""

    source: str
    tool: str
    major: int


def parse_tool_ref(ref: str) -> ToolRefParts:
    """Split ``<integration>/<tool>@<major version>`` into its parts.

    Raises ValueError, with a message that does not repeat the reference, when
    the shape is wrong or the integration part looks like a registered id.
    """
    if re.fullmatch(TOOL_REF_PATTERN, ref) is None:
        raise ValueError(
            "must be <integration>/<tool>@<major version>, for example github/read_file@1"
        )
    source, _, rest = ref.partition("/")
    tool, _, major = rest.rpartition("@")
    if is_registered_id(source):
        raise ValueError("the integration of a tool reference must not be an id")
    return ToolRefParts(source, tool, int(major))


def _check_tool_ref(value: str) -> str:
    parse_tool_ref(value)
    return value


ToolRef = Annotated[
    str,
    AfterValidator(_check_tool_ref),
    WithJsonSchema({"type": "string", "pattern": TOOL_REF_PATTERN}),
]
"""A reference to a tool, ``<integration>/<tool>@<major version>``."""

_CREDENTIAL_PARAMS = frozenset({"code", "key", "sig", "signature", "subscriptionkey"})
_CREDENTIAL_PARAM_SUFFIXES = ("_sig", "_signature", "_subscription_key")
_MAX_PARAM_VALUE = 2048


def _check_param_names(params: dict[str, str]) -> dict[str, str]:
    """Reject query parameters that carry a credential, naming only the parameter."""
    for name in params:
        plain = name.lower().replace("-", "").replace("_", "")
        if (
            plain in _CREDENTIAL_PARAMS
            or _snake_case(name).endswith(_CREDENTIAL_PARAM_SUFFIXES)
            or is_forbidden_key(name)
        ):
            raise ValueError(f"forbidden secret-like key at {name}")
    return params


# The key schema is written out because the generated one expresses the name
# pattern as patternProperties, which does not reject a name that fails it.
_QueryParams = Annotated[
    dict[Name, Annotated[str, Field(max_length=_MAX_PARAM_VALUE)]],
    Field(max_length=64),
    AfterValidator(_check_param_names),
    WithJsonSchema(
        {
            "type": "object",
            "maxProperties": 64,
            "propertyNames": {"pattern": _NON_BLANK, "maxLength": 256},
            "additionalProperties": {"type": "string", "maxLength": _MAX_PARAM_VALUE},
        }
    ),
]
"""Query parameters of an endpoint URL, unencoded.

A client percent-encodes the names and values and appends them to the URL.
"""

_CommandArg = Annotated[str, Field(max_length=4096)]


def _require_program(command: list[str]) -> list[str]:
    if re.search(_NON_BLANK, command[0]) is None:
        raise ValueError("the first element of command must not be blank")
    return command


_Command = Annotated[
    list[_CommandArg],
    Field(
        min_length=1,
        max_length=64,
        json_schema_extra={
            "prefixItems": [
                {"type": "string", "pattern": _NON_BLANK, "maxLength": 4096}
            ]
        },
    ),
    AfterValidator(_require_program),
]
_Description = Annotated[str, Field(max_length=2048)]
_LongText = Annotated[str, Field(max_length=65536)]
_RequiredText = Annotated[str, StringConstraints(pattern=_NON_BLANK, max_length=65536)]


def _repeat_message(values: list[str]) -> str | None:
    seen: set[str] = set()
    for index, value in enumerate(values):
        if value in seen:
            return f"item {index} repeats an earlier item"
        seen.add(value)
    return None


def _require_unique(values: list[str]) -> list[str]:
    message = _repeat_message(values)
    if message is not None:
        raise ValueError(message)
    return values


_UniqueSlugs = Annotated[
    list[Slug],
    AfterValidator(_require_unique),
    Field(json_schema_extra={"uniqueItems": True}),
]
_UniqueNames = Annotated[
    list[Name],
    AfterValidator(_require_unique),
    Field(json_schema_extra={"uniqueItems": True}),
]
_UniqueToolRefs = Annotated[
    list[ToolRef],
    AfterValidator(_require_unique),
    Field(json_schema_extra={"uniqueItems": True}),
]


def _reject_builtin_source(value: str) -> str:
    if value == BUILTIN_TOOL_SOURCE:
        raise ValueError(
            f"{BUILTIN_TOOL_SOURCE} is reserved for tools the platform provides"
        )
    return value


# The slug of an integration, and the name and integration of a block's requirement.
_UnreservedSlug = Annotated[
    Slug,
    AfterValidator(_reject_builtin_source),
    Field(json_schema_extra={"not": {"pattern": f"^{BUILTIN_TOOL_SOURCE}$"}}),
]


def _reject_bool(value: object) -> object:
    if isinstance(value, bool):
        raise ValueError("must be the integer 1")  # noqa: TRY004
    return value


_SchemaVersion = Annotated[Literal[1], BeforeValidator(_reject_bool)]


def _set(name: str) -> dict[str, Any]:
    return {"required": [name], "properties": {name: {"not": {"type": "null"}}}}


def _unset(name: str) -> dict[str, Any]:
    return {"properties": {name: {"type": "null"}}}


def _when(discriminator: str, value: str) -> dict[str, Any]:
    return {
        "properties": {discriminator: {"const": value}},
        "required": [discriminator],
    }


def _branch(
    discriminator: str, value: str, present: str, absent: str, **rules: Any
) -> dict[str, Any]:
    return {
        "required": [discriminator, present],
        "properties": {
            discriminator: {"const": value},
            present: {"not": {"type": "null"}},
            absent: {"type": "null"},
            **rules,
        },
    }


# Value objects


class IntegrationTransport(DefinitionModel):
    """How a client reaches an integration.

    A `stdio` transport sets `command` and neither `url` nor `query_params`; an
    `http` transport sets `url` and no `command`. `query_params` are unencoded:
    a client percent-encodes them and appends them to `url`.

    A `stdio` transport may set `image`, the container image that holds
    `command`, as a registry host and path without a port, tag or digest. An
    `http` transport does not set it. The name is a claim: it does not prove what
    the image holds.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "oneOf": [
                _branch(
                    "kind",
                    "stdio",
                    "command",
                    "url",
                    query_params={"maxProperties": 0},
                ),
                _branch("kind", "http", "url", "command", image={"type": "null"}),
            ]
        }
    )

    kind: TransportKind = Field(strict=False)
    command: _Command | None = None
    # Left out of a dump when unset, so a stored transport without an image keeps
    # its exact form.
    image: ImageRepository | None = Field(
        default=None, exclude_if=lambda value: value is None
    )
    url: EndpointUrlStr | None = None
    query_params: _QueryParams = {}

    @model_validator(mode="after")
    def _one_target(self) -> Self:
        if self.kind == TransportKind.stdio:
            if self.command is None or self.url is not None:
                raise ValueError("a stdio transport sets command and not url")
            if self.query_params:
                raise ValueError("a stdio transport does not set query_params")
        else:
            if self.url is None or self.command is not None:
                raise ValueError("an http transport sets url and not command")
            if self.image is not None:
                raise ValueError("an http transport does not set image")
        return self


class BlockContract(DefinitionModel):
    """The inputs a block accepts and the outputs it produces.

    `inputs` and `outputs` are JSON Schema objects. Property names inside them
    are free-form and are not subject to the secret-key rule; string values
    still are.
    """

    __free_key_fields__: ClassVar[frozenset[str]] = frozenset({"inputs", "outputs"})

    inputs: _JsonObject
    outputs: _JsonObject
    required_inputs: _UniqueNames = []


class IntegrationRequirement(DefinitionModel):
    """An integration a block requires, under a name of the block's own.

    A project meets the requirement with the integration it binds under the same
    `name`, so one block can require one integration twice under two names.
    `access` is what the block needs: `read`, or `change` for a tool that changes
    something outside the workspace. Neither `name` nor `integration` may be
    `platform`, which is reserved for tools the platform provides.
    """

    name: _UnreservedSlug
    integration: _UnreservedSlug
    access: IntegrationAccess = Field(default=IntegrationAccess.read, strict=False)


def _expand_requirement(value: object) -> object:
    """Turn the short form, a slug, into the requirement it stands for."""
    if isinstance(value, str):
        return {"name": value, "integration": value}
    return value


def _require_unique_names(
    requirements: list[IntegrationRequirement],
) -> list[IntegrationRequirement]:
    message = _repeat_message([item.name for item in requirements])
    if message is not None:
        raise ValueError(message)
    return requirements


_IntegrationRequirements = Annotated[
    list[
        Annotated[
            IntegrationRequirement,
            BeforeValidator(
                _expand_requirement,
                json_schema_input_type=_UnreservedSlug | IntegrationRequirement,
            ),
        ]
    ],
    AfterValidator(_require_unique_names),
    Field(json_schema_extra={"uniqueItems": True}),
]


class ToolScope(DefinitionModel):
    """The tools an agent may call, each as `<integration>/<tool>@<major version>`.

    `platform/<tool>@<major version>` names a tool the platform provides.
    """

    tools: _UniqueToolRefs


class ModelDeployment(DefinitionModel):
    """One upstream deployment that serves a logical model.

    `query_params` may be set only together with `api_base`. They are unencoded:
    a client percent-encodes them and appends them to the request URL.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "if": {
                "properties": {"query_params": {"minProperties": 1}},
                "required": ["query_params"],
            },
            "then": _set("api_base"),
        }
    )

    provider: Name
    upstream_model: Name
    api_base: EndpointUrlStr | None = None
    query_params: _QueryParams = {}
    cache_enabled: bool | None = Field(default=None, strict=True)
    extra_body: JsonPassthrough = {}

    @model_validator(mode="after")
    def _params_need_a_url(self) -> Self:
        if self.query_params and self.api_base is None:
            raise ValueError("query_params needs api_base")
        return self


class AgentInstructionProfile(DefinitionModel):
    """An instruction profile attached to an agent, with its priority."""

    profile: Slug
    priority: int = Field(strict=True, ge=-(2**31), le=2**31 - 1)


class WorkflowNode(DefinitionModel):
    """A step in a workflow that runs a block or another workflow.

    A `block` node sets `block` and no `workflow`; a `workflow` node sets
    `workflow` and no `block`.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "oneOf": [
                _branch("kind", "block", "block", "workflow"),
                _branch("kind", "workflow", "workflow", "block"),
            ]
        }
    )

    key: Slug
    kind: WorkflowNodeKind = Field(strict=False)
    block: Slug | None = None
    workflow: Slug | None = None
    parameter_overrides: JsonPassthrough = {}

    @model_validator(mode="after")
    def _one_target(self) -> Self:
        if self.kind == WorkflowNodeKind.block:
            if self.block is None or self.workflow is not None:
                raise ValueError("a block node sets block and not workflow")
        elif self.workflow is None or self.block is not None:
            raise ValueError("a workflow node sets workflow and not block")
        return self


def _check_condition(value: str) -> str:
    try:
        parse(value)
    except ConditionError as error:
        # Pydantic keeps every error of a document. Without this, each one would
        # hold all frames of its parser in memory.
        raise error.with_traceback(None) from None
    return value


class WorkflowEdge(DefinitionModel):
    """A directed edge between two nodes of a workflow, named by node key.

    In YAML the source is written `from`. `condition` compares the status of the
    source step, or fields of its output, with fixed values, for example
    `output.verdict == 'approve'` or `status == 'failed'`. An edge without a
    condition is followed when the source step succeeded.
    """

    model_config = ConfigDict(populate_by_name=True, serialize_by_alias=True)

    from_: Slug = Field(alias="from")
    to: Slug
    condition: (
        Annotated[str, Field(max_length=MAX_LENGTH), AfterValidator(_check_condition)]
        | None
    ) = None


# Definitions


class DefinitionBase(DefinitionModel):
    """Fields shared by every definition kind."""

    slug: Slug
    name: Name
    description: _Description | None = None


class IntegrationDefinition(DefinitionBase):
    """A tool server that blocks can require.

    The slug `platform` is reserved for the tools the platform provides.

    `provider` names the outside service whose account the tool signs in with. It
    is absent for a tool that needs no account. Only a `platform_mcp` tool may set
    it, because a tool in the sandbox never holds a credential.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "if": {
                "properties": {"provider": {"not": {"type": "null"}}},
                "required": ["provider"],
            },
            "then": {
                "properties": {"kind": {"const": IntegrationKind.platform_mcp.value}}
            },
        }
    )

    slug: _UnreservedSlug
    kind: IntegrationKind = Field(strict=False)
    provider: Slug | None = None
    transport: IntegrationTransport

    @model_validator(mode="after")
    def _provider_needs_the_platform(self) -> Self:
        if self.provider is not None and self.kind != IntegrationKind.platform_mcp:
            raise ValueError("only a platform_mcp integration sets provider")
        return self


class LogicalModelDefinition(DefinitionBase):
    """A named model that agents use, backed by ordered upstream deployments."""

    cache_enabled: bool = Field(default=True, strict=True)
    deployments: Annotated[list[ModelDeployment], Field(min_length=1)]


class InstructionProfileDefinition(DefinitionBase):
    """A reusable block of instruction text for one prompt category."""

    category: InstructionCategory = Field(strict=False)
    body: _RequiredText


class VariantDefinition(DefinitionBase):
    """A prompt prefix that changes how an agent behaves."""

    prompt_prefix: _RequiredText


def _require_unique_profiles(
    attached: list[AgentInstructionProfile],
) -> list[AgentInstructionProfile]:
    message = _repeat_message([item.profile for item in attached])
    if message is not None:
        raise ValueError(message)
    return attached


class AgentDefinition(DefinitionBase):
    """A model with a tool scope, instruction profiles and variants."""

    logical_model: Slug
    default_tool_scope: ToolScope
    instruction_profiles: Annotated[
        list[AgentInstructionProfile], AfterValidator(_require_unique_profiles)
    ] = []
    variants: _UniqueSlugs = []


class BlockDefinition(DefinitionBase):
    """A unit of work in a workflow.

    An `llm` block must name an `agent`. A `deterministic` block must set
    `command`, and no other kind may set it. `command` and `inline_script` run
    only inside the platform's sandbox. An entry of `integrations` is a slug, or
    an object that gives the requirement its own `name` and `access`; names are
    unique within the block.
    """

    model_config = ConfigDict(
        json_schema_extra={
            "allOf": [
                {
                    "if": _when("block_kind", "llm"),
                    "then": _set("agent"),
                },
                {
                    "if": _when("block_kind", "deterministic"),
                    "then": _set("command"),
                    "else": _unset("command"),
                },
            ]
        }
    )

    block_kind: BlockKind = Field(strict=False)
    agent: Slug | None = None
    contract: BlockContract
    workspace_mode: Annotated[str, Field(max_length=256)] | None = None
    command: _Command | None = None
    inline_script: _LongText | None = None
    override_logical_model: Slug | None = None
    override_instructions: _LongText | None = None
    integrations: _IntegrationRequirements = []

    @model_validator(mode="after")
    def _kind_requirements(self) -> Self:
        if self.block_kind == BlockKind.llm and self.agent is None:
            raise ValueError("an llm block sets agent")
        if (self.block_kind == BlockKind.deterministic) != (self.command is not None):
            raise ValueError("only a deterministic block sets command, and it must")
        return self


class WorkflowDefinition(DefinitionBase):
    """A graph of nodes joined by edges."""

    nodes: Annotated[list[WorkflowNode], Field(min_length=1)]
    edges: list[WorkflowEdge] = []

    @model_validator(mode="after")
    def _graph_is_consistent(self) -> Self:
        keys = [node.key for node in self.nodes]
        if len(set(keys)) != len(keys):
            raise ValueError("node keys must be unique")
        known = set(keys)
        for edge in self.edges:
            if edge.from_ not in known or edge.to not in known:
                raise ValueError("every edge must join existing node keys")
        if any(node.workflow == self.slug for node in self.nodes):
            raise ValueError("a workflow cannot contain itself")
        return self


KindName = Literal[
    "integrations",
    "logical_models",
    "instruction_profiles",
    "variants",
    "agents",
    "blocks",
    "workflows",
]


class RequiresManifest(DefinitionModel):
    """Definitions a toolkit uses but does not define, listed by kind and slug."""

    schema_version: _SchemaVersion
    requires: dict[KindName, list[Slug]]

    @field_validator("requires")
    @classmethod
    def _no_builtin_integration(
        cls, value: dict[KindName, list[str]]
    ) -> dict[KindName, list[str]]:
        if BUILTIN_TOOL_SOURCE in value.get("integrations", []):
            raise ValueError(
                f"integrations/{BUILTIN_TOOL_SOURCE} is reserved for tools the "
                "platform provides and needs no declaration"
            )
        return value


# Authoring files


class AuthoringEnvelope(BaseModel):
    """Adds the `schema_version` that every authored file starts with."""

    schema_version: _SchemaVersion


class AuthoredIntegration(AuthoringEnvelope, IntegrationDefinition):
    """An integration definition file."""


class AuthoredLogicalModel(AuthoringEnvelope, LogicalModelDefinition):
    """A logical model definition file."""


class AuthoredInstructionProfile(AuthoringEnvelope, InstructionProfileDefinition):
    """An instruction profile definition file."""


class AuthoredVariant(AuthoringEnvelope, VariantDefinition):
    """A variant definition file."""


class AuthoredAgent(AuthoringEnvelope, AgentDefinition):
    """An agent definition file."""


class AuthoredBlock(AuthoringEnvelope, BlockDefinition):
    """A block definition file."""


class AuthoredWorkflow(AuthoringEnvelope, WorkflowDefinition):
    """A workflow definition file."""


DEFINITION_KINDS: Mapping[str, type[AuthoringEnvelope]] = {
    "integrations": AuthoredIntegration,
    "logical_models": AuthoredLogicalModel,
    "instruction_profiles": AuthoredInstructionProfile,
    "variants": AuthoredVariant,
    "agents": AuthoredAgent,
    "blocks": AuthoredBlock,
    "workflows": AuthoredWorkflow,
}
