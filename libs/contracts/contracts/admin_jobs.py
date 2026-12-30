"""Jobs that export definitions to an encrypted bundle and import a signed one.

An export is encrypted to a key that only the requester holds. An import binds
the request to the exact content of an uploaded bundle, and an import that grants
roles also to the list of grants that a dry run showed.
"""

import json
import re
from collections.abc import Iterable, Mapping
from datetime import timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StrictBool,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    WithJsonSchema,
    model_validator,
)

from contracts.conventions import DETAIL_MAX_LENGTH, PageQuery
from contracts.definitions import Slug
from contracts.identity import LOGIN_LENGTH, UserSummary, require_length
from contracts.uids import BundleId, CredentialId, JobId, id_pattern

# Limits and lifetimes

MAX_BUNDLE_BYTES = 67_108_864
"""The size limit of an uploaded bundle and of an encrypted export: 64 MiB."""

BUNDLE_TTL = timedelta(hours=1)
"""How long an uploaded bundle can be used for an import."""

EXPORT_TTL = timedelta(hours=24)
"""How long after its request an export can be downloaded."""

PENDING_TIMEOUT = timedelta(minutes=15)
"""How long a job may wait to start before it fails with `timeout`."""

# States


class AdminJobKind(StrEnum):
    """What a job does."""

    export = "export"
    import_ = "import"


class AdminJobState(StrEnum):
    """How far a job is.

    `expired` is an export whose file can no longer be downloaded.
    """

    pending = "pending"
    running = "running"
    succeeded = "succeeded"
    failed = "failed"
    cancelled = "cancelled"
    expired = "expired"


FINISHED_JOB_STATES: frozenset[AdminJobState] = frozenset(
    {
        AdminJobState.succeeded,
        AdminJobState.failed,
        AdminJobState.cancelled,
        AdminJobState.expired,
    }
)
"""The states of a job that no longer runs and never will."""

ADMIN_JOB_TRANSITIONS: Mapping[AdminJobState, frozenset[AdminJobState]] = (
    MappingProxyType(
        {
            # Fails only when it was not started within `PENDING_TIMEOUT`.
            AdminJobState.pending: frozenset(
                {AdminJobState.running, AdminJobState.cancelled, AdminJobState.failed}
            ),
            AdminJobState.running: frozenset(
                {AdminJobState.succeeded, AdminJobState.failed}
            ),
            # Exports only, once `expires_at` has passed.
            AdminJobState.succeeded: frozenset({AdminJobState.expired}),
            AdminJobState.failed: frozenset(),
            AdminJobState.cancelled: frozenset(),
            AdminJobState.expired: frozenset(),
        }
    )
)
"""The states that can follow each state."""

# Field types

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
"""A SHA-256 as 64 lowercase hexadecimal digits."""

_BECH32_ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_GENERATOR = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
_BECH32_CHECKSUM_LENGTH = 6


def bech32_checksum_is_valid(text: str) -> bool:
    """Return whether `text` is Bech32 (BIP 173) with a correct checksum.

    It may be all lowercase or all uppercase. The length limit of 90 characters
    and the characters of the prefix are not checked.
    """
    if not text.isascii() or text not in (text.lower(), text.upper()):
        return False
    prefix, _, data = text.lower().rpartition("1")
    if not prefix or len(data) < _BECH32_CHECKSUM_LENGTH:
        return False
    if any(char not in _BECH32_ALPHABET for char in data):
        return False
    codes = [ord(char) for char in prefix]
    values = [code >> 5 for code in codes] + [0] + [code & 31 for code in codes]
    values += [_BECH32_ALPHABET.index(char) for char in data]
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = (checksum & 0x1FFFFFF) << 5 ^ value
        for bit, generator in enumerate(_BECH32_GENERATOR):
            if top >> bit & 1:
                checksum ^= generator
    return checksum == 1


_AGE_RECIPIENT_PATTERN = "^age1[02-9ac-hj-np-z]{58}$"
_AGE_RECIPIENT = re.compile(_AGE_RECIPIENT_PATTERN)


def _check_age_recipient(value: str) -> str:
    # The value can be a private key pasted by mistake, so no message shows it.
    # A `1` separates the prefix from the key, so an X25519 key never starts so.
    if value.startswith("age1pq1"):
        raise ValueError(
            "post-quantum recipients are not supported; use `age-keygen -pq=false`"
        )
    if (
        _AGE_RECIPIENT.fullmatch(value) is None
        or not bech32_checksum_is_valid(value)
        # 52 characters of 5 bits hold the 32 bytes of the key and 4 zero bits.
        or _BECH32_ALPHABET.index(value[-_BECH32_CHECKSUM_LENGTH - 1]) & 0b1111
    ):
        raise ValueError("must be an age X25519 public key, which starts with age1")
    return value


AgeRecipient = Annotated[
    str,
    AfterValidator(_check_age_recipient),
    WithJsonSchema({"type": "string", "pattern": _AGE_RECIPIENT_PATTERN}),
]
"""An age X25519 public key."""

_JOB_ID = id_pattern("job").removeprefix("^").removesuffix("$")
_DownloadPath = Annotated[
    str, StringConstraints(pattern=f"^/api/admin/jobs/{_JOB_ID}/download$")
]

# Requests


# Wider than `Login`, because an import can store a login such as `a b`.
_ProjectOwner = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        min_length=1,
        max_length=LOGIN_LENGTH,
        pattern=r"^\s*[^\x00-\x1f\x7f-\x9f/]+\s*$",
    ),
    AfterValidator(lambda value: require_length(value, LOGIN_LENGTH)),
]
_PROJECT_OWNER: TypeAdapter[str] = TypeAdapter(_ProjectOwner)

_OWNER_RULE = "project_owner needs project_slug"
_SHARED_SLUG = "projects of several owners have this slug; set project_owner to "


def _can_be_sent(owner: str) -> bool:
    try:
        return _PROJECT_OWNER.validate_python(owner) == owner
    except ValidationError:
        return False


def shared_slug_detail(owners: Iterable[str]) -> str:
    """Return the `detail` of the 409 for a slug that several owners share.

    It names, in order, the owners that `project_owner` accepts, as many as fit
    whole into `DETAIL_MAX_LENGTH` characters. Each is a JSON string, because a
    login can hold a comma or a quotation mark.
    """
    detail = _SHARED_SLUG + "one of: "
    named = False
    for owner in sorted(filter(_can_be_sent, owners)):
        quoted = json.dumps(owner, ensure_ascii=False)
        longer = detail + (", " if named else "") + quoted
        if len(longer) <= DETAIL_MAX_LENGTH:
            detail, named = longer, True
    return detail if named else _SHARED_SLUG + "the login of one of them"


class ExportRequestCreate(BaseModel):
    """An export to start.

    The result is encrypted to `recipient`, so only the holder of the matching
    private key can read it. Generate the key pair on the client and never send
    the private key.
    """

    # The recipient can be a private key pasted by mistake.
    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        hide_input_in_errors=True,
        json_schema_extra={"x-constraints": [_OWNER_RULE]},
    )

    scope: Literal["definitions"] = Field(
        default="definitions",
        description="What to export. Records, such as runs, cannot be exported here.",
    )
    project_slug: Slug | None = Field(
        default=None,
        description=(
            "Export only the project with this slug. Left out or null: every project. "
            "Projects of several owners can share a slug; then `project_owner` is "
            "needed too."
        ),
    )
    project_owner: _ProjectOwner | None = Field(
        default=None,
        description=(
            "The login of the owner of the project that `project_slug` names, which "
            "is needed with it. The login is trimmed and lowercased, and holds no "
            "control character and no `/`."
        ),
    )
    recipient: AgeRecipient = Field(
        description=(
            "The age X25519 public key to encrypt to, as `age-keygen -pq=false` "
            "writes it. Its checksum is checked. Post-quantum keys are not supported."
        )
    )

    @model_validator(mode="after")
    def _require_slug(self) -> Self:
        if self.project_owner is not None and self.project_slug is None:
            raise ValueError(_OWNER_RULE)
        return self


class ImportBundleUpload(BaseModel):
    """The form to upload a bundle with."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    bundle: bytes = Field(
        description=f"The signed bundle, at most {MAX_BUNDLE_BYTES} bytes."
    )


class ImportBundleUploaded(BaseModel):
    """A stored bundle, ready to be imported."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    bundle_id: BundleId
    sha256: Sha256Hex = Field(description="The SHA-256 of the received bytes.")
    size_bytes: int = Field(ge=1, le=MAX_BUNDLE_BYTES)
    expires_at: AwareDatetime = Field(
        description="When the bundle is deleted, one hour after the upload."
    )


_GRANTS_HASH_RULE = (
    "expected_role_grants_sha256 is required when apply and allow_role_grants "
    "are both true"
)


class ImportRequestCreate(BaseModel):
    """An import to start.

    Run a dry run first, review its result, then send the request again with
    `apply`.
    """

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        json_schema_extra={"x-constraints": [_GRANTS_HASH_RULE]},
    )

    bundle_id: BundleId
    expected_sha256: Sha256Hex = Field(
        description=(
            "The SHA-256 of the bundle to import. It must equal the one of the "
            "upload, which binds the request to that exact content."
        )
    )
    apply: StrictBool = Field(
        default=False,
        description="Write the changes. False: a dry run, which only reports them.",
    )
    merge: StrictBool = Field(
        description=(
            "Whether the bundle may add to tables that already hold rows. False: the "
            "importer refuses the bundle when a table that it writes to holds any "
            "row. `conflicts` of a dry run lists such tables, within its limit of "
            "200. A bundle with records, such as runs, is refused with either value: "
            "this API imports definitions only."
        )
    )
    allow_role_grants: StrictBool = Field(
        default=False,
        description=(
            "Accept a bundle that holds grants, which are the rows that `role_grants` "
            "of a dry run lists. New viewers and project members who are not admins "
            "do not need it, nor do the other rows that `role_grants` names as no "
            "grants. False with `apply`: the importer refuses a bundle that holds any "
            "grant, and writes nothing."
        ),
    )
    expected_role_grants_sha256: Sha256Hex | None = Field(
        default=None,
        description=(
            "The `role_grants_sha256` of a dry run of the same bundle, so that only "
            "reviewed grants are applied. Required when `apply` and "
            "`allow_role_grants` are both true."
        ),
    )

    @model_validator(mode="after")
    def _require_reviewed_grants(self) -> Self:
        if (
            self.apply
            and self.allow_role_grants
            and self.expected_role_grants_sha256 is None
        ):
            raise ValueError(_GRANTS_HASH_RULE)
        return self


class AdminJobPath(BaseModel):
    """Names a job."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    job_id: JobId


class AdminJobQuery(PageQuery):
    """Query parameters of the job list."""

    kind: AdminJobKind | None = Field(
        default=None, description="Return only jobs of this kind."
    )
    state: AdminJobState | None = Field(
        default=None, description="Return only jobs in this state."
    )


# Results


class AdminJobErrorCode(StrEnum):
    """The reason a job failed.

    `bundle_invalid` covers every refusal of the importer that has no code of its
    own. Some of them depend on the database, so a dry run cannot foresee them.
    """

    signature_invalid = "signature_invalid"
    signature_absent = "signature_absent"
    revision_mismatch = "revision_mismatch"
    role_grants_refused = "role_grants_refused"
    role_grants_changed = "role_grants_changed"
    conflict = "conflict"
    bundle_missing = "bundle_missing"
    bundle_invalid = "bundle_invalid"
    bundle_hash_mismatch = "bundle_hash_mismatch"
    bundle_too_large = "bundle_too_large"
    timeout = "timeout"
    internal = "internal"


class AdminJobError(BaseModel):
    """Why a job failed."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    code: AdminJobErrorCode = Field(
        description="The reason. Clients branch on this value."
    )
    message: str = Field(
        max_length=500,
        description=(
            "A fixed text for the code. It holds no path, SQL or value of the bundle."
        ),
    )


class ExportResult(BaseModel):
    """What an export produced."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["export"]
    sha256: Sha256Hex = Field(description="The SHA-256 of the encrypted file.")
    size_bytes: int = Field(
        ge=1, le=MAX_BUNDLE_BYTES, description="The size of the encrypted file."
    )
    download_path: _DownloadPath = Field(
        description=(
            "The path of this API that returns the encrypted file of this job."
        )
    )


class ImportCount(BaseModel):
    """How many rows of one kind a bundle holds."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: str
    count: int = Field(ge=0)


class RoleGrant(BaseModel):
    """One grant: a row that gives someone privileged access, or a project that ends up with several areas.

    `role_grants` of an import result says which rows count. `scope` tells which fields apply. A field that does not apply is null.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    # The fields and types are those that the importer hashes, so a change here
    # must keep `role_grants_sha256` reproducible from this model.
    scope: Literal["platform", "project", "identity", "credential", "account"]
    login: str | None = Field(
        description=(
            "The user who gains access. In the scope `account`, for a tool bound to an "
            "account without a credential, the user whom the account represents, if "
            "any, and null for a project with several areas. Null in the scope "
            "`credential`: there `target.account.represents` names that user, if any."
        )
    )
    role: Literal["admin", "operator", "viewer"] | None = Field(
        description=(
            "The role granted on the platform or in the project. For an identity, "
            "the platform role of its user."
        )
    )
    project_owner: str | None = Field(
        description=(
            "The login of the owner of the project; set for a project admin and for a "
            "project with several areas."
        )
    )
    project_slug: Slug | None
    identity: str | None = Field(
        description=(
            "The sign-in identity that is linked to the user, as `<surface>:<id>`."
        )
    )
    tailnet: str | None
    verified: bool | None = Field(
        description="Whether the bundle marks the identity as verified."
    )
    memberships: list[str] | None = Field(
        description=(
            "Every membership the user has after the import, as "
            "`<owner>/<project>:<role>`; set for an identity."
        )
    )
    break_glass: bool = Field(
        description=(
            "Whether the grant concerns the break-glass user or identity, also as the "
            "user whom the account of a tool or credential represents."
        )
    )
    credential_ref: str | None = Field(
        description=(
            "The credential, as `<owner>/<slug>` or `<owner>/<project>/<slug>`."
        )
    )
    credential_id: CredentialId | None
    used_by: str | None = Field(
        description=(
            "The row that sends the credential somewhere or uses the account, as "
            "`<table>:<key>`; null for the credential itself and for a project with "
            "several areas."
        )
    )
    target: dict[str, JsonValue] | None = Field(
        description=(
            "Where the credential is sent or what the account is used for: the "
            "endpoint of a model deployment, or for a binding of an integration, the "
            "integration's slug and transport, the binding's configuration and access, "
            "and the `account` with its id, slug, provider, kind, area and the login it "
            "represents. For a credential itself, the `account` it belongs to, if any. "
            "For a project with several areas, the slugs of all its `areas` after the "
            "import."
        )
    )


class ImportResult(BaseModel):
    """What an import did or, for a dry run, would do."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    kind: Literal["import"]
    signature: Literal["valid", "absent", "invalid"] = Field(
        description=(
            "Only a bundle with a `valid` signature can be applied. A dry run reports "
            "the other two values without failing."
        )
    )
    applied: bool = Field(
        description=(
            "False for a dry run, which writes nothing. True only with a `valid` "
            "signature."
        )
    )
    counts: list[ImportCount] = Field(
        description="The number of rows in the bundle for each kind, sorted by `kind`."
    )
    conflicts: list[str] = Field(
        max_length=200,
        description=(
            "Where the bundle collides with the database, as text to show. The "
            "entries have no fixed format or order. At most 200 are listed. An empty "
            "list does not mean that the bundle can be applied: see `signature`."
        ),
    )
    conflicts_total: int = Field(
        ge=0,
        description=(
            "The number of conflicts, which is more than `conflicts` lists when "
            "there are over 200."
        ),
    )
    role_grants: list[RoleGrant] = Field(
        description=(
            "Every row that gives someone privileged access: a user who is a platform "
            "admin or operator or the break-glass user; a project admin; an identity "
            "that is linked to an existing user, or is verified and linked to a new "
            "user with a privileged role, or is a break-glass identity; a row that "
            "adds or uses a credential; a tool bound to an outside account; and a "
            "project that gets an area and then has more than one, so that its data "
            "may mix. New viewers and project members who are not admins, a tool "
            "bound without an account, a new account or area, the first area of a "
            "project, and a binding of an agent, block or workflow are no grants and "
            "show only in `counts`. The list is in the order "
            "of the importer, and is never shortened or redacted, because "
            "`role_grants_sha256` covers it."
        )
    )
    role_grants_sha256: Sha256Hex = Field(
        description=(
            "Identifies the list of grants. Send it as `expected_role_grants_sha256` "
            "to apply exactly these grants."
        )
    )

    @model_validator(mode="after")
    def _check_signature(self) -> Self:
        if self.applied and self.signature != "valid":
            raise ValueError("only a bundle with a valid signature can be applied")
        return self


class AdminJob(BaseModel):
    """An export or import job."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: JobId
    kind: AdminJobKind
    state: AdminJobState
    requested_by: UserSummary
    created_at: AwareDatetime
    started_at: AwareDatetime | None = Field(
        description="Null for a job that has not started or never did."
    )
    finished_at: AwareDatetime | None = Field(
        description=(
            "Set once the job has succeeded, failed or been cancelled. An expired "
            "export keeps it."
        )
    )
    expires_at: AwareDatetime | None = Field(
        description=(
            "When the file of an export is deleted, 24 hours after the request, "
            "whatever the state of the job; null for an import."
        )
    )
    error: AdminJobError | None = Field(
        description="Set exactly when the state is `failed`."
    )
    result: (
        Annotated[ExportResult | ImportResult, Field(discriminator="kind")] | None
    ) = Field(
        description=(
            "Set exactly when the state is `succeeded`. An export loses it when "
            "it expires."
        )
    )

    @model_validator(mode="after")
    def _check_state(self) -> Self:
        if self.state == AdminJobState.expired and self.kind != AdminJobKind.export:
            raise ValueError("only an export expires")
        if (self.result is not None) != (self.state == AdminJobState.succeeded):
            raise ValueError("result is set exactly when the state is succeeded")
        if (self.error is not None) != (self.state == AdminJobState.failed):
            raise ValueError("error is set exactly when the state is failed")
        if self.result is not None and self.result.kind != self.kind:
            raise ValueError("result and job must have the same kind")
        if (
            isinstance(self.result, ExportResult)
            and self.result.download_path != f"/api/admin/jobs/{self.id}/download"
        ):
            raise ValueError("download_path must name the job that holds it")
        if (self.finished_at is not None) != (self.state in FINISHED_JOB_STATES):
            raise ValueError("finished_at is set exactly when the job is finished")
        return self


class AdminJobList(BaseModel):
    """One page of jobs."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[AdminJob]
    next_cursor: str | None
