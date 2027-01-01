"""What a paused run asks, what a person may answer, and the hash of an answer.

A prompt and its answer share a ``kind``, which picks the model in ``PausePrompt``
and ``PauseAnswer``. ``validate_pause_answer`` checks an answer against the prompt
it belongs to. ``pause_answer_verdict`` is all that an event may say about an
answer: the text of a prompt or an answer is stored encrypted and never in an event
(ADR 019).

The models are strict, so ``"true"`` or ``1`` is no boolean, and the text of their
validation errors does not show the input. Validate a union with
``PAUSE_PROMPT_ADAPTER`` or ``PAUSE_ANSWER_ADAPTER``: a plain ``TypeAdapter`` shows the
input, because only the outermost type decides. ``ValidationError.errors()`` always
holds it. An unknown field is refused without its name, which can be private too.

An ``ObjectRef`` in a prompt or an answer can name any stored object. Whoever accepts or
loads one checks that the object belongs to the run or the project.
"""

import math
from collections.abc import Collection, Mapping
from dataclasses import asdict
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Final, Literal, Self

from pydantic import (
    AfterValidator,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from contracts.admin_jobs import Sha256Hex
from contracts.definitions import GuardedModel
from contracts.permissions import (
    MAX_JSON_INT,
    _domain_sha256,
    _validate_visible_text,
    canonical_jcs,
)
from contracts.run_types import ObjectRef
from contracts.text import INVISIBLE
from contracts.uids import CUID2_BODY_PATTERN, ArtifactId, PermissionRequestId

PAUSE_ANSWER_HASH_DOMAIN: Final = "ad-pause-v1"
"""Domain separation prefix for the SHA-256 digest of an answer."""

MAX_PAUSE_TEXT_LENGTH: Final = 1024
"""The most characters of a question, a summary, a choice or a text answer."""

MAX_PAUSE_CHOICES: Final = 32
"""The most choices that one question offers."""

# The change that adds the `run_pauses` table registers the prefix in `contracts.uids`,
# because a registered prefix is also part of the database's CHECKs.
PauseId = Annotated[str, StringConstraints(pattern=rf"^pause-{CUID2_BODY_PATTERN}$")]
"""The id of one pause of a run."""


class PauseKind(StrEnum):
    """Why a run waits."""

    question = "question"
    permission_decision = "permission_decision"
    artifact_approval = "artifact_approval"
    plan_approval = "plan_approval"
    outcome_unknown = "outcome_unknown"
    operator_pause = "operator_pause"


class PauseStatus(StrEnum):
    """Where a pause stands. Every status but ``open`` is final.

    ``cancelled`` means that the pause was withdrawn: the run was cancelled or killed
    while it waited, or an operator's pause could not be delivered to it.
    ``interrupted`` means that the pause was open when a backup was restored.
    """

    open = "open"
    answered = "answered"
    cancelled = "cancelled"
    expired = "expired"
    interrupted = "interrupted"


class PauseAnswerVerdict(StrEnum):
    """What an answer decided, without anything a person wrote.

    ``answered`` stands for the answer to a question, whatever its value.
    """

    answered = "answered"
    approved = "approved"
    denied = "denied"
    changes_requested = "changes_requested"
    rejected = "rejected"
    already_happened = "already_happened"
    safe_to_retry = "safe_to_retry"
    abort_run = "abort_run"
    resume = "resume"


PAUSE_KIND_VERDICTS: Final[Mapping[PauseKind, frozenset[PauseAnswerVerdict]]] = (
    MappingProxyType(
        {
            PauseKind.question: frozenset({PauseAnswerVerdict.answered}),
            PauseKind.permission_decision: frozenset(
                {PauseAnswerVerdict.approved, PauseAnswerVerdict.denied}
            ),
            PauseKind.artifact_approval: frozenset(
                {
                    PauseAnswerVerdict.approved,
                    PauseAnswerVerdict.changes_requested,
                    PauseAnswerVerdict.rejected,
                }
            ),
            PauseKind.plan_approval: frozenset(
                {PauseAnswerVerdict.approved, PauseAnswerVerdict.rejected}
            ),
            PauseKind.outcome_unknown: frozenset(
                {
                    PauseAnswerVerdict.already_happened,
                    PauseAnswerVerdict.safe_to_retry,
                    PauseAnswerVerdict.abort_run,
                }
            ),
            PauseKind.operator_pause: frozenset({PauseAnswerVerdict.resume}),
        }
    )
)
"""The verdicts that an answer of each kind can have."""


def _check_text(value: str) -> str:
    text = _validate_visible_text(value, max_length=MAX_PAUSE_TEXT_LENGTH)
    # The call above refuses these too. This keeps them out if its rule ever changes.
    if INVISIBLE.search(text) is not None:
        raise ValueError("must not contain control or invisible characters")
    return text


def _require_choice_list(value: object) -> object:
    # Without this, Pydantic also takes a set, whose order changes between processes.
    if not isinstance(value, (list, tuple)):
        raise ValueError("must be a list or a tuple")  # noqa: TRY004 -- Pydantic turns ValueError into ValidationError
    # `max_length` stops only at valid items, and each invalid one is an error.
    if len(value) > MAX_PAUSE_CHOICES:
        raise ValueError(f"must have at most {MAX_PAUSE_CHOICES} choices")
    return value


def _require_scalar(value: object) -> object:
    # `StrictFloat` rounds whatever has a `__float__`, such as a `Decimal`.
    if not isinstance(value, (bool, int, float, str)):
        raise ValueError("must be a boolean, a number or a text")  # noqa: TRY004 -- Pydantic turns ValueError into ValidationError
    return value


def _check_answer_value(value: bool | float | str) -> bool | float | str:
    if isinstance(value, str):
        return _check_text(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("must be a finite number")
        if value.is_integer() and abs(value) > MAX_JSON_INT:
            raise ValueError("must be an integer that JavaScript holds exactly")
    elif not isinstance(value, bool) and abs(value) > MAX_JSON_INT:
        raise ValueError("must be an integer that JavaScript holds exactly")
    return value


def _refuse_unknown_fields(data: object, known: Collection[str]) -> None:
    # Pydantic's own error names the field, and so does the one of `GuardedModel`.
    if isinstance(data, Mapping) and any(name not in known for name in data):
        raise ValueError("Extra inputs are not permitted")


def _check_ref_fields(value: object) -> object:
    # Pydantic takes an instance of a dataclass as it is, even one that was changed.
    if isinstance(value, ObjectRef):
        return asdict(value)
    _refuse_unknown_fields(value, ObjectRef.__dataclass_fields__)
    return value


_Text = Annotated[str, AfterValidator(_check_text)]
_Ref = Annotated[ObjectRef, BeforeValidator(_check_ref_fields)]


class _PauseModel(GuardedModel):
    # With "always", an adapter also checks an instance that skipped validation.
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        strict=True,
        hide_input_in_errors=True,
        revalidate_instances="always",
    )

    # Runs before the check of `GuardedModel`, because a subclass's validator does.
    @model_validator(mode="before")
    @classmethod
    def _check_field_names(cls, data: object) -> object:
        _refuse_unknown_fields(data, cls.model_fields)
        return data

    def _raise_frozen(self, name: str) -> None:
        # Pydantic's frozen-field ValidationError includes `input_value` even with
        # `hide_input_in_errors=True`, so raise with `hide_input=True` explicitly.
        # Omit unknown attribute names from `loc` so private names are never echoed.
        loc = (name,) if name in type(self).model_fields else ()
        raise ValidationError.from_exception_data(
            type(self).__name__,
            [{"type": "frozen_instance", "loc": loc, "input": None}],
            hide_input=True,
        )

    def __setattr__(  # pyrefly: ignore[bad-class-definition]
        self, name: str, value: object
    ) -> None:
        self._raise_frozen(name)

    def __delattr__(  # pyrefly: ignore[bad-class-definition]
        self, name: str
    ) -> None:
        self._raise_frozen(name)


# Prompts


class QuestionPrompt(_PauseModel):
    """A question with one answer of the declared type.

    ``choices`` is set exactly when ``answer_type`` is ``choice``.
    """

    kind: Literal[PauseKind.question] = PauseKind.question
    question: _Text = Field(repr=False)
    answer_type: Literal["text", "boolean", "integer", "number", "choice"]
    # A stored prompt holds a list. The items are still strict.
    choices: Annotated[
        tuple[_Text, ...],
        Field(strict=False, max_length=MAX_PAUSE_CHOICES, repr=False),
        BeforeValidator(_require_choice_list),
    ] = ()

    @model_validator(mode="after")
    def _check_choices(self) -> Self:
        if bool(self.choices) != (self.answer_type == "choice"):
            raise ValueError("choices are set exactly when answer_type is choice")
        if len(set(self.choices)) != len(self.choices):
            raise ValueError("choices names a choice twice")
        return self


class PermissionDecisionPrompt(_PauseModel):
    """A request to approve one frozen action envelope (ADR 018)."""

    kind: Literal[PauseKind.permission_decision] = PauseKind.permission_decision
    summary: _Text = Field(repr=False)
    permission_request_id: PermissionRequestId
    envelope_sha256: Sha256Hex


class ArtifactApprovalPrompt(_PauseModel):
    """A request to review an artifact."""

    kind: Literal[PauseKind.artifact_approval] = PauseKind.artifact_approval
    summary: _Text = Field(repr=False)
    artifact_id: ArtifactId
    artifact_ref: _Ref


class PlanApprovalPrompt(_PauseModel):
    """A request to approve a plan before the run carries it out."""

    kind: Literal[PauseKind.plan_approval] = PauseKind.plan_approval
    summary: _Text = Field(repr=False)
    plan_ref: _Ref


class OutcomeUnknownPrompt(_PauseModel):
    """A request to find out whether a step's outside action happened."""

    kind: Literal[PauseKind.outcome_unknown] = PauseKind.outcome_unknown
    summary: _Text = Field(repr=False)


class OperatorPausePrompt(_PauseModel):
    """A pause that an operator asked for."""

    kind: Literal[PauseKind.operator_pause] = PauseKind.operator_pause
    summary: _Text | None = Field(default=None, repr=False)


# Answers


class QuestionAnswer(_PauseModel):
    """The answer to a question. ``validate_pause_answer`` checks its type."""

    kind: Literal[PauseKind.question] = PauseKind.question
    value: Annotated[
        StrictBool | StrictInt | StrictFloat | StrictStr,
        BeforeValidator(_require_scalar),
        AfterValidator(_check_answer_value),
    ] = Field(repr=False)


class PermissionDecisionAnswer(_PauseModel):
    """A decision on the request and the exact envelope that were shown."""

    kind: Literal[PauseKind.permission_decision] = PauseKind.permission_decision
    verdict: Literal["approved", "denied"]
    permission_request_id: PermissionRequestId
    envelope_sha256: Sha256Hex


class ArtifactApprovalAnswer(_PauseModel):
    """A review of an artifact. The reviewer's notes are a stored object."""

    kind: Literal[PauseKind.artifact_approval] = PauseKind.artifact_approval
    verdict: Literal["approved", "changes_requested", "rejected"]
    annotations_ref: _Ref | None = None


class PlanApprovalAnswer(_PauseModel):
    """A decision on a plan."""

    kind: Literal[PauseKind.plan_approval] = PauseKind.plan_approval
    verdict: Literal["approved", "rejected"]


class OutcomeUnknownAnswer(_PauseModel):
    """What a person found out about an outside action, or that the run must end."""

    kind: Literal[PauseKind.outcome_unknown] = PauseKind.outcome_unknown
    resolution: Literal["already_happened", "safe_to_retry", "abort_run"]


class OperatorResumeAnswer(_PauseModel):
    """The end of an operator's pause."""

    kind: Literal[PauseKind.operator_pause] = PauseKind.operator_pause
    action: Literal["resume"]


def _check_kind(value: object) -> object:
    # Pydantic's own error for an unknown tag repeats the tag.
    kind = (
        value.get("kind")
        if isinstance(value, Mapping)
        else getattr(value, "kind", None)
    )
    try:
        PauseKind(kind)
    except ValueError:
        raise ValueError("missing or unknown pause kind") from None
    return value


PausePrompt = Annotated[
    QuestionPrompt
    | PermissionDecisionPrompt
    | ArtifactApprovalPrompt
    | PlanApprovalPrompt
    | OutcomeUnknownPrompt
    | OperatorPausePrompt,
    Field(discriminator="kind"),
    BeforeValidator(_check_kind),
]
"""The prompt of any pause, told apart by ``kind``."""

PauseAnswer = Annotated[
    QuestionAnswer
    | PermissionDecisionAnswer
    | ArtifactApprovalAnswer
    | PlanApprovalAnswer
    | OutcomeUnknownAnswer
    | OperatorResumeAnswer,
    Field(discriminator="kind"),
    BeforeValidator(_check_kind),
]
"""The answer to any pause, told apart by ``kind``."""

_HIDE_INPUT = ConfigDict(hide_input_in_errors=True)
PAUSE_PROMPT_ADAPTER: Final[TypeAdapter[PausePrompt]] = TypeAdapter(
    PausePrompt, config=_HIDE_INPUT
)
"""Validates a prompt of any kind without showing the input in the error text."""

PAUSE_ANSWER_ADAPTER: Final[TypeAdapter[PauseAnswer]] = TypeAdapter(
    PauseAnswer, config=_HIDE_INPUT
)
"""Validates an answer of any kind without showing the input in the error text."""


def _matches_question(prompt: QuestionPrompt, value: bool | float | str) -> bool:
    if prompt.answer_type == "choice":
        return value in prompt.choices
    if prompt.answer_type == "text":
        return isinstance(value, str)
    if prompt.answer_type == "boolean":
        return isinstance(value, bool)
    # A bool is an int in Python.
    if isinstance(value, bool):
        return False
    return isinstance(value, int if prompt.answer_type == "integer" else (int, float))


def validate_pause_answer(prompt: PausePrompt, answer: PauseAnswer) -> None:
    """Raise ``ValueError`` unless ``answer`` is an answer to ``prompt``.

    Both are validated again, so an instance that skipped validation cannot pass. The
    kinds must match, a question's answer must have the declared type or be one of the
    choices, and a permission decision must name the request and the envelope that the
    prompt showed. No message repeats a value.
    """
    checked_prompt = PAUSE_PROMPT_ADAPTER.validate_python(prompt)
    checked_answer = PAUSE_ANSWER_ADAPTER.validate_python(answer)
    if checked_prompt.kind != checked_answer.kind:
        raise ValueError("the answer is for a pause of another kind")
    if isinstance(checked_prompt, QuestionPrompt) and isinstance(
        checked_answer, QuestionAnswer
    ):
        if not _matches_question(checked_prompt, checked_answer.value):
            raise ValueError("the answer does not match the question")
    elif (
        isinstance(checked_prompt, PermissionDecisionPrompt)
        and isinstance(checked_answer, PermissionDecisionAnswer)
        and (checked_prompt.permission_request_id, checked_prompt.envelope_sha256)
        != (checked_answer.permission_request_id, checked_answer.envelope_sha256)
    ):
        raise ValueError("the answer is for another permission request or envelope")


def pause_answer_verdict(answer: PauseAnswer) -> PauseAnswerVerdict:
    """Return what ``answer`` decided, which is safe to store in an event."""
    checked = PAUSE_ANSWER_ADAPTER.validate_python(answer)
    if isinstance(checked, QuestionAnswer):
        return PauseAnswerVerdict.answered
    if isinstance(checked, OutcomeUnknownAnswer):
        return PauseAnswerVerdict(checked.resolution)
    if isinstance(checked, OperatorResumeAnswer):
        return PauseAnswerVerdict(checked.action)
    return PauseAnswerVerdict(checked.verdict)


def hash_pause_answer(answer: PauseAnswer) -> str:
    """Return the domain-separated SHA-256 hex digest of ``answer``.

    The hash covers the RFC 8785 canonical JSON of every field that is not ``None``, but
    not the pause, so compare it only together with the pause's id. The number 1 and the
    number 1.0 are the same in that form. Hashes are stored and compared by later
    releases, so a new field of an answer must default to ``None``. The hash has no key:
    whoever sees the hash of a short answer can guess the answer, so keep it out of
    events and logs.
    """
    checked = PAUSE_ANSWER_ADAPTER.validate_python(answer)
    canonical = canonical_jcs(checked.model_dump(mode="json", exclude_none=True))
    return _domain_sha256(PAUSE_ANSWER_HASH_DOMAIN, canonical)
