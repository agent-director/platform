"""Tests for the pause prompts and answers, their hash, and the pause run events."""

import hashlib
import json
from collections.abc import Callable
from decimal import Decimal
from fractions import Fraction
from types import SimpleNamespace
from typing import Any, get_args

import pytest
from pydantic import BaseModel, ValidationError

import contracts
from contracts.definitions import GuardedModel
from contracts.pauses import (
    MAX_PAUSE_CHOICES,
    MAX_PAUSE_TEXT_LENGTH,
    PAUSE_ANSWER_ADAPTER,
    PAUSE_ANSWER_HASH_DOMAIN,
    PAUSE_KIND_VERDICTS,
    PAUSE_PROMPT_ADAPTER,
    ArtifactApprovalAnswer,
    ArtifactApprovalPrompt,
    OperatorPausePrompt,
    OperatorResumeAnswer,
    OutcomeUnknownAnswer,
    OutcomeUnknownPrompt,
    PauseAnswer,
    PauseAnswerVerdict,
    PauseKind,
    PausePrompt,
    PauseStatus,
    PermissionDecisionAnswer,
    PermissionDecisionPrompt,
    PlanApprovalAnswer,
    PlanApprovalPrompt,
    QuestionAnswer,
    QuestionPrompt,
    hash_pause_answer,
    pause_answer_verdict,
    validate_pause_answer,
)
from contracts.run_events import (
    RunErrorCode,
    RunEventType,
    validate_event_payload,
)
from contracts.run_types import ObjectRef

_BODY = "a" + "1" * 23
_REQUEST_ID = "permreq-" + _BODY
_SHA = "0123456789abcdef" * 4
_REF: dict[str, object] = {
    "key": f"runs/run-{_BODY}/pause-0",
    "mac": "key-1:" + _SHA,
    "size": 7,
}
_PROMPTS: Any = PAUSE_PROMPT_ADAPTER
_ANSWERS: Any = PAUSE_ANSWER_ADAPTER

_PROMPT_EXAMPLES: dict[PauseKind, tuple[type[BaseModel], dict[str, Any]]] = {
    PauseKind.question: (
        QuestionPrompt,
        {"question": "Which branch?", "answer_type": "choice", "choices": ["a", "b"]},
    ),
    PauseKind.permission_decision: (
        PermissionDecisionPrompt,
        {
            "summary": "Post a comment",
            "permission_request_id": _REQUEST_ID,
            "envelope_sha256": _SHA,
        },
    ),
    PauseKind.artifact_approval: (
        ArtifactApprovalPrompt,
        {
            "summary": "Review the report",
            "artifact_id": "artifact-" + _BODY,
            "artifact_ref": _REF,
        },
    ),
    PauseKind.plan_approval: (
        PlanApprovalPrompt,
        {"summary": "Review the plan", "plan_ref": _REF},
    ),
    PauseKind.outcome_unknown: (OutcomeUnknownPrompt, {"summary": "Was it sent?"}),
    PauseKind.operator_pause: (OperatorPausePrompt, {"summary": "Maintenance"}),
}
_ANSWER_EXAMPLES: dict[PauseKind, tuple[type[BaseModel], dict[str, Any]]] = {
    PauseKind.question: (QuestionAnswer, {"value": "a"}),
    PauseKind.permission_decision: (
        PermissionDecisionAnswer,
        {
            "verdict": "approved",
            "permission_request_id": _REQUEST_ID,
            "envelope_sha256": _SHA,
        },
    ),
    PauseKind.artifact_approval: (
        ArtifactApprovalAnswer,
        {"verdict": "changes_requested", "annotations_ref": _REF},
    ),
    PauseKind.plan_approval: (PlanApprovalAnswer, {"verdict": "rejected"}),
    PauseKind.outcome_unknown: (OutcomeUnknownAnswer, {"resolution": "safe_to_retry"}),
    PauseKind.operator_pause: (OperatorResumeAnswer, {"action": "resume"}),
}
_ALL_EXAMPLES = [
    pytest.param(adapter, model, {"kind": kind.value} | fields, id=model.__name__)
    for adapter, examples in (
        (_PROMPTS, _PROMPT_EXAMPLES),
        (_ANSWERS, _ANSWER_EXAMPLES),
    )
    for kind, (model, fields) in examples.items()
]
_HIDDEN = [
    "\0",
    "\n",
    "\x1b",
    "\x7f",
    "\xad",
    "\u061c",
    "\u180e",
    "\u200b",
    "\u200d",
    "\u200e",
    "\u200f",
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2060",
    "\u2066",
    "\u2069",
    "\u206f",
    "\u2800",
    "\ufeff",
    "\ud800",
    "\udfff",
    "\U000e0000",
    "\U000e0041",
    "\U000e007f",
]


# Enums


def test_the_enums_are_the_fixed_lists() -> None:
    assert [member.value for member in PauseKind] == [
        "question",
        "permission_decision",
        "artifact_approval",
        "plan_approval",
        "outcome_unknown",
        "operator_pause",
    ]
    assert [member.value for member in PauseStatus] == [
        "open",
        "answered",
        "cancelled",
        "expired",
        "interrupted",
    ]
    assert {member.value for member in PauseAnswerVerdict} == {
        "answered",
        "approved",
        "denied",
        "changes_requested",
        "rejected",
        "already_happened",
        "safe_to_retry",
        "abort_run",
        "resume",
    }
    for enum in (PauseKind, PauseStatus, PauseAnswerVerdict):
        assert all(member.name == member.value for member in enum)


# Strict models and discriminated unions


def test_every_kind_has_one_prompt_and_one_answer() -> None:
    for union, examples in (
        (PausePrompt, _PROMPT_EXAMPLES),
        (PauseAnswer, _ANSWER_EXAMPLES),
    ):
        assert list(examples) == list(PauseKind)
        members = get_args(get_args(union)[0])
        assert set(members) == {model for model, _ in examples.values()}


@pytest.mark.parametrize(("adapter", "model", "example"), _ALL_EXAMPLES)
def test_a_union_picks_the_model_and_survives_a_round_trip(
    adapter: Any, model: type[BaseModel], example: dict[str, Any]
) -> None:
    value = adapter.validate_python(example)
    assert type(value) is model
    dumped = value.model_dump(mode="json")
    assert example.items() <= dumped.items()
    assert adapter.validate_python(dumped) == value
    assert adapter.validate_json(json.dumps(dumped)) == value
    # The kind may be left out only where the model is already known.
    fields = {name: item for name, item in example.items() if name != "kind"}
    assert model.model_validate(fields) == value
    with pytest.raises(ValidationError, match="unknown pause kind"):
        adapter.validate_python(fields)


@pytest.mark.parametrize(("adapter", "model", "example"), _ALL_EXAMPLES)
def test_a_model_is_guarded_strict_frozen_and_hides_its_input(
    adapter: Any, model: type[BaseModel], example: dict[str, Any]
) -> None:
    assert issubclass(model, GuardedModel)
    expected = {
        "extra": "forbid",
        "frozen": True,
        "strict": True,
        "hide_input_in_errors": True,
    }
    assert expected.items() <= model.model_config.items()
    value = model.model_validate(example)
    with pytest.raises(ValidationError, match="frozen") as frozen_info:
        setattr(value, "kind", "zz-marker")  # noqa: B010
    assert "zz-marker" not in str(frozen_info.value)
    assert "zz-marker" not in json.dumps(frozen_info.value.errors(), default=str)
    with pytest.raises(ValidationError, match="frozen") as unknown_attr_info:
        setattr(value, "zz_unknown_attr_7391", "zz-marker")  # noqa: B010
    assert "zz-marker" not in str(unknown_attr_info.value)
    assert "7391" not in str(unknown_attr_info.value)
    assert "7391" not in json.dumps(unknown_attr_info.value.errors(), default=str)
    with pytest.raises(ValidationError, match="frozen") as del_attr_info:
        delattr(value, "zz_unknown_attr_7391")
    assert "7391" not in str(del_attr_info.value)
    assert "7391" not in json.dumps(del_attr_info.value.errors(), default=str)
    with pytest.raises(ValidationError, match="Extra inputs are not permitted") as info:
        adapter.validate_python(example | {"note": "zz-marker"})
    assert "zz-marker" not in str(info.value)


@pytest.mark.parametrize(("adapter", "model", "example"), _ALL_EXAMPLES)
def test_no_field_is_coerced_or_echoed(
    adapter: Any, model: type[BaseModel], example: dict[str, Any]
) -> None:
    marker = "zz marker\u202e7391"
    for name, good in example.items():
        for bad in (marker, marker.encode(), [marker], {"x": marker}):
            for validate in (adapter.validate_python, model.model_validate):
                with pytest.raises(ValidationError) as info:
                    validate(example | {name: bad})
                assert "7391" not in str(info.value), name
        if (name, good) != ("value", "a"):
            for bad in (1, True, 1.0):
                with pytest.raises(ValidationError):
                    adapter.validate_python(example | {name: bad})


@pytest.mark.parametrize("name", ["zz-marker-7391", "zz-marker-7391_token"])
@pytest.mark.parametrize(("adapter", "model", "example"), _ALL_EXAMPLES)
def test_the_name_of_an_unknown_field_is_not_repeated(
    adapter: Any, model: type[BaseModel], example: dict[str, Any], name: str
) -> None:
    inputs = [example | {name: "x"}]
    inputs += [
        example | {field: item | {name: "x"}}
        for field, item in example.items()
        if isinstance(item, dict)
    ]
    for data in inputs:
        for validate in (adapter.validate_python, model.model_validate):
            with pytest.raises(
                ValidationError, match="Extra inputs are not permitted"
            ) as info:
                validate(data)
            assert "7391" not in str(info.value)
        for validate_json in (adapter.validate_json, model.model_validate_json):
            with pytest.raises(
                ValidationError, match="Extra inputs are not permitted"
            ) as info:
                validate_json(json.dumps(data))
            assert "7391" not in str(info.value)


@pytest.mark.parametrize("adapter", [_PROMPTS, _ANSWERS])
@pytest.mark.parametrize("kind", ["zz-marker", None, 1, ["zz-marker"]])
def test_an_unknown_kind_is_refused_without_being_repeated(
    adapter: Any, kind: object
) -> None:
    with pytest.raises(ValidationError, match="unknown pause kind") as info:
        adapter.validate_python({"kind": kind})
    assert "zz-marker" not in str(info.value)


def test_the_kind_of_one_model_is_refused_by_another() -> None:
    with pytest.raises(ValidationError):
        PlanApprovalAnswer.model_validate(
            {"kind": "artifact_approval", "verdict": "approved"}
        )


@pytest.mark.parametrize(
    ("kind", "change"),
    [
        (PauseKind.permission_decision, {"verdict": "changes_requested"}),
        (PauseKind.permission_decision, {"permission_request_id": "grant-" + _BODY}),
        (PauseKind.permission_decision, {"envelope_sha256": _SHA.upper()}),
        (PauseKind.permission_decision, {"envelope_sha256": _SHA[1:]}),
        (PauseKind.artifact_approval, {"verdict": "denied"}),
        (PauseKind.artifact_approval, {"annotations_ref": _REF | {"size": "7"}}),
        (PauseKind.artifact_approval, {"annotations_ref": _REF | {"key": "../x"}}),
        (PauseKind.artifact_approval, {"annotations_ref": _REF | {"x": 1}}),
        (PauseKind.plan_approval, {"verdict": "changes_requested"}),
        (PauseKind.outcome_unknown, {"resolution": "retry"}),
        (PauseKind.operator_pause, {"action": "pause"}),
    ],
    ids=repr,
)
def test_an_answer_outside_its_closed_values_is_refused(
    kind: PauseKind, change: dict[str, object]
) -> None:
    _, fields = _ANSWER_EXAMPLES[kind]
    with pytest.raises(ValidationError):
        _ANSWERS.validate_python({"kind": kind.value} | fields | change)


def test_an_operator_pause_prompt_omits_summary_by_default() -> None:
    prompt = OperatorPausePrompt()
    assert prompt.summary is None
    assert OperatorPausePrompt(summary=None) == prompt
    assert _PROMPTS.validate_python({"kind": "operator_pause"}) == prompt
    dumped = prompt.model_dump(mode="json")
    assert dumped == {"kind": "operator_pause", "summary": None}
    assert _PROMPTS.validate_python(dumped) == prompt
    assert _PROMPTS.validate_json(json.dumps(dumped)) == prompt


def test_an_artifact_answer_takes_an_object_ref_or_none() -> None:
    ref = ObjectRef(key="runs/a", mac="k:" + _SHA, size=1)
    assert ArtifactApprovalAnswer(verdict="approved").annotations_ref is None
    answer = ArtifactApprovalAnswer(verdict="rejected", annotations_ref=ref)
    assert answer.annotations_ref == ref


# Text


def _question(text: str) -> object:
    return QuestionPrompt(question=text, answer_type="text")


def _choice(text: str) -> object:
    return QuestionPrompt(question="q", answer_type="choice", choices=(text,))


_TEXT_FIELDS: dict[str, Callable[[str], object]] = {
    "question": _question,
    "choice": _choice,
    "answer": lambda text: QuestionAnswer(value=text),
    "summary": lambda text: OutcomeUnknownPrompt(summary=text),
    "optional-summary": lambda text: OperatorPausePrompt(summary=text),
}


@pytest.mark.parametrize("field", _TEXT_FIELDS)
@pytest.mark.parametrize("character", _HIDDEN, ids=ascii)
def test_text_refuses_characters_that_do_not_show(field: str, character: str) -> None:
    for text in (f"ab{character}cd", character):
        with pytest.raises(ValidationError) as info:
            _TEXT_FIELDS[field](text)
        assert "ab" + character not in str(info.value)


def test_the_limits_are_the_documented_ones() -> None:
    assert (MAX_PAUSE_TEXT_LENGTH, MAX_PAUSE_CHOICES) == (1024, 32)


@pytest.mark.parametrize("field", _TEXT_FIELDS)
def test_text_has_limits_and_must_say_something(field: str) -> None:
    build = _TEXT_FIELDS[field]
    build("x" * MAX_PAUSE_TEXT_LENGTH)
    build("Größe: 日本 😀?")
    # Two characters each until they are normalized to one.
    build("e\u0301" * MAX_PAUSE_TEXT_LENGTH)
    for bad in (
        "",
        " ",
        " a",
        "a ",
        "x" * (MAX_PAUSE_TEXT_LENGTH + 1),
        "x" * (MAX_PAUSE_TEXT_LENGTH * 4 + 1),
    ):
        with pytest.raises(ValidationError):
            build(bad)


# Questions


@pytest.mark.parametrize(
    "change",
    [
        {"choices": []},
        {"choices": ["a", "a"]},
        # One text in two Unicode forms.
        {"choices": ["\u00e9", "e\u0301"]},
        {"choices": [f"c{i}" for i in range(MAX_PAUSE_CHOICES + 1)]},
        {"choices": ["a", 1]},
        {"answer_type": "text"},
        {"answer_type": "object"},
    ],
    ids=ascii,
)
def test_a_question_with_a_wrong_answer_schema_is_refused(
    change: dict[str, object],
) -> None:
    _, fields = _PROMPT_EXAMPLES[PauseKind.question]
    with pytest.raises(ValidationError):
        QuestionPrompt.model_validate(fields | change)


@pytest.mark.parametrize(
    "choices",
    [{"a", "b"}, frozenset({"a", "b"}), {"a": 1, "b": 2}.keys(), iter(("a", "b"))],
    ids=lambda choices: type(choices).__name__,
)
def test_choices_are_a_list_or_a_tuple(choices: object) -> None:
    fields = {"question": "q", "answer_type": "choice"}
    with pytest.raises(ValidationError, match="must be a list or a tuple"):
        QuestionPrompt.model_validate(fields | {"choices": choices})
    for good in (["b", "a"], ("b", "a")):
        prompt = QuestionPrompt.model_validate(fields | {"choices": good})
        assert prompt.choices == ("b", "a")


def test_the_number_of_choices_is_checked_before_the_choices() -> None:
    fields = {"question": "q", "answer_type": "choice"}
    most = [f"c{i}" for i in range(MAX_PAUSE_CHOICES)]
    prompt = QuestionPrompt.model_validate(fields | {"choices": most})
    assert prompt.choices == tuple(most)
    with pytest.raises(ValidationError, match="at most 32 choices") as info:
        QuestionPrompt.model_validate(fields | {"choices": [1] * 1000})
    assert info.value.error_count() == 1


@pytest.mark.parametrize(
    "value",
    [
        True,
        False,
        0,
        2**53 - 1,
        -(2**53 - 1),
        -0.0,
        0.0,
        1.0,
        -1.5,
        float(2**53 - 1),
        "a",
        "true",
    ],
)
def test_a_question_answer_keeps_the_type_of_its_value(value: object) -> None:
    answer = QuestionAnswer.model_validate({"value": value})
    assert type(answer.value) is type(value)
    assert answer.value == value


@pytest.mark.parametrize(
    "value",
    [
        None,
        [1],
        {"a": 1},
        b"a",
        2**53,
        -(2**53),
        float(2**53),
        -float(2**53),
        1e20,
        float("nan"),
        float("inf"),
        float("-inf"),
        Decimal("1.00000000000000000000001"),
        Decimal(1),
        Fraction(1, 3),
    ],
    ids=repr,
)
def test_a_question_answer_refuses_other_values(value: object) -> None:
    with pytest.raises(ValidationError):
        QuestionAnswer.model_validate({"value": value})


@pytest.mark.parametrize("field", _TEXT_FIELDS)
def test_repr_shows_no_text_of_a_prompt_or_an_answer(field: str) -> None:
    value = _TEXT_FIELDS[field]("zz-marker")
    assert "zz-marker" not in repr(value)
    assert "zz-marker" not in str(value)


@pytest.mark.parametrize("kind", [k for k in PauseKind if k != PauseKind.question])
def test_repr_shows_no_summary(kind: PauseKind) -> None:
    model, fields = _PROMPT_EXAMPLES[kind]
    value = model.model_validate(fields | {"summary": "zz-marker"})
    assert "zz-marker" not in repr(value)


@pytest.mark.parametrize(
    ("answer_type", "good", "bad"),
    [
        ("text", ["x"], [True, 1, 1.5]),
        ("boolean", [True, False], ["true", 1, 0, 1.0]),
        ("integer", [1, -1], ["1", True, 1.0]),
        ("number", [1, 1.5], ["1", True]),
        ("choice", ["a", "b"], ["c", "A", True, 1]),
    ],
)
def test_an_answer_must_match_the_type_that_its_question_declares(
    answer_type: str, good: list[object], bad: list[object]
) -> None:
    choices = ("a", "b") if answer_type == "choice" else ()
    prompt = QuestionPrompt.model_validate(
        {"question": "q", "answer_type": answer_type, "choices": choices}
    )
    for value in good:
        validate_pause_answer(prompt, QuestionAnswer.model_validate({"value": value}))
    for value in bad:
        with pytest.raises(ValueError, match="does not match the question"):
            validate_pause_answer(
                prompt, QuestionAnswer.model_validate({"value": value})
            )


def test_a_choice_answer_matches_after_nfc_normalization() -> None:
    nfc_prompt = QuestionPrompt(question="q", answer_type="choice", choices=("\u00e9",))
    nfd_prompt = QuestionPrompt(
        question="q", answer_type="choice", choices=("e\u0301",)
    )
    validate_pause_answer(nfc_prompt, QuestionAnswer(value="e\u0301"))
    validate_pause_answer(nfd_prompt, QuestionAnswer(value="\u00e9"))


# An answer against its prompt


@pytest.mark.parametrize("prompt_kind", list(PauseKind))
def test_an_answer_belongs_to_a_prompt_of_its_kind(prompt_kind: PauseKind) -> None:
    prompt_model, prompt_fields = _PROMPT_EXAMPLES[prompt_kind]
    prompt: Any = prompt_model.model_validate(prompt_fields)
    for kind, (model, fields) in _ANSWER_EXAMPLES.items():
        answer: Any = model.model_validate(fields)
        if kind == prompt_kind:
            validate_pause_answer(prompt, answer)
        else:
            with pytest.raises(ValueError, match="another kind"):
                validate_pause_answer(prompt, answer)


@pytest.mark.parametrize(
    "change",
    [{"envelope_sha256": "f" * 64}, {"permission_request_id": "permreq-b" + "2" * 23}],
    ids=repr,
)
def test_a_permission_answer_must_name_the_request_and_envelope_that_were_shown(
    change: dict[str, str],
) -> None:
    _, prompt_fields = _PROMPT_EXAMPLES[PauseKind.permission_decision]
    _, fields = _ANSWER_EXAMPLES[PauseKind.permission_decision]
    prompt = PermissionDecisionPrompt.model_validate(prompt_fields)
    answer = PermissionDecisionAnswer.model_validate(fields | change)
    with pytest.raises(ValueError, match="another permission request") as info:
        validate_pause_answer(prompt, answer)
    assert next(iter(change.values())) not in str(info.value)


# Verdicts


def test_every_closed_answer_value_has_a_verdict_of_its_kind() -> None:
    assert set(PAUSE_KIND_VERDICTS) == set(PauseKind)
    seen: set[PauseAnswerVerdict] = set()
    for kind, (model, fields) in _ANSWER_EXAMPLES.items():
        verdicts: set[PauseAnswerVerdict] = set()
        name = next(iter(fields))
        values = get_args(model.model_fields[name].annotation)
        for value in ["a"] if kind == PauseKind.question else values:
            answer: Any = model.model_validate(fields | {name: value})
            verdict = pause_answer_verdict(answer)
            assert verdict.value == (
                "answered" if kind == PauseKind.question else value
            )
            verdicts.add(verdict)
        assert PAUSE_KIND_VERDICTS[kind] == verdicts
        seen |= verdicts
    assert seen == set(PauseAnswerVerdict)
    writable: Any = PAUSE_KIND_VERDICTS
    with pytest.raises(TypeError):
        writable[PauseKind.question] = frozenset()


# Hashing

# A hash is stored and compared weeks later, so these must survive every release.
_ANSWER_DIGESTS = {
    PauseKind.question: (
        "fd56327950f34a009a610110d69f6e454bc9abcc051f0f34c436eb46a233fbde"
    ),
    PauseKind.permission_decision: (
        "6f9a58ec8d7bb9e0d29e81505cc79c3ba604f86afa9dcdab8ddf4fecabb69c22"
    ),
    PauseKind.artifact_approval: (
        "c78d664cb007837c1ca98b4a261b9f36a0bc9272bbd7d4647f99c1ae465521d0"
    ),
    PauseKind.plan_approval: (
        "3650fa29ab175a08c696bd6bd6706df1ac643aa14058dfba555befbf3966d6c6"
    ),
    PauseKind.outcome_unknown: (
        "9926c415f414956e5c770612ed03ae0c430de7191f3555d5dd79f811a6241e53"
    ),
    PauseKind.operator_pause: (
        "048b07a0e785d50c79d34330131f50e50241c84b3ca2f486404646f0c60a6aea"
    ),
}


def test_the_hash_is_domain_separated_sha256_of_canonical_json() -> None:
    assert PAUSE_ANSWER_HASH_DOMAIN == "ad-pause-v1"
    answer = ArtifactApprovalAnswer(verdict="approved")
    canonical = b'{"kind":"artifact_approval","verdict":"approved"}'
    expected = hashlib.sha256(b"ad-pause-v1\0" + canonical).hexdigest()
    assert hash_pause_answer(answer) == expected


@pytest.mark.parametrize("kind", _ANSWER_DIGESTS)
def test_the_hash_of_a_stored_answer_never_changes(kind: PauseKind) -> None:
    model, fields = _ANSWER_EXAMPLES[kind]
    answer: Any = model.model_validate(fields)
    assert hash_pause_answer(answer) == _ANSWER_DIGESTS[kind]


def test_the_hash_ignores_key_order_and_how_the_answer_was_built() -> None:
    _, fields = _ANSWER_EXAMPLES[PauseKind.permission_decision]
    example = {"kind": "permission_decision"} | fields
    reordered = dict(reversed(example.items()))
    hashes = {
        hash_pause_answer(_ANSWERS.validate_python(example)),
        hash_pause_answer(_ANSWERS.validate_python(reordered)),
        hash_pause_answer(_ANSWERS.validate_json(json.dumps(reordered))),
        hash_pause_answer(PermissionDecisionAnswer.model_validate(fields)),
    }
    assert len(hashes) == 1


def test_different_answers_have_different_hashes() -> None:
    answers: list[Any] = [
        model.model_validate(fields) for model, fields in _ANSWER_EXAMPLES.values()
    ]
    answers += [
        PlanApprovalAnswer(verdict="approved"),
        ArtifactApprovalAnswer(verdict="approved"),
        ArtifactApprovalAnswer(verdict="changes_requested"),
    ]
    answers += [QuestionAnswer(value=value) for value in (True, 1, "1", "true", "A")]
    assert len({hash_pause_answer(answer) for answer in answers}) == len(answers)


def test_numeric_equivalents_have_the_same_hash() -> None:
    assert hash_pause_answer(QuestionAnswer(value=1)) == hash_pause_answer(
        QuestionAnswer(value=1.0)
    )
    zero_hashes = {hash_pause_answer(QuestionAnswer(value=v)) for v in (0, 0.0, -0.0)}
    assert len(zero_hashes) == 1


def test_unicode_forms_of_a_text_have_the_same_hash() -> None:
    assert hash_pause_answer(QuestionAnswer(value="\u00e9")) == hash_pause_answer(
        QuestionAnswer(value="e\u0301")
    )


def test_an_answer_that_skipped_validation_is_not_hashed() -> None:
    mutated_ref = ObjectRef(key=f"runs/run-{_BODY}/x", mac="k:" + _SHA, size=1)
    object.__setattr__(mutated_ref, "key", "../zz-marker")
    mutated_extra = PlanApprovalAnswer(verdict="approved")
    object.__setattr__(mutated_extra, "zz_extra_7391", "zz-marker")
    mutated_model_extra = PlanApprovalAnswer(verdict="approved")
    object.__setattr__(
        mutated_model_extra, "__pydantic_extra__", {"zz_extra_7391": "zz-marker"}
    )
    bad_verdict: Any = "zz-marker"
    other_kind: Any = PauseKind.artifact_approval
    forged_answers: list[Any] = [
        PlanApprovalAnswer(verdict="approved").model_copy(
            update={"verdict": bad_verdict}
        ),
        PlanApprovalAnswer.model_construct(
            kind=PauseKind.plan_approval, verdict=bad_verdict
        ),
        PlanApprovalAnswer.model_construct(kind=bad_verdict, verdict="approved"),
        # A kind of another model, whose fields would fit.
        PlanApprovalAnswer.model_construct(kind=other_kind, verdict="approved"),
        mutated_extra,
        mutated_model_extra,
        QuestionAnswer.model_construct(kind=PauseKind.question, value=float("nan")),
        ArtifactApprovalAnswer.model_construct(
            kind=PauseKind.artifact_approval,
            verdict="approved",
            annotations_ref=mutated_ref,
        ),
    ]
    for forged in forged_answers:
        for check in (hash_pause_answer, pause_answer_verdict):
            with pytest.raises(ValidationError) as info:
                check(forged)
            assert "zz-marker" not in str(info.value)
            assert "7391" not in str(info.value)


@pytest.mark.parametrize("adapter", [_PROMPTS, _ANSWERS])
@pytest.mark.parametrize(
    "value", [SimpleNamespace(kind="zz-marker"), "zz-marker", None], ids=repr
)
def test_an_adapter_refuses_other_objects_without_showing_them(
    adapter: Any, value: object
) -> None:
    with pytest.raises(ValidationError, match="unknown pause kind") as info:
        adapter.validate_python(value)
    assert "zz-marker" not in str(info.value)


def test_a_changed_object_ref_of_a_prompt_is_refused() -> None:
    ref = ObjectRef(key="runs/a", mac="k:" + _SHA, size=1)
    prompt = PlanApprovalPrompt(summary="s", plan_ref=ref)
    object.__setattr__(prompt.plan_ref, "key", "../zz-marker")
    with pytest.raises(ValidationError) as info:
        validate_pause_answer(prompt, PlanApprovalAnswer(verdict="approved"))
    assert "zz-marker" not in str(info.value)


def test_validate_pause_answer_rejects_unvalidated_models() -> None:
    valid_prompt = QuestionPrompt(question="q", answer_type="number")
    forged_answer = QuestionAnswer.model_construct(
        kind=PauseKind.question, value=float("nan")
    )
    with pytest.raises(ValidationError):
        validate_pause_answer(valid_prompt, forged_answer)
    forged_prompt = QuestionPrompt.model_construct(
        kind=PauseKind.question,
        question="bad\u202etext",
        answer_type="text",
        choices=(),
    )
    with pytest.raises(ValidationError):
        validate_pause_answer(forged_prompt, QuestionAnswer(value="ok"))


# Run events

_PAUSE = {"pause_id": "pause-" + _BODY, "kind": "plan_approval"}
_EVENTS: dict[RunEventType, dict[str, Any]] = {
    RunEventType.run_paused: _PAUSE | {"prompt_ref": _REF},
    RunEventType.run_resumed: _PAUSE | {"verdict": "approved", "answer_ref": _REF},
    RunEventType.run_pause_expired: _PAUSE,
    RunEventType.run_pause_cancelled: _PAUSE,
    RunEventType.run_killed: {
        "error": {"code": "killed", "definitions": [], "nodes": ["build"]}
    },
}


@pytest.mark.parametrize("event_type", [e for e in _EVENTS if e != "run.killed"])
@pytest.mark.parametrize(
    "change",
    [
        {"pause_id": "run-" + _BODY},
        {"pause_id": "zz-marker"},
        {"pause_id": "pause-zz-marker"},
        {"pause_id": "pause-" + _BODY[:-1]},
        {"pause_id": "pause-" + _BODY + "1"},
        {"pause_id": "pause-" + _BODY.upper()},
        {"pause_id": "pause-1" + _BODY[1:]},
        {"pause_id": None},
        {"kind": "zz-marker"},
    ],
    ids=repr,
)
def test_a_pause_event_names_its_pause(
    event_type: RunEventType, change: dict[str, object]
) -> None:
    with pytest.raises(ValidationError) as info:
        validate_event_payload(event_type, _EVENTS[event_type] | change)
    assert "zz-marker" not in str(info.value)


@pytest.mark.parametrize(
    ("event_type", "field"),
    [
        (RunEventType.run_paused, "prompt_ref"),
        (RunEventType.run_resumed, "answer_ref"),
    ],
)
def test_the_object_of_a_pause_event_is_an_optional_run_object(
    event_type: RunEventType, field: str
) -> None:
    example = _EVENTS[event_type]
    without = {name: item for name, item in example.items() if name != field}
    assert getattr(validate_event_payload(event_type, without), field) is None
    for change in (
        {"key": "zz-marker/x"},
        {"key": f"runs/run-{_BODY}/Free-Text"},
        {"mac": "zz-marker"},
        {"size": "7"},
        {"size": -1},
        {"note": "zz-marker"},
        {"zz-marker": 1},
    ):
        with pytest.raises(ValidationError) as info:
            validate_event_payload(event_type, example | {field: _REF | change})
        assert "zz-marker" not in str(info.value)


@pytest.mark.parametrize("kind", list(PauseKind))
def test_a_resumed_run_has_a_verdict_of_its_kind(kind: PauseKind) -> None:
    for verdict in PauseAnswerVerdict:
        payload = _PAUSE | {"kind": kind.value, "verdict": verdict.value}
        if verdict in PAUSE_KIND_VERDICTS[kind]:
            validate_event_payload(RunEventType.run_resumed, payload)
        else:
            with pytest.raises(ValidationError, match="verdict does not belong"):
                validate_event_payload(RunEventType.run_resumed, payload)


@pytest.mark.parametrize("code", list(RunErrorCode))
def test_a_killed_run_has_the_code_killed(code: RunErrorCode) -> None:
    payload = {"error": {"code": code.value}}
    if code == RunErrorCode.killed:
        validate_event_payload(RunEventType.run_killed, payload)
    else:
        with pytest.raises(ValidationError, match="code must be killed"):
            validate_event_payload(RunEventType.run_killed, payload)


@pytest.mark.parametrize(
    ("event_type", "fields"),
    [
        (RunEventType.run_failed, {}),
        (RunEventType.run_refused, {}),
        (RunEventType.step_failed, {"attempts": 1, "output_bytes": 0}),
    ],
)
def test_no_other_event_has_the_code_killed(
    event_type: RunEventType, fields: dict[str, int]
) -> None:
    validate_event_payload(event_type, fields | {"error": {"code": "terminated"}})
    with pytest.raises(ValidationError, match="belongs to run.killed"):
        validate_event_payload(event_type, fields | {"error": {"code": "killed"}})


# Exports


def test_the_public_names_are_exported() -> None:
    names = {
        "MAX_PAUSE_CHOICES",
        "MAX_PAUSE_TEXT_LENGTH",
        "PAUSE_ANSWER_ADAPTER",
        "PAUSE_ANSWER_HASH_DOMAIN",
        "PAUSE_KIND_VERDICTS",
        "PAUSE_PROMPT_ADAPTER",
        "PauseAnswer",
        "PauseAnswerVerdict",
        "PauseId",
        "PauseKind",
        "PausePrompt",
        "PauseStatus",
        "hash_pause_answer",
        "pause_answer_verdict",
        "validate_pause_answer",
    }
    names |= {model.__name__ for model, _ in _PROMPT_EXAMPLES.values()}
    names |= {model.__name__ for model, _ in _ANSWER_EXAMPLES.values()}
    assert names <= set(contracts.__all__)
    assert all(hasattr(contracts, name) for name in names)
    for event_payload in (
        "RunKilledPayload",
        "RunPauseCancelledPayload",
        "RunPauseExpiredPayload",
        "RunPausedPayload",
        "RunResumedPayload",
    ):
        assert event_payload not in contracts.__all__
