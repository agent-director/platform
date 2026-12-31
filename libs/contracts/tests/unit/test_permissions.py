"""Unit and negative-control tests for unified permission contracts."""

import decimal
import hashlib
import math
import sys
from typing import Any, cast

import pytest
from pydantic import ValidationError

from contracts.permissions import (
    ENVELOPE_HASH_DOMAIN,
    GRANTABLE_ACTION_CLASSES,
    MAX_ACTION_KEY_LENGTH,
    MAX_ARGUMENTS_BYTES,
    MAX_ARGUMENTS_DEPTH,
    MAX_ARGUMENTS_NODES,
    MAX_DISCLOSURE_NOTE_LENGTH,
    MAX_DISPLAY_LABEL_LENGTH,
    MAX_EXTERNAL_RESOURCE_ID_LENGTH,
    MAX_IDEMPOTENCY_KEY_LENGTH,
    MAX_JCS_RAW_BYTES,
    MAX_JSON_INT,
    MAX_LIMIT_INT,
    MAX_PATH_SEGMENT_LENGTH,
    MAX_PATH_SEGMENTS,
    MAX_POLICY_REASON_LENGTH,
    MAX_RATIONALE_LENGTH,
    MAX_STEP_KEY_LENGTH,
    MAX_SUGGESTED_TARGETS,
    MIN_JSON_INT,
    STRICTLY_GATED_ACTION_CLASSES,
    TAINT_OPT_IN_ACTION_CLASSES,
    ActionClass,
    ActionProposal,
    CallerKind,
    DefaultDenyPolicyEngine,
    FrozenActionEnvelope,
    GrantLimits,
    PermissionVerdict,
    PolicyDecision,
    PolicyEngine,
    PolicyEvaluationRequest,
    PolicyValidationResult,
    PolicyVerdict,
    SubjectKind,
    SuggestedGrantHint,
    TargetRef,
    canonical_action_envelope,
    canonical_jcs,
    derive_subject_key,
    hash_action_envelope,
    is_grantable_action_class,
    is_strictly_gated,
    may_opt_in_when_tainted,
    parse_jcs_json,
)

PROJECT_ID = "project-aexample0000000000000001"
RUN_ID = "run-aexample0000000000000001"
AGENT_ID = "agent-aexample0000000000000001"
BINDING_ID = "binding-aexample0000000000000001"
ACCOUNT_ID = "acct-aexample0000000000000001"
CREDENTIAL_ID = "cred-aexample0000000000000001"
TOOL_FINGERPRINT = "a" * 64


def _sample_target(**overrides: Any) -> TargetRef:
    data: dict[str, Any] = {
        "provider": "github",
        "resource_kind": "repository",
        "external_resource_id": "R_kgDOExample123",
        "display_label": "agent-director/platform",
        "path_segments": ("agent-director", "platform"),
    }
    data.update(overrides)
    return TargetRef(**data)


def _sample_proposal(**overrides: Any) -> ActionProposal:
    data: dict[str, Any] = {
        "project_id": PROJECT_ID,
        "run_id": RUN_ID,
        "binding_id": BINDING_ID,
        "caller_kind": CallerKind.agent,
        "agent_id": AGENT_ID,
        "action_class": ActionClass.ci_rerun,
        "tool_ref": "github/rerun_check@1",
        "target": _sample_target(),
        "arguments": {"check_run_id": 42, "force": False},
        "idempotency_key": f"{RUN_ID}:step-ci:1",
    }
    data.update(overrides)
    return ActionProposal(**data)


def _sample_envelope(**overrides: Any) -> FrozenActionEnvelope:
    data: dict[str, Any] = {
        "project_id": PROJECT_ID,
        "run_id": RUN_ID,
        "binding_id": BINDING_ID,
        "account_id": ACCOUNT_ID,
        "credential_id": CREDENTIAL_ID,
        "caller_kind": CallerKind.agent,
        "action_class": ActionClass.message_send,
        "tool_ref": "slack/post_message@1",
        "target": _sample_target(
            provider="slack",
            resource_kind="channel",
            external_resource_id="C0123456789",
            display_label="#general",
            path_segments=None,
        ),
        "tool_fingerprint": TOOL_FINGERPRINT,
        "arguments": {"text": "CI is green.", "thread_ts": "1700000000.000100"},
        "disclosure_note": "Sent by Agent Director on behalf of Alex.",
    }
    data.update(overrides)
    return FrozenActionEnvelope(**data)


def test_action_class_partition_is_exhaustive_and_disjoint() -> None:
    all_classes = frozenset(ActionClass)
    assert STRICTLY_GATED_ACTION_CLASSES == frozenset(
        {
            ActionClass.code_publish,
            ActionClass.pr_auto_merge,
            ActionClass.outbound_voice,
            ActionClass.host_exec,
            ActionClass.capability_proposal,
        }
    )
    assert GRANTABLE_ACTION_CLASSES == frozenset(
        {
            ActionClass.ci_rerun,
            ActionClass.pr_requeue,
            ActionClass.tracker_write,
            ActionClass.message_send,
            ActionClass.external_api_write,
            ActionClass.browser_submit,
        }
    )
    assert STRICTLY_GATED_ACTION_CLASSES | GRANTABLE_ACTION_CLASSES == all_classes
    assert not (STRICTLY_GATED_ACTION_CLASSES & GRANTABLE_ACTION_CLASSES)
    assert TAINT_OPT_IN_ACTION_CLASSES < GRANTABLE_ACTION_CLASSES
    assert TAINT_OPT_IN_ACTION_CLASSES == frozenset(
        {ActionClass.ci_rerun, ActionClass.pr_requeue}
    )


@pytest.mark.parametrize("action_class", sorted(STRICTLY_GATED_ACTION_CLASSES))
def test_action_class_strictly_gated_cannot_be_granted_or_taint_opted_in(
    action_class: ActionClass,
) -> None:
    assert is_strictly_gated(action_class) is True
    assert is_grantable_action_class(action_class) is False
    assert may_opt_in_when_tainted(action_class) is False


@pytest.mark.parametrize(
    "action_class",
    [
        ActionClass.message_send,
        ActionClass.tracker_write,
        ActionClass.external_api_write,
        ActionClass.browser_submit,
    ],
)
def test_action_class_prose_and_arbitrary_writes_cannot_opt_in_when_tainted(
    action_class: ActionClass,
) -> None:
    assert is_strictly_gated(action_class) is False
    assert is_grantable_action_class(action_class) is True
    assert may_opt_in_when_tainted(action_class) is False


@pytest.mark.parametrize("action_class", sorted(TAINT_OPT_IN_ACTION_CLASSES))
def test_action_class_taint_opt_in_classes_are_grantable(
    action_class: ActionClass,
) -> None:
    assert is_strictly_gated(action_class) is False
    assert is_grantable_action_class(action_class) is True
    assert may_opt_in_when_tainted(action_class) is True


def test_action_class_classifiers_fail_closed_on_unknown_values() -> None:
    for fn in (is_strictly_gated, is_grantable_action_class, may_opt_in_when_tainted):
        with pytest.raises(ValueError, match="unknown action class"):
            fn("not_a_real_class")  # type: ignore[arg-type]


def test_action_class_caller_kind_and_permission_verdict_values() -> None:
    assert {k.value for k in CallerKind} == {"agent", "workflow_step"}
    assert {v.value for v in PermissionVerdict} == {"allow", "ask", "refuse"}
    assert {d.value for d in PolicyDecision} == {"allow", "ask", "deny"}


def test_target_ref_valid_and_nfc_normalization() -> None:
    nfd_id = "cafe\u0301_123"
    nfd_label = " Re\u0301sume\u0301 PR "
    nfd_seg = "org_e\u0301"
    target = TargetRef(
        provider="github",
        resource_kind="repository",
        external_resource_id=nfd_id,
        display_label=nfd_label,
        path_segments=(nfd_seg, "repo_1"),
    )
    assert target.external_resource_id == "caf\u00e9_123"
    assert target.display_label == " R\u00e9sum\u00e9 PR "
    assert target.path_segments == ("org_\u00e9", "repo_1")

    # Exact post-NFC length boundary and NFD-shrink acceptance.
    exact = _sample_target(external_resource_id="a" * MAX_EXTERNAL_RESOURCE_ID_LENGTH)
    assert len(exact.external_resource_id) == MAX_EXTERNAL_RESOURCE_ID_LENGTH

    nfd_shrinking = "e\u0301" * MAX_EXTERNAL_RESOURCE_ID_LENGTH
    assert len(nfd_shrinking) == MAX_EXTERNAL_RESOURCE_ID_LENGTH * 2
    shrunk = _sample_target(external_resource_id=nfd_shrinking)
    assert shrunk.external_resource_id == "\u00e9" * MAX_EXTERNAL_RESOURCE_ID_LENGTH

    with pytest.raises(ValidationError):
        _sample_target(external_resource_id="a" * (MAX_EXTERNAL_RESOURCE_ID_LENGTH + 1))
    with pytest.raises(ValidationError):
        _sample_target(
            external_resource_id="a" * (MAX_EXTERNAL_RESOURCE_ID_LENGTH * 4 + 1)
        )

    # Display label and path segment boundaries.
    assert (
        len(
            _sample_target(display_label="x" * MAX_DISPLAY_LABEL_LENGTH).display_label
            or ""
        )
        == MAX_DISPLAY_LABEL_LENGTH
    )
    with pytest.raises(ValidationError):
        _sample_target(display_label="x" * (MAX_DISPLAY_LABEL_LENGTH + 1))

    max_segs = tuple(f"s{i}" for i in range(MAX_PATH_SEGMENTS))
    assert (
        len(_sample_target(path_segments=max_segs).path_segments or ())
        == MAX_PATH_SEGMENTS
    )
    with pytest.raises(ValidationError):
        _sample_target(path_segments=(*max_segs, "overflow"))

    assert _sample_target(
        path_segments=("x" * MAX_PATH_SEGMENT_LENGTH,)
    ).path_segments == ("x" * MAX_PATH_SEGMENT_LENGTH,)
    with pytest.raises(ValidationError):
        _sample_target(path_segments=("x" * (MAX_PATH_SEGMENT_LENGTH + 1),))


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "   ",
        " leading",
        "trailing ",
        ".",
        "..",
        "../secret",
        "./secret",
        "a/./b",
        "a/.",
        "/leading",
        "trailing/",
        "a//b",
        "a/_/b",
        "a/../b",
        "a\\b",
        "%2f",
        "%2F",
        "%2e%2e",
        "repo%2fname",
        "*",
        "repo/*",
        "repo?",
        "repo%name",
        "_",
        "repo\x00id",
        "repo\nid",
        "repo\tid",
        "repo\u202eid",
        "repo\u2066id",
        "repo\u200fid",
        "repo\u200bid",
        "repo\u2800id",
        "repo\ud800id",
    ],
)
def test_target_ref_rejects_injection_in_external_resource_id(
    bad_id: str,
) -> None:
    with pytest.raises(ValidationError):
        _sample_target(external_resource_id=bad_id)


@pytest.mark.parametrize(
    "bad_segments",
    [
        (),
        ("",),
        (".",),
        ("..",),
        ("_",),
        ("org", "../other"),
        ("org/sub",),
        ("org\\sub",),
        ("org", "*"),
        ("org", "repo?"),
        ("org", "%2f"),
        ("org", "a%b"),
        ("org", "bad\u202eseg"),
        ("org", "bad\x00seg"),
        ("org", " padded"),
    ],
)
def test_target_ref_rejects_bad_path_segments(
    bad_segments: tuple[str, ...],
) -> None:
    with pytest.raises(ValidationError):
        _sample_target(path_segments=bad_segments)


@pytest.mark.parametrize(
    "bad_label",
    [
        "",
        "   ",
        "line1\nline2",
        "tab\there",
        "bidi\u202ename",
        "nul\x00name",
        "invis\u200bname",
    ],
)
def test_target_ref_rejects_invisible_or_blank_display_label(
    bad_label: str,
) -> None:
    with pytest.raises(ValidationError):
        _sample_target(display_label=bad_label)


def test_target_ref_rejects_registered_id_as_provider_or_resource_kind() -> None:
    with pytest.raises(ValidationError):
        _sample_target(provider=PROJECT_ID)
    with pytest.raises(ValidationError):
        _sample_target(resource_kind=ACCOUNT_ID)


def test_grant_limits_valid_and_invalid_pairs() -> None:
    assert GrantLimits() == GrantLimits(
        per_subject_max=None,
        per_subject_kind=None,
        per_window_max=None,
        window_seconds=None,
        total_max=None,
    )
    limits = GrantLimits(
        per_subject_max=MAX_LIMIT_INT,
        per_subject_kind=SubjectKind.check,
        per_window_max=MAX_LIMIT_INT,
        window_seconds=MAX_LIMIT_INT,
        total_max=MAX_LIMIT_INT,
    )
    assert limits.per_subject_max == MAX_LIMIT_INT
    assert limits.per_subject_kind == SubjectKind.check

    # String literal accepted for per_subject_kind.
    assert GrantLimits(per_subject_max=3, per_subject_kind="pr").per_subject_kind == (
        SubjectKind.pr
    )

    # Paired fields required together.
    with pytest.raises(ValidationError):
        GrantLimits(per_subject_max=3)
    with pytest.raises(ValidationError):
        GrantLimits(per_subject_kind=SubjectKind.check)
    with pytest.raises(ValidationError):
        GrantLimits(per_window_max=10)
    with pytest.raises(ValidationError):
        GrantLimits(window_seconds=3600)

    # Positive integer bounds; booleans, strings, and values > MAX_LIMIT_INT rejected.
    for kwargs in (
        {"per_subject_max": 0, "per_subject_kind": "check"},
        {"per_subject_max": -1, "per_subject_kind": "check"},
        {"per_subject_max": True, "per_subject_kind": "check"},
        {"per_subject_max": "3", "per_subject_kind": "check"},
        {"per_subject_max": MAX_LIMIT_INT + 1, "per_subject_kind": "check"},
        {"per_window_max": 0, "window_seconds": 60},
        {"per_window_max": -1, "window_seconds": 60},
        {"per_window_max": True, "window_seconds": 60},
        {"per_window_max": MAX_LIMIT_INT + 1, "window_seconds": 60},
        {"per_window_max": 5, "window_seconds": 0},
        {"per_window_max": 5, "window_seconds": -1},
        {"per_window_max": 5, "window_seconds": "60"},
        {"per_window_max": 5, "window_seconds": MAX_LIMIT_INT + 1},
        {"total_max": 0},
        {"total_max": False},
        {"total_max": MAX_LIMIT_INT + 1},
    ):
        with pytest.raises(ValidationError):
            GrantLimits(**kwargs)  # type: ignore[arg-type]


def test_derive_subject_key_is_deterministic_and_label_independent() -> None:
    t1 = _sample_target(display_label="Old Repo Name")
    t2 = _sample_target(display_label="Renamed Repo Name")
    t3 = _sample_target(display_label=None)

    k1 = derive_subject_key(SubjectKind.check, t1, {"check_id": "chk_42"})
    k2 = derive_subject_key("check", t2, {"check_id": "chk_42", "extra": "ignored"})
    k3 = derive_subject_key(SubjectKind.check, t3, {"check_id": "chk_42"})
    assert k1 == k2 == k3
    assert k1.startswith("check:")

    # NFC normalization makes NFD and NFC subject IDs produce the same key.
    k_nfd = derive_subject_key("issue", t1, {"issue_id": "PROJ_e\u0301"})
    k_nfc = derive_subject_key("issue", t1, {"issue_id": "PROJ_\u00e9"})
    assert k_nfd == k_nfc

    # Different subject IDs or targets produce different keys.
    assert derive_subject_key("check", t1, {"check_id": "chk_43"}) != k1
    assert derive_subject_key("pr", t1, {"pr_id": "chk_42"}) != k1
    assert (
        derive_subject_key(
            "check",
            _sample_target(external_resource_id="R_kgDOOther999"),
            {"check_id": "chk_42"},
        )
        != k1
    )

    # Target kind needs no subject_ids, and path_segments affect the key.
    kt1 = derive_subject_key(SubjectKind.target, t1)
    kt2 = derive_subject_key("target", t2, {})
    assert kt1 == kt2
    assert kt1.startswith("target:")
    kt_no_segs = derive_subject_key(
        SubjectKind.target, _sample_target(path_segments=None)
    )
    kt_other_segs = derive_subject_key(
        SubjectKind.target, _sample_target(path_segments=("agent-director", "other"))
    )
    assert kt_no_segs != kt1
    assert kt_other_segs != kt1
    assert kt_no_segs != kt_other_segs

    # Exact domain-separated preimage verification for derive_subject_key.
    expected_canonical = canonical_jcs(
        {
            "kind": "target",
            "provider": t1.provider,
            "resource_kind": t1.resource_kind,
            "external_resource_id": t1.external_resource_id,
            "path_segments": list(t1.path_segments or ()),
        }
    )
    expected_digest = hashlib.sha256(
        f"ad-subj-v1\x00{expected_canonical}".encode()
    ).hexdigest()
    assert kt1 == f"target:{expected_digest}"
    assert kt1 != f"target:{hashlib.sha256(expected_canonical.encode()).hexdigest()}"

    # Run kind validates RunId shape.
    kr = derive_subject_key(SubjectKind.run, t1, {"run_id": RUN_ID})
    assert kr.startswith("run:")


def test_derive_subject_key_fails_closed() -> None:
    target = _sample_target()
    with pytest.raises(ValueError, match="unknown subject kind"):
        derive_subject_key("workspace", target, {})
    with pytest.raises(TypeError, match="target must be a TargetRef"):
        derive_subject_key(SubjectKind.target, cast(Any, "not-a-target"))
    with pytest.raises(ValueError, match="missing required subject id"):
        derive_subject_key(SubjectKind.check, target, {})
    with pytest.raises(ValueError, match="missing required subject id"):
        derive_subject_key(SubjectKind.pr, target, None)
    with pytest.raises(ValueError, match="invalid subject id"):
        derive_subject_key(SubjectKind.check, target, {"check_id": 12345})
    with pytest.raises(ValueError, match="invalid run_id"):
        derive_subject_key(SubjectKind.run, target, {"run_id": "not-a-run-id"})
    with pytest.raises(ValueError, match="invalid subject id"):
        derive_subject_key(SubjectKind.check, target, {"check_id": "../escape"})
    with pytest.raises(ValueError, match="invalid subject id"):
        derive_subject_key(SubjectKind.issue, target, {"issue_id": "bad\u202eid"})


def test_suggested_grant_hint_does_not_allow_tainted_runs_by_default() -> None:
    hint = SuggestedGrantHint(
        action_class=ActionClass.ci_rerun,
        tool_ref="github/rerun_check@1",
        targets=(_sample_target(),),
    )
    assert hint.allow_when_tainted is False


def test_suggested_grant_hint_enforces_grantable_and_taint_invariants() -> None:
    hint = SuggestedGrantHint(
        action_class=ActionClass.ci_rerun,
        tool_ref="github/rerun_check@1",
        targets=(_sample_target(),),
        allow_when_tainted=True,
        limits=GrantLimits(per_subject_max=3, per_subject_kind=SubjectKind.check),
        rationale="Retry flaky CI checks up to 3 times.",
    )
    assert hint.allow_when_tainted is True
    assert (
        len(
            SuggestedGrantHint(
                action_class=ActionClass.ci_rerun,
                tool_ref="github/rerun_check@1",
                targets=(_sample_target(),),
                rationale="r" * MAX_RATIONALE_LENGTH,
            ).rationale
            or ""
        )
        == MAX_RATIONALE_LENGTH
    )

    # StrictBool rejects integer coercion on allow_when_tainted.
    with pytest.raises(ValidationError):
        SuggestedGrantHint(
            action_class=ActionClass.ci_rerun,
            tool_ref="github/rerun_check@1",
            targets=(_sample_target(),),
            allow_when_tainted=cast(Any, 1),
        )

    # Invalid rationale values rejected.
    for bad_rationale in (
        "",
        "   ",
        "bad\x00rationale",
        "bad\nrationale",
        "r" * (MAX_RATIONALE_LENGTH + 1),
    ):
        with pytest.raises(ValidationError):
            SuggestedGrantHint(
                action_class=ActionClass.ci_rerun,
                tool_ref="github/rerun_check@1",
                targets=(_sample_target(),),
                rationale=bad_rationale,
            )

    # Strictly gated classes are forbidden.
    for gated in STRICTLY_GATED_ACTION_CLASSES:
        with pytest.raises(ValidationError):
            SuggestedGrantHint(
                action_class=gated,
                tool_ref="github/publish@1",
                targets=(_sample_target(),),
            )

    # Prose/code classes cannot set allow_when_tainted=True.
    for prose in (
        ActionClass.message_send,
        ActionClass.tracker_write,
        ActionClass.external_api_write,
        ActionClass.browser_submit,
    ):
        with pytest.raises(ValidationError):
            SuggestedGrantHint(
                action_class=prose,
                tool_ref="slack/post_message@1",
                targets=(_sample_target(),),
                allow_when_tainted=True,
            )

    # Empty or oversized targets rejected.
    with pytest.raises(ValidationError):
        SuggestedGrantHint(
            action_class=ActionClass.ci_rerun,
            tool_ref="github/rerun_check@1",
            targets=(),
        )
    with pytest.raises(ValidationError):
        SuggestedGrantHint(
            action_class=ActionClass.ci_rerun,
            tool_ref="github/rerun_check@1",
            targets=tuple(_sample_target() for _ in range(MAX_SUGGESTED_TARGETS + 1)),
        )


def test_action_proposal_rejects_account_id_tainted_subject_ids_and_bad_fields() -> (
    None
):
    original_args: dict[str, Any] = {
        "check_run_id": 42,
        "nested": {"list": ["a", "b"]},
    }
    hint = SuggestedGrantHint(
        action_class=ActionClass.ci_rerun,
        tool_ref="github/rerun_check@1",
        targets=(_sample_target(),),
    )
    proposal = _sample_proposal(
        arguments=original_args, step_key="ci.rerun", suggested_grant=hint
    )
    assert proposal.caller_kind == CallerKind.agent
    assert proposal.agent_id == AGENT_ID
    assert proposal.step_key == "ci.rerun"
    assert proposal.suggested_grant == hint

    # Workflow-step proposals omit agent_id and forbid setting one.
    wf_proposal = _sample_proposal(caller_kind=CallerKind.workflow_step, agent_id=None)
    assert wf_proposal.caller_kind == CallerKind.workflow_step
    assert wf_proposal.agent_id is None
    with pytest.raises(ValidationError):
        _sample_proposal(caller_kind=CallerKind.workflow_step, agent_id=AGENT_ID)

    # Arguments are deeply frozen and isolated from caller mutation.
    original_args["check_run_id"] = 999
    original_args["nested"]["list"].append("mutated")
    assert proposal.arguments["check_run_id"] == 42
    assert proposal.arguments["nested"]["list"] == ("a", "b")
    with pytest.raises(TypeError):
        cast(Any, proposal.arguments)["check_run_id"] = 0

    # Arguments are omitted from repr and serialize cleanly via model_dump.
    assert "check_run_id" not in repr(proposal)
    dumped = proposal.model_dump(mode="json")
    assert dumped["arguments"] == {"check_run_id": 42, "nested": {"list": ["a", "b"]}}

    # Caller must never pass account_id, tainted flag, or subject_ids.
    with pytest.raises(ValidationError):
        _sample_proposal(account_id=ACCOUNT_ID)
    with pytest.raises(ValidationError):
        _sample_proposal(tainted=False)
    with pytest.raises(ValidationError):
        _sample_proposal(subject_ids={"check_id": "spoofed"})

    # idempotency_key and step_key share MAX_ACTION_KEY_LENGTH (600) so a
    # 5-level nested 63-char slug path (319 chars) plus a 128-char run_id and
    # visit/turn suffix (449+ chars) is accepted.
    assert MAX_ACTION_KEY_LENGTH == 600
    assert MAX_IDEMPOTENCY_KEY_LENGTH == MAX_ACTION_KEY_LENGTH
    assert MAX_STEP_KEY_LENGTH == MAX_ACTION_KEY_LENGTH
    deep_step_key = "/".join(["s" * 63] * 5)
    deep_idempotency_key = f"{'r' * 128}:{deep_step_key}:1"
    deep_proposal = _sample_proposal(
        idempotency_key=deep_idempotency_key, step_key=deep_step_key
    )
    assert deep_proposal.step_key == deep_step_key
    assert deep_proposal.idempotency_key == deep_idempotency_key
    assert (
        len(
            _sample_proposal(
                idempotency_key="k" * MAX_IDEMPOTENCY_KEY_LENGTH
            ).idempotency_key
        )
        == MAX_IDEMPOTENCY_KEY_LENGTH
    )
    with pytest.raises(ValidationError):
        _sample_proposal(idempotency_key="k" * (MAX_IDEMPOTENCY_KEY_LENGTH + 1))
    assert (
        len(_sample_proposal(step_key="s" * MAX_STEP_KEY_LENGTH).step_key or "")
        == MAX_STEP_KEY_LENGTH
    )
    with pytest.raises(ValidationError):
        _sample_proposal(step_key="s" * (MAX_STEP_KEY_LENGTH + 1))
    # UTF-8 byte cap: 150 * 4-byte emoji = 600 bytes (accepted); 151 = 604 bytes (rejected).
    exact_utf8_key = "\U0001f680" * (MAX_ACTION_KEY_LENGTH // 4)
    over_utf8_key = "\U0001f680" * (MAX_ACTION_KEY_LENGTH // 4 + 1)
    assert len(exact_utf8_key.encode("utf-8")) == MAX_ACTION_KEY_LENGTH
    assert len(over_utf8_key.encode("utf-8")) > MAX_ACTION_KEY_LENGTH
    assert (
        _sample_proposal(idempotency_key=exact_utf8_key).idempotency_key
        == exact_utf8_key
    )
    assert _sample_proposal(step_key=exact_utf8_key).step_key == exact_utf8_key
    with pytest.raises(ValidationError, match="UTF-8 bytes"):
        _sample_proposal(idempotency_key=over_utf8_key)
    with pytest.raises(ValidationError, match="UTF-8 bytes"):
        _sample_proposal(step_key=over_utf8_key)
    with pytest.raises(ValidationError):
        _sample_proposal(step_key="bad\x00step")
    with pytest.raises(ValidationError):
        _sample_proposal(step_key=" leading")

    # Non-finite floats, NUL/surrogates, non-JSON values, bad dict keys,
    # out-of-range ints, excessive depth, and excessive node/byte counts rejected.
    for bad_args in (
        {"x": math.nan},
        {"x": math.inf},
        {"x": -math.inf},
        {"x": "bad\x00value"},
        {"x": "bad\ud800value"},
        {"x": b"bytes"},
        {"x": {1, 2}},
        {"x": object()},
        {1: "non-string-key"},
        {"nested": {1: "non-string-key"}},
        {"bad\x00key": 1},
        {"bad\ud800key": 1},
        {"x": MAX_JSON_INT + 1},
        {"x": MIN_JSON_INT - 1},
        {"x": 10**5000},
    ):
        with pytest.raises(ValidationError):
            _sample_proposal(arguments=bad_args)

    deep: dict[str, Any] = {"leaf": 1}
    for _ in range(MAX_ARGUMENTS_DEPTH):
        deep = {"n": deep}
    with pytest.raises(ValidationError):
        _sample_proposal(arguments=deep)

    with pytest.raises(ValidationError):
        _sample_proposal(arguments={"items": [0] * (MAX_ARGUMENTS_NODES + 1)})
    with pytest.raises(ValidationError):
        _sample_proposal(arguments={"blob": "x" * (MAX_ARGUMENTS_BYTES + 1)})
    # Multibyte UTF-8 strings count UTF-8 bytes, not character count.
    with pytest.raises(ValidationError):
        _sample_proposal(arguments={"blob": "\u00e9" * (MAX_ARGUMENTS_BYTES // 2 + 1)})


def test_frozen_envelope_and_policy_models_validators() -> None:
    raw_args: dict[str, Any] = {"text": "CI is green.", "meta": {"tags": ["ok"]}}
    env = _sample_envelope(arguments=raw_args)
    raw_args["text"] = "tampered"
    raw_args["meta"]["tags"].append("bad")
    assert env.arguments["text"] == "CI is green."
    assert env.arguments["meta"]["tags"] == ("ok",)
    assert "CI is green." not in repr(env)
    with pytest.raises(TypeError):
        cast(Any, env.arguments)["text"] = "tampered"
    assert env.model_dump(mode="json")["arguments"] == {
        "text": "CI is green.",
        "meta": {"tags": ["ok"]},
    }

    assert (
        len(
            _sample_envelope(
                disclosure_note="d" * MAX_DISCLOSURE_NOTE_LENGTH
            ).disclosure_note
            or ""
        )
        == MAX_DISCLOSURE_NOTE_LENGTH
    )
    with pytest.raises(ValidationError):
        _sample_envelope(disclosure_note="d" * (MAX_DISCLOSURE_NOTE_LENGTH + 1))
    with pytest.raises(ValidationError):
        _sample_envelope(arguments={"x": math.nan})
    with pytest.raises(ValidationError):
        _sample_envelope(disclosure_note="bad\x00note")
    with pytest.raises(ValidationError):
        _sample_envelope(disclosure_note="   ")

    # PolicyEvaluationRequest covers both external proposals (including nested
    # frozen tuples) and local read-only calls.
    nested_proposal = _sample_proposal(
        arguments={"items": ["a", "b"], "nested": {"tags": [1, 2]}}
    )
    ext_req = PolicyEvaluationRequest.from_proposal(nested_proposal)
    assert ext_req.agent_id == AGENT_ID
    assert ext_req.binding_id == BINDING_ID
    assert ext_req.action_class == ActionClass.ci_rerun
    assert ext_req.arguments["items"] == ("a", "b")
    assert ext_req.arguments["nested"]["tags"] == (1, 2)
    assert ext_req.model_dump(mode="json")["arguments"] == {
        "items": ["a", "b"],
        "nested": {"tags": [1, 2]},
    }
    assert "items" not in repr(ext_req)

    local_req = PolicyEvaluationRequest(
        project_id=PROJECT_ID,
        run_id=RUN_ID,
        caller_kind=CallerKind.agent,
        agent_id=AGENT_ID,
        tool_ref="github/read_issue@1",
        arguments={"number": 42},
    )
    assert local_req.binding_id is None
    assert local_req.action_class is None
    assert local_req.target is None
    assert local_req.model_dump(mode="json")["arguments"] == {"number": 42}

    wf_req = PolicyEvaluationRequest(
        project_id=PROJECT_ID,
        run_id=RUN_ID,
        caller_kind=CallerKind.workflow_step,
        tool_ref="github/read_issue@1",
        arguments={"number": 42},
    )
    assert wf_req.caller_kind == CallerKind.workflow_step
    assert wf_req.agent_id is None

    # Any partial subset of external fields or workflow_step + agent_id fails closed.
    partial_cases: tuple[dict[str, Any], ...] = (
        {"binding_id": BINDING_ID},
        {"action_class": ActionClass.ci_rerun},
        {"target": _sample_target()},
        {"binding_id": BINDING_ID, "action_class": ActionClass.ci_rerun},
        {"binding_id": BINDING_ID, "target": _sample_target()},
        {"action_class": ActionClass.ci_rerun, "target": _sample_target()},
    )
    for partial_kwargs in partial_cases:
        with pytest.raises(ValidationError):
            PolicyEvaluationRequest(
                project_id=PROJECT_ID,
                run_id=RUN_ID,
                caller_kind=CallerKind.agent,
                tool_ref="github/read_issue@1",
                arguments={},
                **partial_kwargs,
            )
    with pytest.raises(ValidationError):
        PolicyEvaluationRequest(
            project_id=PROJECT_ID,
            run_id=RUN_ID,
            caller_kind=CallerKind.workflow_step,
            agent_id=AGENT_ID,
            tool_ref="github/read_issue@1",
            arguments={},
        )

    # PolicyVerdict deeply freezes remedy_notice and uses accurate error labels.
    raw_notice: dict[str, Any] = {"hint": "ask_human", "steps": ["request_approval"]}
    verdict = PolicyVerdict(
        decision=PolicyDecision.deny,
        reason="r" * MAX_POLICY_REASON_LENGTH,
        remedy_notice=raw_notice,
    )
    raw_notice["steps"].append("mutated")
    assert verdict.remedy_notice is not None
    assert verdict.remedy_notice["steps"] == ("request_approval",)
    with pytest.raises(TypeError):
        cast(Any, verdict.remedy_notice)["hint"] = "tampered"
    assert verdict.model_dump(mode="json")["remedy_notice"] == {
        "hint": "ask_human",
        "steps": ["request_approval"],
    }
    with pytest.raises(ValidationError):
        PolicyVerdict(decision=PolicyDecision.deny, reason="bad\nreason")
    with pytest.raises(ValidationError):
        PolicyVerdict(
            decision=PolicyDecision.deny, reason="r" * (MAX_POLICY_REASON_LENGTH + 1)
        )
    with pytest.raises(ValidationError):
        PolicyVerdict(
            decision=PolicyDecision.deny,
            reason="ok_reason",
            taint_downgraded=cast(Any, 1),
        )
    with pytest.raises(ValidationError, match="remedy_notice"):
        PolicyVerdict(
            decision=PolicyDecision.deny,
            reason="ok_reason",
            remedy_notice={"bad": math.inf},
        )
    with pytest.raises(ValidationError):
        PolicyValidationResult(valid=cast(Any, 0))


def test_canonical_jcs_rfc8785_ordering_escaping_and_number_rules() -> None:
    # RFC 8785 §3.2.3: keys sorted by UTF-16 code units.
    # U+1F600 encodes to UTF-16 surrogate pair 0xD83D 0xDE00, which sorts BEFORE
    # U+E000 (0xE000), even though Unicode code point 0x1F600 > 0xE000.
    obj = {"\ue000": 1, "\U0001f600": 2, "a": 3, "\r": 4}
    assert canonical_jcs(obj) == '{"\\r":4,"a":3,"\U0001f600":2,"\ue000":1}'

    # RFC 8785 §3.2.2.2: control characters U+0001..U+001F use short escapes or
    # lowercase \u00xx, and '/' is not escaped.
    short_escapes = {
        0x08: '"\\b"',
        0x09: '"\\t"',
        0x0A: '"\\n"',
        0x0C: '"\\f"',
        0x0D: '"\\r"',
    }
    for code in range(0x01, 0x20):
        expected = short_escapes.get(code, f'"\\u{code:04x}"')
        assert canonical_jcs(chr(code)) == expected
    assert canonical_jcs("a/b") == '"a/b"'

    # Numbers: -0.0 -> 0, whole floats -> integer, fractional, negative,
    # subnormals/extremes, and ECMAScript exponent thresholds.
    assert canonical_jcs(-0.0) == "0"
    assert canonical_jcs(1.0) == "1"
    assert canonical_jcs(1.5) == "1.5"
    assert canonical_jcs(123.45) == "123.45"
    assert canonical_jcs(-1.5) == "-1.5"
    assert canonical_jcs(0.1 + 0.2) == "0.30000000000000004"
    assert canonical_jcs(5e-324) == "5e-324"
    assert canonical_jcs(sys.float_info.min) == "2.2250738585072014e-308"
    assert canonical_jcs(sys.float_info.max) == "1.7976931348623157e+308"
    assert canonical_jcs(1e20) == "100000000000000000000"
    assert canonical_jcs(1e21) == "1e+21"
    assert canonical_jcs(-1e21) == "-1e+21"
    assert canonical_jcs(1.25e21) == "1.25e+21"
    assert canonical_jcs(1e-6) == "0.000001"
    assert canonical_jcs(1e-7) == "1e-7"
    assert canonical_jcs(-1e-7) == "-1e-7"
    assert canonical_jcs(1.25e-7) == "1.25e-7"
    assert canonical_jcs(MAX_JSON_INT) == str(MAX_JSON_INT)
    assert canonical_jcs(MIN_JSON_INT) == str(MIN_JSON_INT)
    assert canonical_jcs(float(MAX_JSON_INT)) == str(MAX_JSON_INT)
    assert canonical_jcs(True) == "true"
    assert canonical_jcs(False) == "false"
    assert canonical_jcs(None) == "null"
    assert canonical_jcs([1, ("a", False), None]) == '[1,["a",false],null]'

    # Ambient decimal context must not alter JCS float serialization.
    with decimal.localcontext() as ctx:
        ctx.prec = 6
        a = canonical_jcs(1.0000000000001)
        b = canonical_jcs(1.0000000000002)
        assert a == "1.0000000000001"
        assert b == "1.0000000000002"
        assert a != b


@pytest.mark.parametrize(
    ("bad_value", "expected_exc"),
    [
        (math.nan, ValueError),
        (math.inf, ValueError),
        (-math.inf, ValueError),
        (MAX_JSON_INT + 1, ValueError),
        (MIN_JSON_INT - 1, ValueError),
        pytest.param(10**5000, ValueError, id="huge-int"),
        ({1: "non-string-key"}, TypeError),
        (b"bytes", TypeError),
        ({1, 2}, TypeError),
        ("bad\x00nul", ValueError),
        ("bad\ud800surrogate", ValueError),
        ({"bad\x00key": 1}, ValueError),
        ({"bad\ud800key": 1}, ValueError),
    ],
)
def test_canonical_jcs_rejects_invalid_values(
    bad_value: Any, expected_exc: type[Exception]
) -> None:
    with pytest.raises(expected_exc):
        canonical_jcs(bad_value)


def test_canonical_jcs_rejects_excessive_depth_nodes_and_bytes() -> None:
    deep: Any = 1
    for _ in range(MAX_ARGUMENTS_DEPTH + 6):
        deep = cast(Any, [deep])
    with pytest.raises(ValueError, match="nested too deeply"):
        canonical_jcs(deep)

    with pytest.raises(ValueError, match="value exceed"):
        canonical_jcs([0] * (MAX_ARGUMENTS_NODES + 200))

    with pytest.raises(ValueError, match="value exceed"):
        canonical_jcs("x" * (MAX_ARGUMENTS_BYTES + 100_000))


def test_parse_jcs_json_round_trips_large_floats_and_boundary_envelopes() -> None:
    # Exact RFC 8785 whole-number floats in (-1e21, -2^53) U [2^53, 1e21) round-trip.
    for val in (float(2**53), 1e20, -1e20, float(2**63)):
        encoded = canonical_jcs(val)
        decoded = parse_jcs_json(encoded)
        assert isinstance(decoded, float)
        assert decoded == val
        assert canonical_jcs(decoded) == encoded

    # Non-representable integers outside IEEE-754 safe range are rejected.
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_jcs_json(str(2**53 + 1))
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_jcs_json(str(2**63 + 1))
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_jcs_json("1" + "0" * 5000)

    # A valid FrozenActionEnvelope at exact node, byte, and depth limits serializes,
    # hashes, and round-trips through parse_jcs_json cleanly.
    node_env = _sample_envelope(arguments={"items": [0] * (MAX_ARGUMENTS_NODES - 2)})
    node_jcs = canonical_action_envelope(node_env)
    assert len(hash_action_envelope(node_env)) == 64
    assert parse_jcs_json(node_jcs) == node_env.model_dump(mode="json")

    byte_env = _sample_envelope(arguments={"a": "x" * (MAX_ARGUMENTS_BYTES - 1)})
    byte_jcs = canonical_action_envelope(byte_env)
    assert len(hash_action_envelope(byte_env)) == 64
    assert parse_jcs_json(byte_jcs) == byte_env.model_dump(mode="json")

    deep_args: dict[str, Any] = {"leaf": 1}
    for _ in range(MAX_ARGUMENTS_DEPTH - 2):
        deep_args = {"n": deep_args}
    depth_env = _sample_envelope(arguments=deep_args)
    depth_jcs = canonical_action_envelope(depth_env)
    assert len(hash_action_envelope(depth_env)) == 64
    assert parse_jcs_json(depth_jcs) == depth_env.model_dump(mode="json")

    float_env = _sample_envelope(arguments={"n": 1e20})
    float_jcs = canonical_action_envelope(float_env)
    reparsed = FrozenActionEnvelope.model_validate(parse_jcs_json(float_jcs))
    assert hash_action_envelope(reparsed) == hash_action_envelope(float_env)


def test_parse_jcs_json_rejects_bad_inputs_and_enforces_budgets() -> None:
    assert parse_jcs_json('{"b": 1, "a": 2}') == {"b": 1, "a": 2}
    assert parse_jcs_json(b'{"ok": "\xf0\x9f\x98\x80"}') == {"ok": "\U0001f600"}
    assert parse_jcs_json('{"emoji": "\\ud83d\\ude00"}') == {"emoji": "\U0001f600"}
    assert parse_jcs_json('"hello"') == "hello"
    assert parse_jcs_json("true") is True
    assert parse_jcs_json("null") is None
    assert parse_jcs_json("42") == 42

    for bad in (
        "",
        b"",
        "   ",
        '{"a": 1} extra',
        '{"a": 1, "a": 2}',
        '{"a": NaN}',
        '{"a": Infinity}',
        '{"a": -Infinity}',
        '{"a": 1e999}',
        '{"a": "\\u0000"}',
        '{"a": "\\ud800"}',
        '"\ud800"',
        '"\u00e9\ud800"',
        '"\\ude00\\ud83d"',
        '"\\ud83d\\u0041"',
        '{"\\u0000": 1}',
        str(-(2**53 + 1)),
        str(10**21),
        str(-(10**21)),
        b"\xff\xfe",
        " " * (MAX_JCS_RAW_BYTES + 1) + "{}",
        b" " * (MAX_JCS_RAW_BYTES + 1) + b"{}",
        "[" * (MAX_ARGUMENTS_DEPTH + 6) + "1" + "]" * (MAX_ARGUMENTS_DEPTH + 6),
        "[" + ",".join(["0"] * (MAX_ARGUMENTS_NODES + 200)) + "]",
        '"' + ("x" * (MAX_ARGUMENTS_BYTES + 100_000)) + '"',
    ):
        with pytest.raises(ValueError, match="not valid JSON"):
            parse_jcs_json(bad)


def test_parse_jcs_json_rejects_multibyte_raw_limit_before_parsing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _fail_if_called(_: object) -> Any:
        raise AssertionError("parse_json should not be called")

    monkeypatch.setattr("contracts.permissions.parse_json", _fail_if_called)
    oversized_utf8 = '"' + ("\u00e9" * (MAX_JCS_RAW_BYTES // 2 + 1)) + '"'
    assert len(oversized_utf8) <= MAX_JCS_RAW_BYTES
    assert len(oversized_utf8.encode("utf-8")) > MAX_JCS_RAW_BYTES
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_jcs_json(oversized_utf8)


def test_hash_action_envelope_domain_separation_and_tamper_sensitivity() -> None:
    env = _sample_envelope()
    canonical = canonical_action_envelope(env)
    digest = hash_action_envelope(env)

    expected = hashlib.sha256(
        f"{ENVELOPE_HASH_DOMAIN}\x00{canonical}".encode()
    ).hexdigest()
    assert digest == expected
    assert len(digest) == 64

    # Domain separation: differs from unprefixed hash.
    assert digest != hashlib.sha256(canonical.encode()).hexdigest()

    # Key order in arguments does not change hash.
    reordered = _sample_envelope(
        arguments={"thread_ts": "1700000000.000100", "text": "CI is green."}
    )
    assert hash_action_envelope(reordered) == digest

    # Numeric equivalence (0 == 0.0 == -0.0, 1 == 1.0) vs missing/None and NFC/NFD.
    assert hash_action_envelope(
        _sample_envelope(arguments={"n": 0})
    ) == hash_action_envelope(_sample_envelope(arguments={"n": 0.0}))
    assert hash_action_envelope(
        _sample_envelope(arguments={"n": 0})
    ) == hash_action_envelope(_sample_envelope(arguments={"n": -0.0}))
    assert hash_action_envelope(
        _sample_envelope(arguments={"n": 1})
    ) == hash_action_envelope(_sample_envelope(arguments={"n": 1.0}))
    assert hash_action_envelope(_sample_envelope(arguments={})) != hash_action_envelope(
        _sample_envelope(arguments={"a": None})
    )
    assert hash_action_envelope(
        _sample_envelope(arguments={"text": "caf\u00e9"})
    ) != hash_action_envelope(_sample_envelope(arguments={"text": "cafe\u0301"}))

    # Altering any single byte of arguments, run_id, caller_kind, credential_id,
    # tool_fingerprint, binding_id, account_id, project_id, action_class,
    # tool_ref, any target subfield, or stripping disclosure_note changes hash.
    base_target = {
        "provider": "slack",
        "resource_kind": "channel",
        "external_resource_id": "C0123456789",
        "display_label": "#general",
        "path_segments": None,
    }
    mutations: list[dict[str, Any]] = [
        {"arguments": {"text": "CI is green!", "thread_ts": "1700000000.000100"}},
        {"run_id": "run-aexample0000000000000002"},
        {"caller_kind": CallerKind.workflow_step},
        {"credential_id": "cred-aexample0000000000000002"},
        {"tool_fingerprint": "b" * 64},
        {"binding_id": "binding-aexample0000000000000002"},
        {"account_id": "acct-aexample0000000000000002"},
        {"project_id": "project-aexample0000000000000002"},
        {"action_class": ActionClass.external_api_write},
        {"tool_ref": "slack/post_message@2"},
        {"disclosure_note": None},
        {"disclosure_note": "Sent by Agent Director on behalf of Sam."},
        {"target": _sample_target(**{**base_target, "provider": "github"})},
        {"target": _sample_target(**{**base_target, "resource_kind": "thread"})},
        {
            "target": _sample_target(
                **{**base_target, "external_resource_id": "C9999999999"}
            )
        },
        {"target": _sample_target(**{**base_target, "display_label": "#alerts"})},
        {
            "target": _sample_target(
                **{**base_target, "path_segments": ("workspace", "general")}
            )
        },
    ]
    for patch in mutations:
        mutated = _sample_envelope(**patch)
        assert hash_action_envelope(mutated) != digest, f"mutation undetected: {patch}"


def test_default_deny_policy_engine_never_allows() -> None:
    engine = DefaultDenyPolicyEngine()
    assert isinstance(engine, PolicyEngine)

    for action_class in ActionClass:
        req = PolicyEvaluationRequest.from_proposal(
            _sample_proposal(action_class=action_class)
        )
        for tainted in (False, True):
            verdict = engine.evaluate(req, tainted=tainted)
            assert isinstance(verdict, PolicyVerdict)
            assert verdict.decision == PolicyDecision.deny
            assert verdict.reason == "policy_engine_not_configured"
            assert verdict.taint_downgraded is False
            assert verdict.remedy_notice is None

    local_req = PolicyEvaluationRequest(
        project_id=PROJECT_ID,
        run_id=RUN_ID,
        caller_kind=CallerKind.agent,
        agent_id=AGENT_ID,
        tool_ref="github/read_issue@1",
        arguments={"number": 1},
    )
    assert engine.evaluate(local_req, tainted=False).decision == PolicyDecision.deny

    validation = engine.validate_toml("[policy]\nversion = 1\n")
    assert isinstance(validation, PolicyValidationResult)
    assert validation.valid is False
    assert validation.errors == ("policy_engine_not_configured",)


def test_validation_errors_do_not_echo_rejected_inputs() -> None:
    sentinel = "secret-sentinel-value-987654321"
    with pytest.raises(ValidationError) as exc_info:
        _sample_target(external_resource_id=f"{sentinel}/*")
    assert sentinel not in str(exc_info.value)

    with pytest.raises(ValidationError) as exc_info:
        _sample_proposal(idempotency_key=f"{sentinel}\x00")
    assert sentinel not in str(exc_info.value)

    for bad_jcs in (
        f"{sentinel}\x00",
        f"{sentinel}\ud800",
        {f"{sentinel}\ud800": 1},
    ):
        with pytest.raises(ValueError) as val_exc:
            canonical_jcs(bad_jcs)
        assert not isinstance(val_exc.value, UnicodeEncodeError)
        assert sentinel not in str(val_exc.value)

    for bad_json in (
        f'{{"{sentinel}": NaN}}',
        f'"{sentinel}\ud800"',
        f'"\u00e9{sentinel}\ud800"',
    ):
        with pytest.raises(ValueError) as val_exc:
            parse_jcs_json(bad_json)
        assert not isinstance(val_exc.value, UnicodeEncodeError)
        assert sentinel not in str(val_exc.value)


def test_public_exports_are_available_from_contracts_package() -> None:
    import contracts

    expected = {
        "ENVELOPE_HASH_DOMAIN",
        "GRANTABLE_ACTION_CLASSES",
        "STRICTLY_GATED_ACTION_CLASSES",
        "SUBJECT_ID_FIELDS",
        "TAINT_OPT_IN_ACTION_CLASSES",
        "ActionClass",
        "ActionProposal",
        "CallerKind",
        "DefaultDenyPolicyEngine",
        "FrozenActionEnvelope",
        "GrantLimits",
        "PermissionVerdict",
        "PolicyDecision",
        "PolicyEngine",
        "PolicyEvaluationRequest",
        "PolicyValidationResult",
        "PolicyVerdict",
        "SubjectKind",
        "SuggestedGrantHint",
        "TargetRef",
        "canonical_action_envelope",
        "canonical_jcs",
        "derive_subject_key",
        "hash_action_envelope",
        "is_grantable_action_class",
        "is_strictly_gated",
        "may_opt_in_when_tainted",
        "parse_jcs_json",
    }
    assert expected <= set(contracts.__all__)
    for name in expected:
        assert hasattr(contracts, name), name
