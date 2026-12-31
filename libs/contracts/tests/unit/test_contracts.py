import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from contracts import (
    CommandResult,
    ConfigUpdateRequest,
    ConfigUpdateResponse,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
SANDBOX_FIXTURE = (
    REPO_ROOT / "apps/sandbox-exec/tests/unit/fixtures/command_results.json"
)


def test_command_result_parses_sandbox_exec_fixtures() -> None:
    raw_items = json.loads(SANDBOX_FIXTURE.read_text(encoding="utf-8"))
    assert isinstance(raw_items, list) and len(raw_items) == 7
    parsed = [CommandResult.model_validate(item) for item in raw_items]
    by_key = {(item.status, item.truncated): item for item in parsed}
    assert set(by_key.keys()) == {
        ("exited", False),
        ("exited", True),
        ("signalled", False),
        ("timed_out", False),
        ("cancelled", False),
        ("not_started", False),
        ("lost", False),
    }
    assert by_key[("exited", False)].exit_code == 0
    assert by_key[("exited", True)].stdout_truncated is True
    assert by_key[("signalled", False)].signal == 9
    assert by_key[("lost", False)].ended_at is None
    for item in parsed:
        assert CommandResult.model_validate_json(item.model_dump_json()) == item


def test_command_result_forbids_extra_and_invalid_states() -> None:
    base = {
        "id": "cmd-1",
        "group": "run-1",
        "status": "exited",
        "exit_code": 0,
        "signal": None,
        "started_at": "2026-12-29T12:00:00Z",
        "ended_at": "2026-12-29T12:00:01Z",
        "stdout_bytes": 10,
        "stderr_bytes": 0,
        "stdout_truncated": False,
        "stderr_truncated": False,
        "truncated": False,
    }
    valid = CommandResult.model_validate(base)
    assert valid.exit_code == 0

    with pytest.raises(ValidationError):
        CommandResult.model_validate({**base, "unexpected": True})
    with pytest.raises(ValidationError):
        CommandResult.model_validate({**base, "id": "../bad"})
    with pytest.raises(ValidationError):
        CommandResult.model_validate({**base, "status": "running"})
    with pytest.raises(ValidationError):
        CommandResult.model_validate({**base, "exit_code": None})
    with pytest.raises(ValidationError):
        CommandResult.model_validate({**base, "signal": 9})
    with pytest.raises(ValidationError):
        CommandResult.model_validate(
            {**base, "status": "signalled", "exit_code": None, "signal": None}
        )
    with pytest.raises(ValidationError):
        CommandResult.model_validate(
            {**base, "status": "lost", "exit_code": 0, "signal": None}
        )
    with pytest.raises(ValidationError):
        CommandResult.model_validate(
            {**base, "stdout_truncated": True, "truncated": False}
        )
    with pytest.raises(ValidationError):
        CommandResult.model_validate({**base, "started_at": "2026-12-29T12:00:00"})


def test_config_update_request_and_response_contracts() -> None:
    req = ConfigUpdateRequest(config_yaml="model_list: []\n")
    assert ConfigUpdateRequest.model_validate_json(req.model_dump_json()) == req
    with pytest.raises(ValidationError):
        ConfigUpdateRequest.model_validate({"config_yaml": "model_list: []", "x": 1})

    resp = ConfigUpdateResponse(url="https://github.com/agent-director/platform/pull/1")
    assert resp.status == "pr_created"
    assert ConfigUpdateResponse.model_validate_json(resp.model_dump_json()) == resp
    with pytest.raises(ValidationError):
        ConfigUpdateResponse(url="")
    with pytest.raises(ValidationError):
        ConfigUpdateResponse.model_validate(
            {"status": "other", "url": "https://example.com/pr/1"}
        )
