"""Pure classifier for Kubernetes TokenRequest admission responses.

Interprets the HTTP status and body returned by ``POST .../serviceaccounts/<name>/token``
without side effects so both the Temporal token guard and other callers can share one
fail-closed rule-verification check.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import Enum

_DENIAL_RE = re.compile(
    r"^[^:\n]+ is forbidden: ValidatingAdmissionPolicy '([^']+)' "
    r"with binding '([^']+)' denied request(?::|$)"
)
_MAX_NAME_LOG_LEN = 128


class RuleVerdict(Enum):
    """Outcome of asking Kubernetes for a forbidden probe audience."""

    REFUSED = "refused"
    ISSUED = "issued"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class RuleAnswer:
    """Structured result of classifying a TokenRequest response."""

    verdict: RuleVerdict
    reason: str
    other_policy: str | None = None


def _safe_label(value: str) -> str:
    cleaned = "".join(ch for ch in value if 0x20 <= ord(ch) <= 0x7E)
    return cleaned[:_MAX_NAME_LOG_LEN]


def classify_rule_answer(
    status: int,
    body: bytes,
    policy: str,
    binding: str,
) -> RuleAnswer:
    """Classify a Kubernetes TokenRequest response against the expected admission rule.

    - ``201`` means a token was issued (the rule is missing, unbound, or warn-only).
      ``body`` is never inspected or echoed.
    - ``403`` with a Kubernetes ``Status`` JSON object whose ``message`` contains the
      exact ``is forbidden: ValidatingAdmissionPolicy '<policy>' with binding
      '<binding>' denied request`` denial for *both* expected names is ``REFUSED``.
    - Any other status or body (including a refusal by another policy or one whose name
      only shares a prefix) is ``UNKNOWN``.
    """
    if not policy or not binding:
        raise ValueError("policy and binding names must be non-empty")

    if status == 201:
        return RuleAnswer(
            verdict=RuleVerdict.ISSUED,
            reason="HTTP 201: token was issued",
        )

    if 300 <= status < 400:
        return RuleAnswer(
            verdict=RuleVerdict.UNKNOWN,
            reason=f"HTTP {status}: unexpected redirect",
        )

    if status != 403:
        return RuleAnswer(
            verdict=RuleVerdict.UNKNOWN,
            reason=f"HTTP {status}",
        )

    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return RuleAnswer(
            verdict=RuleVerdict.UNKNOWN,
            reason="HTTP 403: unreadable response body",
        )

    if not isinstance(data, dict):
        return RuleAnswer(
            verdict=RuleVerdict.UNKNOWN,
            reason="HTTP 403: unexpected JSON response",
        )

    if (
        data.get("kind") != "Status"
        or data.get("status") != "Failure"
        or data.get("reason") != "Forbidden"
        or data.get("code") != 403
        or not isinstance(data.get("message"), str)
    ):
        return RuleAnswer(
            verdict=RuleVerdict.UNKNOWN,
            reason="HTTP 403: non-Status forbidden response",
        )

    match = _DENIAL_RE.match(data["message"])
    if match is None:
        return RuleAnswer(
            verdict=RuleVerdict.UNKNOWN,
            reason="HTTP 403: forbidden without matching admission policy",
        )

    matched_policy, matched_binding = match.group(1), match.group(2)
    if matched_policy == policy and matched_binding == binding:
        return RuleAnswer(
            verdict=RuleVerdict.REFUSED,
            reason="refused by admission rule",
        )

    safe_policy = _safe_label(matched_policy)
    safe_binding = _safe_label(matched_binding)
    if matched_policy == policy:
        return RuleAnswer(
            verdict=RuleVerdict.UNKNOWN,
            reason=(
                f"HTTP 403: denied by policy '{safe_policy}' "
                f"with another binding '{safe_binding}'"
            ),
            other_policy=safe_policy,
        )
    return RuleAnswer(
        verdict=RuleVerdict.UNKNOWN,
        reason=(
            f"HTTP 403: denied by another policy '{safe_policy}' "
            f"with binding '{safe_binding}'"
        ),
        other_policy=safe_policy,
    )
