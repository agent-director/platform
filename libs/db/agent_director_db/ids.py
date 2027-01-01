"""Id generation and the id format checks for every table.

An id is ``<prefix>-<cuid2>``. The prefixes and the body pattern come from
``contracts.uids``; this module adds the generator and the table-to-prefix
mapping and builds the SQL predicates from the registry, so no second copy of a
prefix or a pattern exists here.
"""

import re
from collections.abc import Mapping
from types import MappingProxyType

from cuid2 import create_id

from contracts import uids

_BINDING_TABLE = re.compile(r"^project_[a-z][a-z_]*_bindings$")

TABLE_ENTITY: Mapping[str, str] = MappingProxyType(
    {
        "users": "user",
        "user_identities": "user_identity",
        "projects": "project",
        "repo_bindings": "repo_binding",
        "integrations": "integration",
        "credentials": "credential",
        "data_areas": "data_area",
        "outside_accounts": "outside_account",
        "logical_models": "logical_model",
        "model_deployments": "model_deployment",
        "instruction_profiles": "instruction_profile",
        "variants": "variant",
        "agents": "agent",
        "blocks": "block",
        "workflows": "workflow",
        "workflow_nodes": "workflow_node",
        "workflow_edges": "workflow_edge",
        "tasks": "task",
        "spec_artifacts": "artifact",
        "spec_artifact_approvals": "approval",
        "phase_transitions": "transition",
        "runs": "run",
        "run_events": "run_event",
        "decisions": "decision",
        "audit_events": "audit_event",
        "project_risk_profiles": "risk_profile",
        "path_zone_overrides": "zone_override",
        "pr_risk_evaluations": "risk_evaluation",
        "module_review_checkpoints": "review_checkpoint",
        "dormant_symbol_registry": "dormant_symbol",
        "pr_operator_grades": "operator_grade",
        "pr_grade_outcomes": "grade_outcome",
        "stratum_calibration_state": "stratum_state",
        "openappa_policies": "policy",
        "openappa_policy_revisions": "policy_revision",
        "openappa_batteries": "battery",
        "openappa_battery_revisions": "battery_revision",
        "permission_grants": "permission_grant",
        "permission_grant_uses": "permission_grant_use",
        "permission_requests": "permission_request",
        "outside_actions": "outside_action",
        "integration_revisions": "integration_revision",
        "integration_tools": "integration_tool",
        "integration_tool_approvals": "integration_tool_approval",
        "integration_activations": "integration_activation",
    }
)
"""Table to ``contracts.uids`` entity for every table with an ``id`` column.

Every ``project_<entity>_bindings`` table maps to the ``binding`` entity; see
``entity_for``.
"""


def entity_for(table: str) -> str:
    """Return the ``contracts.uids`` entity whose prefix ``table`` uses."""
    if _BINDING_TABLE.fullmatch(table):
        return "binding"
    try:
        return TABLE_ENTITY[table]
    except KeyError:
        raise ValueError(f"table {table!r} has no id prefix") from None


def prefix_for(table: str) -> str:
    """Return the id prefix of ``table``."""
    return uids.FIRST_PARTY_PREFIXES[entity_for(table)]


def make_id(prefix: str) -> str:
    """Return a new ``<prefix>-<cuid2>`` id.

    Raises ``ValueError`` for a prefix that is not registered.
    """
    uids.id_pattern(prefix)
    value = f"{prefix}-{create_id()}"
    if not uids.is_registered_id(value):
        raise RuntimeError("the id generator returned a value outside the id format")
    return value


def _checked_column(column: str) -> str:
    if not re.fullmatch(r"[a-z][a-z0-9_]*", column):
        raise ValueError(f"invalid column name: {column!r}")
    return column


def id_check_sql(column: str, prefix: str) -> str:
    """Return the SQL predicate that holds when ``column`` is an id with ``prefix``."""
    return f"{_checked_column(column)} ~ '{uids.id_pattern(prefix)}'"


def first_party_id_sql(column: str) -> str:
    """Return the SQL predicate that holds when ``column`` is a first-party id.

    The prefixes are every first-party prefix, sorted; an external-proxy prefix
    does not match. It checks a pointer column that names a row of any platform
    table and has no foreign key.
    """
    prefixes = sorted(uids.FIRST_PARTY_PREFIXES.values())
    alternatives = "|".join(prefixes)
    # A plain group: a ``(?:`` colon would read as a bind parameter in text().
    return f"{_checked_column(column)} ~ '^({alternatives})-{uids.CUID2_BODY_PATTERN}$'"


def not_an_id_sql(column: str) -> str:
    """Return the SQL predicate that holds when ``column`` is not a registered id.

    The prefixes are every first-party and external-proxy prefix, sorted, so a
    slug or login can never be mistaken for an id.
    """
    prefixes = sorted(
        {*uids.FIRST_PARTY_PREFIXES.values(), *uids.EXTERNAL_PROXY_PREFIXES.values()}
    )
    alternatives = "|".join(prefixes)
    # A plain group: a ``(?:`` colon would read as a bind parameter in text().
    return (
        f"{_checked_column(column)} !~ '^({alternatives})-{uids.CUID2_BODY_PATTERN}$'"
    )
