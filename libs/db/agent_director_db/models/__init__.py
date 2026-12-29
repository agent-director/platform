"""Model registry: importing this package registers every table on ``Base.metadata``."""

from agent_director_db.models import (
    accounts,
    audit,
    bindings,
    catalogue,
    config_schemas,
    identity,
    policy,
    risk,
    runs,
    spec,
)

__all__ = [
    "accounts",
    "audit",
    "bindings",
    "catalogue",
    "config_schemas",
    "identity",
    "policy",
    "risk",
    "runs",
    "spec",
]
