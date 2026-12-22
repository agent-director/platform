"""Model registry: importing this package registers every table on ``Base.metadata``."""

from agent_director_db.models import (
    audit,
    bindings,
    catalogue,
    config_schemas,
    identity,
    risk,
    runs,
    spec,
)

__all__ = [
    "audit",
    "bindings",
    "catalogue",
    "config_schemas",
    "identity",
    "risk",
    "runs",
    "spec",
]
