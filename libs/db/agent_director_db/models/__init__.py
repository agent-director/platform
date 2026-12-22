"""Model registry: importing this package registers every table on ``Base.metadata``."""

from agent_director_db.models import (
    bindings,
    catalogue,
    config_schemas,
    identity,
    spec,
)

__all__ = ["bindings", "catalogue", "config_schemas", "identity", "spec"]
