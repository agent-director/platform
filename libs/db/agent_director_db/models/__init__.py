"""Model registry: importing this package registers every table on ``Base.metadata``."""

from agent_director_db.models import config_schemas, identity

__all__ = ["config_schemas", "identity"]
