"""Deterministic YAML export and hardened import of the definitions.

The typed refusals are imported here, because they need no operational
dependency. The engine, the export, the import and the signature check need the
``ops`` extra: ``import_bundle``, ``ImportReport``, ``RoleGrantEntry`` and
``SignatureState`` are re-exported lazily from ``yamlio.import_`` on first
access, so importing this package alone loads none of them.
"""

from importlib import import_module
from typing import TYPE_CHECKING, Any

from agent_director_db.locks import DatabaseUnavailable
from agent_director_db.yamlio.errors import (
    ExportRefused,
    ImportRejectCode,
    ImportRejected,
    SignatureRejected,
)

if TYPE_CHECKING:
    from agent_director_db.yamlio.import_ import (
        ImportReport,
        RoleGrantEntry,
        SignatureState,
        import_bundle,
    )

__all__ = [
    "DatabaseUnavailable",
    "ExportRefused",
    "ImportRejectCode",
    "ImportRejected",
    "ImportReport",
    "RoleGrantEntry",
    "SignatureRejected",
    "SignatureState",
    "import_bundle",
]

_LAZY = frozenset({"ImportReport", "RoleGrantEntry", "SignatureState", "import_bundle"})


def __getattr__(name: str) -> Any:
    if name in _LAZY:
        value = getattr(import_module("agent_director_db.yamlio.import_"), name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
