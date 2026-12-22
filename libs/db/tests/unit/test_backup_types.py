"""The dependency-free backup contracts."""

import dataclasses

import pytest

from agent_director_db.backup_types import BackupReceipt, NoBackupConfigured


def test_backup_receipt_is_frozen() -> None:
    receipt = BackupReceipt("key", "c" * 64, "p" * 64, ("fp",))
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(receipt, "key", "other")  # noqa: B010 - frozen-instance check


def test_no_backup_configured_fails_closed() -> None:
    with pytest.raises(RuntimeError, match=r"no pre-migration backup.*0001_a.*0002_b"):
        NoBackupConfigured().before_upgrade("0001_a", "0002_b")
