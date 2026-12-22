"""Out-of-process runner used by the contention test; run with ``python -I``.

It imports nothing from the tests directory. The connection comes from the
``PG*`` environment, the revision directory and timeout from the arguments, and
the outcome is printed to stdout. Lock-wait logging goes to stderr.
"""

import argparse
import logging
import os
import sys

from agent_director_db import migrate
from agent_director_db.backup_types import BackupReceipt


class _NoopHook:
    def before_upgrade(self, from_rev: str, to_rev: str) -> BackupReceipt | None:
        return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lock-timeout", type=float, required=True)
    parser.add_argument("--version-location", action="append", default=[])
    args = parser.parse_args()

    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(message)s")
    result = migrate.upgrade(
        os.environ,
        lock_timeout_s=args.lock_timeout,
        backup=_NoopHook(),
        version_locations=args.version_location,
    )
    sys.stdout.write(f"{result.outcome}\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
