"""Fixtures scoped to ``libs/db/tests/unit``.

The PostgreSQL 18 test server and database fixtures live in
``libs/db/tests/pg_plugin.py``, registered in the root ``conftest.py``.
"""

import signal
from collections.abc import Iterator

import pytest
from libs.db.tests.pg_plugin import restore_registries, snapshot_registries

from agent_director_db.termination import STOP_SIGNALS


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--update-revision-fingerprints",
        action="store_true",
        default=False,
        help=(
            "rewrite the fingerprint line of every revision that is not in "
            "RELEASED_REVISIONS (test_revision_fingerprints.py)"
        ),
    )


@pytest.fixture(autouse=True)
def _isolated_registries() -> Iterator[None]:
    """Undo whatever a test registers through the helpers on throwaway tables."""
    before = snapshot_registries()
    yield
    restore_registries(before)


@pytest.fixture
def stray_signals() -> Iterator[None]:
    """For a test that sends a signal to its own process: a missing handler fails the
    test and does not end the xdist worker."""

    def stray(_signal: int, _frame: object) -> None:
        raise AssertionError("the signal reached the handler of the test")

    before = {number: signal.signal(number, stray) for number in STOP_SIGNALS}
    try:
        yield
        assert {signal.getsignal(number) for number in STOP_SIGNALS} == {stray}
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)
