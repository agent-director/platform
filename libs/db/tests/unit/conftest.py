"""Fixtures scoped to ``libs/db/tests/unit``.

The PostgreSQL 18 test server and database fixtures live in
``libs/db/tests/pg_plugin.py``, registered in the root ``conftest.py``.
"""

import signal
from collections.abc import Iterator

import pytest

from agent_director_db.migrations import helpers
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
    before = (
        frozenset(helpers.REGISTERED_APPEND_ONLY_TABLES),
        frozenset(helpers.REGISTERED_TRIGGERS),
        frozenset(helpers.REGISTERED_VIEWS),
        dict(helpers.REGISTERED_CHECK_FUNCTIONS),
        frozenset(helpers.REGISTERED_PURGE_FUNCTIONS),
    )
    yield
    (
        append_only_tables,
        triggers,
        views,
        check_functions,
        purge_functions,
    ) = before
    helpers.REGISTERED_APPEND_ONLY_TABLES.clear()
    helpers.REGISTERED_APPEND_ONLY_TABLES.update(append_only_tables)
    helpers.REGISTERED_TRIGGERS.clear()
    helpers.REGISTERED_TRIGGERS.update(triggers)
    helpers.REGISTERED_VIEWS.clear()
    helpers.REGISTERED_VIEWS.update(views)
    helpers.REGISTERED_CHECK_FUNCTIONS.clear()
    helpers.REGISTERED_CHECK_FUNCTIONS.update(check_functions)
    helpers.REGISTERED_PURGE_FUNCTIONS.clear()
    helpers.REGISTERED_PURGE_FUNCTIONS.update(purge_functions)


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
