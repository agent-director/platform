"""Helpers that run SQL expected to fail and return the database error."""

from collections.abc import Callable, Mapping, Sequence
from typing import Any

import psycopg
import psycopg.errors
import pytest
from _migration_support import connect, run_sql


def error_of_sql(
    env: Mapping[str, str], statement: str, params: Sequence[object] = ()
) -> psycopg.Error:
    """Run ``statement`` on a fresh autocommit connection and return its error."""
    with connect(env) as connection, pytest.raises(psycopg.Error) as caught:
        run_sql(connection, statement, params)
    return caught.value


def error_of_action(
    env: Mapping[str, str], action: Callable[["psycopg.Connection[Any]"], object]
) -> psycopg.Error:
    """Run ``action`` on a fresh autocommit connection and return its error."""
    with connect(env) as connection, pytest.raises(psycopg.Error) as caught:
        action(connection)
    return caught.value


def check_name(error: psycopg.Error) -> str | None:
    """The violated constraint's name, after asserting it is a CHECK violation."""
    assert isinstance(error, psycopg.errors.CheckViolation), error
    return error.diag.constraint_name
