"""Outside accounts, data areas and the rules between them.

An account belongs to one provider and one area for good. A tool may use it only when
the tool is of that provider and the project has that area, and a credential only
together with the account it belongs to.
"""

import threading
from collections.abc import Callable
from itertools import count
from typing import Any

import psycopg
import psycopg.errors
import pytest
from _concurrency_support import is_blocked_by, lock_waiters, race, wait_until
from _error_support import error_of_action, error_of_sql
from _migration_support import DbEnv, connect, run_sql, scalar
from schema_asserts import (
    assert_check_rejects,
    assert_composite_fk,
    assert_enum_matches_check,
    assert_id_format,
    assert_owner_scoped,
    assert_unique,
)
from test_models_catalogue import (  # noqa: F401 - ``world`` is a fixture
    PROVIDER,
    Builder,
    World,
    _binding_before,
    _commit_error,
    _transaction,
    world,
)

from agent_director_db import enums, ids
from agent_director_db.base import Base
from agent_director_db.ids import make_id
from agent_director_db.models.accounts import DataArea, OutsideAccount
from agent_director_db.models.catalogue import Integration
from agent_director_db.models.config_schemas import RowValidationError, validate_row

# ruff: noqa: F811 - tests take the imported fixture ``world``

STDIO: dict[str, object] = {"kind": "stdio", "command": ["server"]}
NO_ACCOUNT = "a binding without an account cannot have a credential"
OTHER_PROVIDER = "the account and the integration have different providers"
OTHER_ACCOUNT = "the credential does not belong to the account"
NO_AREA = "the project does not have the area of the account"
IN_USE = "the project uses an account of this area"
Action = Callable[[Builder], object]


def _meta(name: str) -> Any:
    return Base.metadata.tables[name]


def _refused(world: World, action: Action, message: str, state: str = "P0001") -> None:
    error = _commit_error(world.env, action, world.owner)
    assert error is not None, "the write was accepted"
    assert error.sqlstate == state, error
    assert message in str(error)


_builders = count(start=100, step=100)


def _stored(world: World, action: Callable[[Builder], str]) -> str:
    """Commit one row. Each builder numbers its slugs from another start."""
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        builder._count = next(_builders)
        return action(builder)


def _bind(world: World, **columns: object) -> Callable[[Builder], str]:
    """A binding of the world's integration in its first project, as its account."""
    integration = str(columns.pop("integration", world.integration))
    values: dict[str, object] = {"account_id": world.account, **columns}
    return lambda b: b.binding("integrations", world.project, integration, **values)


def _project_credential(world: World) -> Callable[[Builder], str]:
    return lambda b: b.credential(
        scope="project", project=world.project, account_id=world.account
    )


def _remove_area(world: World, project: str | None = None) -> tuple[str, list[object]]:
    return (
        "DELETE FROM project_areas WHERE project_id = %s AND area_id = %s",
        [project or world.project, world.area],
    )


# --- Structure -------------------------------------------------------------------------


def test_the_tables_follow_the_schema_conventions(migrated_db: DbEnv) -> None:
    for name, prefix in (("data_areas", "area"), ("outside_accounts", "acct")):
        table = _meta(name)
        assert ids.prefix_for(name) == prefix
        assert_id_format(table)
        assert_owner_scoped(table)
        assert_unique(table, ("owner_id", "id"))
        assert_unique(table, ("owner_id", "slug"))
    areas = _meta("project_areas")
    assert [c.name for c in areas.primary_key.columns] == ["project_id", "area_id"]
    assert "id" not in areas.c
    assert_owner_scoped(areas)
    for table, column, target in (
        ("outside_accounts", "area_id", "data_areas"),
        ("project_areas", "area_id", "data_areas"),
        ("project_areas", "project_id", "projects"),
    ):
        assert_composite_fk(
            _meta(table), ("owner_id", column), target, ("owner_id", "id")
        )
    assert_composite_fk(
        _meta("outside_accounts"),
        ("represents_user_id",),
        "users",
        ("id",),
        ondelete="RESTRICT",
    )
    assert_enum_matches_check(
        migrated_db.owner, "outside_accounts", "kind", enums.AccountKind
    )
    assert set(enums.ACCOUNT_KIND.values) == {"person", "bot", "service_account"}


@pytest.mark.parametrize("model", [DataArea, OutsideAccount])
def test_the_write_path_applies_the_text_rules(model: type) -> None:
    refused = [
        ("slug", "Not a slug"),
        ("slug", "acct-" + "a" * 24),
        ("name", "https://" + "user:pw@example.com"),
    ]
    if model is OutsideAccount:
        refused.append(("provider", "area-" + "a" * 24))
    for column, value in refused:
        with pytest.raises(RowValidationError):
            validate_row(model, {column: value})


# --- Accounts --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "represents", "accepted"),
    [
        ("person", True, True),
        ("person", False, False),
        ("bot", False, True),
        ("bot", True, False),
        ("service_account", False, True),
        ("service_account", True, False),
    ],
)
def test_exactly_a_person_represents_a_user(
    kind: str, represents: bool, accepted: bool, world: World
) -> None:
    # The user is not the owner of the account.
    user = world.other_owner if represents else None

    def add(builder: Builder) -> str:
        return builder.account(world.area, kind=kind, represents_user_id=user)

    if accepted:
        _stored(world, add)
    else:
        _refused(world, add, "person_represents_a_user", "23514")


def test_an_account_has_a_known_kind_a_provider_and_an_area_of_its_owner(
    world: World,
) -> None:
    _refused(
        world, lambda b: b.account(world.area, kind="robot"), "kind_values", "23514"
    )
    for provider in ("GitHub", "", "acct-" + "a" * 24):
        _refused(
            world,
            lambda b, p=provider: b.account(world.area, provider=p),
            "ck_outside_accounts_provider",
            "23514",
        )
    _refused(world, lambda b: b.account(world.area, provider=None), "provider", "23502")
    with _transaction(world.env) as connection:
        foreign = Builder(connection, world.other_owner).area()
    _refused(world, lambda b: b.account(foreign), "data_areas", "23503")


def test_only_the_names_of_an_account_can_change(world: World) -> None:
    other_area = _stored(world, lambda b: b.area())
    person = _stored(
        world,
        lambda b: b.account(
            world.area, kind="person", represents_user_id=world.other_owner
        ),
    )
    for account, column, value in (
        (world.account, "id", make_id("acct")),
        (world.account, "provider", "slack"),
        (world.account, "kind", "service_account"),
        (world.account, "area_id", other_area),
        (person, "represents_user_id", world.owner),
    ):
        error = error_of_sql(
            world.env,
            f"UPDATE outside_accounts SET {column} = %s WHERE id = %s",
            (value, account),
        )
        assert error.sqlstate == "P0001", column
        assert "immutable column" in str(error), column
    with connect(world.env) as connection:
        run_sql(
            connection,
            "UPDATE outside_accounts SET slug = 'renamed', name = 'Renamed'"
            " WHERE id = %s",
            (world.account,),
        )


def test_an_account_cannot_change_its_owner_with_all_that_belongs_to_it(
    world: World,
) -> None:
    """One statement keeps every foreign key true, so only the rule refuses it."""
    area = _stored(world, lambda b: b.area())
    account = _stored(world, lambda b: b.account(area))
    credential = _stored(world, lambda b: b.credential(account_id=account))
    moves = {"data_areas": area, "credentials": credential, "outside_accounts": account}
    ctes = ", ".join(
        f"m{index} AS (UPDATE {table} SET owner_id = '{world.other_owner}'"
        f" WHERE id = '{row}')"
        for index, (table, row) in enumerate(moves.items())
    )
    error = error_of_sql(world.env, f"WITH {ctes} SELECT 1")
    assert "immutable column" in str(error)
    for table, row in moves.items():
        error = error_of_sql(
            world.env,
            f"UPDATE {table} SET owner_id = %s WHERE id = %s",
            (world.other_owner, row),
        )
        assert "immutable column" in str(error), table


def test_two_areas_cannot_exchange_their_ids(world: World) -> None:
    other = _stored(world, lambda b: b.area())
    error = error_of_sql(
        world.env,
        "UPDATE data_areas SET id = CASE id WHEN %s THEN %s ELSE %s END"
        " WHERE id IN (%s, %s)",
        (world.area, other, world.area, world.area, other),
    )
    assert "immutable column" in str(error)


# --- The provider of an integration ------------------------------------------------------


def test_only_a_platform_tool_has_a_provider(world: World) -> None:
    _refused(
        world,
        lambda b: b.integration(kind="sandbox_mcp", transport=STDIO, provider=PROVIDER),
        "provider_needs_platform_mcp",
        "23514",
    )
    # The transport does not matter.
    stdio = _stored(world, lambda b: b.integration(transport=STDIO, provider=PROVIDER))
    assert_check_rejects(
        world.env,
        "UPDATE integrations SET kind = 'sandbox_mcp' WHERE id = %s",
        (stdio,),
        "ck_integrations_provider_needs_platform_mcp",
    )
    for provider in ("Slack", "acct-" + "a" * 24):
        _refused(
            world,
            lambda b, p=provider: b.integration(provider=p),
            "ck_integrations_provider",
            "23514",
        )
        with pytest.raises(RowValidationError):
            validate_row(Integration, {"provider": provider})


def test_a_provider_is_set_once(world: World) -> None:
    tool = _stored(world, lambda b: b.integration())
    update = "UPDATE integrations SET provider = %s WHERE id = %s"
    with connect(world.env) as connection:
        run_sql(connection, update, ("slack", tool))
        run_sql(connection, update, ("slack", tool))
    for value in ("github", None):
        error = error_of_sql(world.env, update, (value, tool))
        assert error.sqlstate == "P0001"
        assert "immutable column of integrations" in str(error)


def test_a_bound_tool_can_get_a_provider_and_then_an_account(world: World) -> None:
    tool = _stored(world, lambda b: b.integration())
    binding = _stored(world, _bind(world, integration=tool, account_id=None))
    with connect(world.env) as connection:
        run_sql(
            connection,
            "UPDATE integrations SET provider = %s WHERE id = %s",
            (PROVIDER, tool),
        )
        run_sql(
            connection,
            "UPDATE project_integration_bindings SET account_id = %s WHERE id = %s",
            (world.account, binding),
        )


# --- What a binding may name -------------------------------------------------------------


def test_a_binding_without_an_account_has_no_credential(world: World) -> None:
    free = _stored(world, lambda b: b.credential())
    owned = _stored(world, lambda b: b.credential(account_id=world.account))
    for credential in (free, owned):
        _refused(
            world, _bind(world, account_id=None, credential_id=credential), NO_ACCOUNT
        )
    binding = _stored(world, _bind(world, account_id=None))
    error = error_of_sql(
        world.env,
        "UPDATE project_integration_bindings SET credential_id = %s WHERE id = %s",
        (owned, binding),
    )
    assert NO_ACCOUNT in str(error)


def test_a_binding_may_wait_for_its_credential(world: World) -> None:
    binding = _stored(world, _bind(world))
    credential = _stored(world, lambda b: b.credential(account_id=world.account))
    other = _stored(world, lambda b: b.account(world.area))
    with connect(world.env) as connection:
        run_sql(
            connection,
            "UPDATE project_integration_bindings SET credential_id = %s WHERE id = %s",
            (credential, binding),
        )
    # The account cannot leave while its credential stays.
    for value, message in ((None, NO_ACCOUNT), (other, OTHER_ACCOUNT)):
        error = error_of_sql(
            world.env,
            "UPDATE project_integration_bindings SET account_id = %s WHERE id = %s",
            (value, binding),
        )
        assert message in str(error)


def test_an_account_is_only_for_a_tool_of_its_provider(world: World) -> None:
    slack = _stored(world, lambda b: b.integration(provider="slack"))
    none = _stored(world, lambda b: b.integration())
    sandbox = _stored(
        world, lambda b: b.integration(kind="sandbox_mcp", transport=STDIO)
    )
    for integration in (slack, none, sandbox):
        _refused(world, _bind(world, integration=integration), OTHER_PROVIDER)
    # So a tool in the sandbox gets no credential, with or without its account.
    credential = _stored(world, lambda b: b.credential(account_id=world.account))
    for account, message in ((world.account, OTHER_PROVIDER), (None, NO_ACCOUNT)):
        bind = _bind(
            world, integration=sandbox, account_id=account, credential_id=credential
        )
        _refused(world, bind, message)
    binding = _stored(world, _bind(world))
    error = error_of_sql(
        world.env,
        "UPDATE project_integration_bindings SET integration_id = %s WHERE id = %s",
        (slack, binding),
    )
    assert OTHER_PROVIDER in str(error)


def test_an_override_is_checked_for_its_own_provider(world: World) -> None:
    """It may name another provider than the tool that it replaces, or none."""
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        shared = builder.integration(name="same", is_global=True, provider=PROVIDER)
        slack = builder.integration(name="same", overrides_id=shared, provider="slack")
        plain = builder.integration(name="same", overrides_id=shared)
        account = builder.account(world.area, provider="slack")
    for integration, wrong in (
        (slack, world.account),
        (plain, world.account),
        (plain, account),
        (shared, account),
    ):
        bind = _bind(world, integration=integration, account_id=wrong)
        _refused(world, bind, OTHER_PROVIDER)
        _refused(
            world,
            lambda b, i=integration, a=wrong: b.credential(
                integration_id=i, account_id=a
            ),
            OTHER_PROVIDER,
        )
    credential = _stored(
        world, lambda b: b.credential(integration_id=slack, account_id=account)
    )
    _stored(
        world,
        _bind(world, integration=slack, account_id=account, credential_id=credential),
    )


def test_a_credential_is_used_only_with_its_own_account(world: World) -> None:
    other = _stored(world, lambda b: b.account(world.area))
    for account in (other, None):
        credential = _stored(world, lambda b, a=account: b.credential(account_id=a))
        _refused(world, _bind(world, credential_id=credential), OTHER_ACCOUNT)
    mine = _stored(world, lambda b: b.credential(account_id=world.account))
    _stored(world, _bind(world, credential_id=mine))
    error = error_of_sql(
        world.env, "UPDATE credentials SET account_id = %s WHERE id = %s", (other, mine)
    )
    assert "immutable column" in str(error)
    # Nor does one that is nobody's, such as the key of a model, become somebody's.
    free = _stored(world, lambda b: b.credential())
    error = error_of_sql(
        world.env,
        "UPDATE credentials SET account_id = %s WHERE id = %s",
        (world.account, free),
    )
    assert "immutable column" in str(error)


def test_two_accounts_of_one_provider_can_use_one_tool(world: World) -> None:
    other = _stored(world, lambda b: b.account(world.area))
    _stored(world, _bind(world, name="first"))
    _stored(world, _bind(world, name="second", account_id=other))


def test_an_account_of_another_owner_cannot_be_named(world: World) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.other_owner)
        area = builder.area()
        foreign = builder.account(area)
    _refused(world, _bind(world, account_id=foreign), NO_AREA)
    # The project cannot get the other owner's area either.
    _refused(
        world, lambda b: b.project_area(world.project, area), "data_areas", "23503"
    )
    _refused(
        world, lambda b: b.credential(account_id=foreign), "outside_accounts", "23503"
    )


def test_a_row_written_before_its_account_is_refused(world: World) -> None:
    account = make_id("acct")
    binding: dict[str, object] = {
        "owner_id": world.owner,
        "project_id": world.project,
        "name": "tool",
        "integration_id": world.integration,
        "account_id": account,
    }
    credential: dict[str, object] = {
        "owner_id": world.owner,
        "project_id": world.project,
        "slug": "early",
        "scope": "project",
        "credential_type": "generic",
        "account_id": account,
    }
    late: dict[str, object] = {
        "id": account,
        "owner_id": world.owner,
        "slug": "late",
        "name": "n",
        "provider": "slack",
        "kind": "bot",
        "area_id": world.area,
    }
    for first in (
        ("project_integration_bindings", "binding", binding),
        ("credentials", "cred", credential),
    ):
        error = error_of_action(
            world.env,
            lambda c, f=first: _binding_before(c, f, ("outside_accounts", late)),
        )
        assert error.sqlstate == "23503", first[0]
        assert "the account named by" in str(error), first[0]


def test_a_binding_written_before_its_integration_is_refused(world: World) -> None:
    integration = make_id("integ")
    binding: dict[str, object] = {
        "owner_id": world.owner,
        "project_id": world.project,
        "name": "tool",
        "integration_id": integration,
        "account_id": world.account,
    }
    late: dict[str, object] = {
        "id": integration,
        "owner_id": world.owner,
        "slug": "late",
        "name": "n",
        "kind": "platform_mcp",
        "transport": STDIO,
        "provider": "slack",
    }
    error = error_of_action(
        world.env,
        lambda c: _binding_before(
            c,
            ("project_integration_bindings", "binding", binding),
            ("integrations", late),
        ),
    )
    assert error.sqlstate == "23503"
    assert "the integration named by" in str(error)


# --- Areas -------------------------------------------------------------------------------


def test_a_project_binds_only_accounts_of_its_areas(world: World) -> None:
    personal = _stored(world, lambda b: b.area())
    account = _stored(world, lambda b: b.account(personal))
    _refused(world, _bind(world, account_id=account), NO_AREA)
    # A mixed project takes accounts of both areas.
    with _transaction(world.env) as connection:
        Builder(connection, world.owner).project_area(world.project, personal)
    _stored(world, _bind(world, name="work"))
    mine = _stored(world, _bind(world, name="mine", account_id=account))
    # A binding that moves to another project is checked again.
    error = error_of_sql(
        world.env,
        "UPDATE project_integration_bindings SET project_id = %s WHERE id = %s",
        (world.other_project, mine),
    )
    assert NO_AREA in str(error)


def test_a_credential_made_for_a_tool_needs_an_account_of_its_provider(
    world: World,
) -> None:
    tool = _stored(world, lambda b: b.integration(provider="slack"))
    plain = _stored(world, lambda b: b.integration())
    other = _stored(world, lambda b: b.account(b.area()))
    for integration in (tool, plain):
        _refused(
            world,
            lambda b, i=integration: b.credential(integration_id=i, account_id=other),
            OTHER_PROVIDER,
        )
    _refused(
        world,
        lambda b: b.credential(integration_id=make_id("integ"), account_id=other),
        "the integration named by credentials must exist first",
        "23503",
    )
    _refused(
        world,
        lambda b: b.credential(integration_id=tool),
        "ck_credentials_integration_needs_account",
        "23514",
    )
    slack = _stored(world, lambda b: b.account(b.area(), provider="slack"))
    _stored(world, lambda b: b.credential(integration_id=tool, account_id=slack))


def test_a_binding_says_whether_it_has_a_credential(world: World) -> None:
    credential = _stored(world, lambda b: b.credential(account_id=world.account))
    waiting = _stored(world, _bind(world, name="waiting"))
    ready = _stored(world, _bind(world, name="ready", credential_id=credential))
    query = "SELECT credential_set FROM project_integration_bindings WHERE id = '{}'"
    assert scalar(world.env, query.format(waiting)) is False
    assert scalar(world.env, query.format(ready)) is True
    error = error_of_sql(
        world.env,
        "UPDATE project_integration_bindings SET credential_set = true",
    )
    assert error.sqlstate == "428C9"


def test_a_project_credential_needs_an_account(world: World) -> None:
    _refused(
        world,
        lambda b: b.credential(scope="project", project=world.project),
        "ck_credentials_project_needs_account",
        "23514",
    )


def test_a_project_credential_needs_the_area_of_its_account(world: World) -> None:
    personal = _stored(world, lambda b: b.area())
    account = _stored(world, lambda b: b.account(personal))
    _refused(
        world,
        lambda b: b.credential(
            scope="project", project=world.project, account_id=account
        ),
        NO_AREA,
    )
    # A global one belongs to no project, so a binding decides.
    _stored(world, lambda b: b.credential(account_id=account))
    _stored(world, _project_credential(world))


def test_a_project_credential_for_a_tool_passes_both_checks(world: World) -> None:
    elsewhere = _stored(world, lambda b: b.account(b.area()))
    slack = _stored(world, lambda b: b.account(world.area, provider="slack"))

    def credential(account: str) -> Callable[[Builder], str]:
        return lambda b: b.credential(
            scope="project",
            project=world.project,
            integration_id=world.integration,
            account_id=account,
        )

    _refused(world, credential(elsewhere), NO_AREA)
    _refused(world, credential(slack), OTHER_PROVIDER)
    _stored(world, credential(world.account))


@pytest.mark.parametrize(
    ("table", "use"),
    [
        ("project_integration_bindings", _bind),
        ("credentials", _project_credential),
    ],
)
def test_an_area_in_use_stays(
    table: str, use: Callable[[World], Callable[[Builder], str]], world: World
) -> None:
    row = _stored(world, use(world))
    personal = _stored(world, lambda b: b.area())
    for statement, params in (
        _remove_area(world),
        (
            "UPDATE project_areas SET area_id = %s WHERE project_id = %s",
            [personal, world.project],
        ),
        (
            "UPDATE project_areas SET project_id = %s WHERE project_id = %s",
            [world.foreign_project, world.project],
        ),
    ):
        error = error_of_sql(world.env, statement, params)
        assert error.sqlstate == "P0001"
        assert IN_USE in str(error)
    with connect(world.env) as connection:
        # The area of another project, a column outside the key, and a key that is
        # written again with its own value are free.
        run_sql(connection, *_remove_area(world, world.other_project))
        run_sql(connection, "UPDATE project_areas SET updated_at = now()")
        run_sql(
            connection,
            "UPDATE project_areas SET project_id = project_id, area_id = area_id",
        )
        run_sql(connection, f"DELETE FROM {table} WHERE id = %s", (row,))
        run_sql(connection, *_remove_area(world))
    assert scalar(world.env, "SELECT count(*) FROM project_areas") == 0


def test_a_mixed_project_can_lose_the_area_it_does_not_use(world: World) -> None:
    personal = _stored(world, lambda b: b.area())
    with _transaction(world.env) as connection:
        Builder(connection, world.owner).project_area(world.project, personal)
    _stored(world, _bind(world))
    _stored(world, _project_credential(world))
    another = _stored(world, lambda b: b.area())
    count_of = "SELECT count(*) FROM project_areas WHERE area_id = '{}'"
    with connect(world.env) as connection:
        run_sql(
            connection,
            "UPDATE project_areas SET area_id = %s WHERE area_id = %s",
            (another, personal),
        )
    assert scalar(world.env, count_of.format(personal)) == 0
    assert scalar(world.env, count_of.format(another)) == 1
    with connect(world.env) as connection:
        run_sql(connection, "DELETE FROM project_areas WHERE area_id = %s", (another,))
    assert scalar(world.env, count_of.format(another)) == 0
    error = error_of_sql(world.env, *_remove_area(world))
    assert IN_USE in str(error)


@pytest.mark.parametrize(
    ("condition", "message"),
    [("", IN_USE), (" AND EXISTS (SELECT 1 FROM gone)", NO_AREA)],
    ids=["binds first", "removes first"],
)
def test_one_statement_cannot_bind_an_account_and_remove_its_area(
    condition: str, message: str, world: World
) -> None:
    binding = _stored(world, _bind(world, account_id=None))
    removal, params = _remove_area(world)
    error = error_of_sql(
        world.env,
        f"WITH gone AS ({removal} RETURNING 1)"
        " UPDATE project_integration_bindings SET account_id = %s"
        f" WHERE id = %s{condition}",
        [*params, world.account, binding],
    )
    assert error.sqlstate == "P0001"
    assert message in str(error)


# --- Concurrency -------------------------------------------------------------------------


@pytest.mark.parametrize("use", [_bind, _project_credential])
def test_an_area_is_not_removed_while_an_account_of_it_comes_into_use(
    use: Callable[[World], Action], world: World, migrated_db: DbEnv
) -> None:
    error = race(
        migrated_db.app,
        lambda c: use(world)(Builder(c, world.owner)),
        lambda c: run_sql(c, *_remove_area(world)),
    )
    assert error is not None
    assert error.sqlstate == "P0001"
    assert IN_USE in str(error)


@pytest.mark.parametrize("use", [_bind, _project_credential])
def test_an_account_does_not_come_into_use_while_its_area_is_removed(
    use: Callable[[World], Action], world: World, migrated_db: DbEnv
) -> None:
    error = race(
        migrated_db.app,
        lambda c: run_sql(c, *_remove_area(world)),
        lambda c: use(world)(Builder(c, world.owner)),
    )
    assert error is not None
    assert error.sqlstate == "P0001"
    assert NO_AREA in str(error)


def test_a_credential_replaced_under_its_id_is_checked_again(
    world: World, migrated_db: DbEnv
) -> None:
    credential = _stored(world, lambda b: b.credential(account_id=world.account))
    other = _stored(world, lambda b: b.account(world.area))

    def replace(connection: "psycopg.Connection[Any]") -> None:
        run_sql(connection, "DELETE FROM credentials WHERE id = %s", (credential,))
        Builder(connection, world.owner).credential(id=credential, account_id=other)

    error = race(
        migrated_db.app,
        replace,
        lambda c: _bind(world, credential_id=credential)(Builder(c, world.owner)),
    )
    assert error is not None
    # The row the binder waited for is gone, whatever has its id now.
    assert error.sqlstate == "23503"
    assert scalar(world.env, "SELECT count(*) FROM project_integration_bindings") == 0


@pytest.mark.parametrize(
    "table", ["credentials", "outside_accounts", "integrations", "project_areas"]
)
def test_what_the_account_trigger_read_stays_until_the_binding_is_stored(
    table: str, world: World, migrated_db: DbEnv
) -> None:
    """A trigger that runs right after it stops the ``INSERT``, before the other
    triggers and the foreign keys lock the same rows."""
    pause = 7312
    credential = _stored(world, lambda b: b.credential(account_id=world.account))
    where = {
        "credentials": f"id = '{credential}'",
        "outside_accounts": f"id = '{world.account}'",
        "integrations": f"id = '{world.integration}'",
        "project_areas": f"project_id = '{world.project}'",
    }[table]
    with connect(migrated_db.owner) as owner:
        run_sql(
            owner,
            f"""
            CREATE FUNCTION b_pause() RETURNS trigger LANGUAGE plpgsql AS
              $$ BEGIN PERFORM pg_advisory_xact_lock({pause}); RETURN NEW; END $$;
            CREATE TRIGGER project_integration_bindings_b_pause
              BEFORE INSERT ON project_integration_bindings
              FOR EACH ROW EXECUTE FUNCTION b_pause();
            GRANT EXECUTE ON FUNCTION b_pause() TO platform_app;
            """,
        )

    failures: list[psycopg.Error] = []

    def bind() -> None:
        try:
            with connect(migrated_db.app) as binder:
                _bind(world, credential_id=credential)(Builder(binder, world.owner))
        except psycopg.Error as error:
            failures.append(error)

    thread = threading.Thread(target=bind)
    with connect(migrated_db.owner) as gate, connect(migrated_db.app) as thief:
        run_sql(gate, f"SELECT pg_advisory_lock({pause})")
        thread.start()
        try:
            assert wait_until(lambda: lock_waiters(migrated_db.superuser) == 1)
            run_sql(thief, "SET lock_timeout = '300ms'")
            with pytest.raises(psycopg.errors.LockNotAvailable):
                run_sql(thief, f"DELETE FROM {table} WHERE {where}")
        finally:
            run_sql(gate, f"SELECT pg_advisory_unlock({pause})")
            thread.join(timeout=30)
    assert not thread.is_alive()
    assert failures == []
    assert scalar(world.env, "SELECT count(*) FROM project_integration_bindings") == 1


def test_binding_a_global_and_its_override_in_opposite_orders_does_not_deadlock(
    world: World, migrated_db: DbEnv
) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        shared = builder.integration(name="same", is_global=True, provider=PROVIDER)
        override = builder.integration(
            name="same", overrides_id=shared, provider=PROVIDER
        )
    failures: list[psycopg.Error] = []
    with (
        connect(migrated_db.app, autocommit=False) as first,
        connect(migrated_db.app, autocommit=False) as second,
    ):
        _bind(world, integration=shared, name="a")(Builder(first, world.owner))
        _bind(world, integration=override, name="b")(Builder(second, world.owner))

        def finish_first() -> None:
            try:
                bind = _bind(world, integration=override, name="c")
                bind(Builder(first, world.owner))
                first.commit()
            except psycopg.Error as error:
                failures.append(error)

        thread = threading.Thread(target=finish_first)
        first_pid, second_pid = first.info.backend_pid, second.info.backend_pid
        thread.start()
        try:
            assert wait_until(
                lambda: is_blocked_by(migrated_db.superuser, second_pid, first_pid)
            )
            _bind(world, integration=shared, name="d")(Builder(second, world.owner))
            second.commit()
        finally:
            # Frees the first session if this one failed; no effect after a commit.
            second.rollback()
            thread.join(30)
        assert not thread.is_alive()
    assert failures == []
    assert scalar(world.env, "SELECT count(*) FROM project_integration_bindings") == 4
