"""Identity tables: users, surface identities, projects, members, repo bindings."""

from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, cast

import psycopg
import psycopg.errors
import pytest
from _error_support import error_of_sql
from _migration_support import (
    ConnectionOp,
    DbEnv,
    connect,
    packaged_head,
    run_sql,
    scalar,
)
from pydantic import ValidationError
from schema_asserts import (
    assert_append_only,
    assert_check_rejects,
    assert_composite_fk,
    assert_enum_matches_check,
    assert_id_format,
    assert_immutable,
    assert_no_secret_columns,
    assert_owner_project_fk,
    assert_owner_scoped,
    assert_unique,
    secret_column_names,
)
from sqlalchemy import (
    CheckConstraint,
    Column,
    Computed,
    Integer,
    MetaData,
    Table,
    Text,
    event,
    insert,
    text,
)
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import agent_director_db.models  # noqa: F401
from agent_director_db import enums, ids
from agent_director_db.base import Base
from agent_director_db.engine import create_sync
from agent_director_db.ids import make_id
from agent_director_db.migrations import helpers
from agent_director_db.models.config_schemas import (
    RowValidationError,
    clone_url_is_valid,
    is_login,
    is_not_an_id,
    validate_row,
)
from agent_director_db.models.identity import (
    Project,
    ProjectMember,
    RepoBinding,
    User,
    UserIdentity,
)
from agent_director_db.yamlio.schemas import BundleUser

_STAMP = datetime(2026, 1, 1, tzinfo=UTC)
TABLES = ("users", "user_identities", "projects", "project_members", "repo_bindings")
_BODY = "a" * 24
_DIGEST_BODY = "b" + "0" * 23


def _table(model: type) -> Table:
    return cast(Table, sa_inspect(model).local_table)


def _run(
    env: Mapping[str, str], statement: str, params: tuple[object, ...] = ()
) -> None:
    with connect(env) as connection:
        run_sql(connection, statement, params)


def _user(env: Mapping[str, str], login: str = "alice") -> str:
    identifier = make_id("user")
    _run(
        env,
        "INSERT INTO users (id, login, display_name) VALUES (%s, %s, %s)",
        (identifier, login, login),
    )
    return identifier


def _project(env: Mapping[str, str], owner: str, slug: str = "alpha") -> str:
    identifier = make_id("project")
    _run(
        env,
        "INSERT INTO projects (id, owner_id, slug, name) VALUES (%s, %s, %s, %s)",
        (identifier, owner, slug, slug),
    )
    return identifier


_REPO = (
    "INSERT INTO repo_bindings (id, owner_id, project_id, slug, clone_url,"
    " default_branch, position) VALUES (%s, %s, %s, %s, %s, 'main', %s)"
)


def _repo(
    env: Mapping[str, str],
    owner: str,
    project: str,
    slug: str,
    url: str,
    position: int,
) -> str:
    identifier = make_id("repo")
    _run(env, _REPO, (identifier, owner, project, slug, url, position))
    return identifier


_IDENTITY = (
    "INSERT INTO user_identities (id, owner_id, user_id, surface, external_id, tailnet)"
    " VALUES (%s, %s, %s, %s, %s, %s)"
)


def _identity_sql(
    owner: str, user: str, surface: str, external_id: str, tailnet: str | None
) -> tuple[str, tuple[object, ...]]:
    return _IDENTITY, (make_id("ident"), owner, user, surface, external_id, tailnet)


# --- Enums ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("enum", "values"),
    [
        (
            enums.UserIdentitySurface,
            {"tailscale", "cli", "acp", "slack", "break_glass"},
        ),
        (enums.ProjectState, {"active", "archived"}),
        (enums.WorkflowProfile, {"oneshot", "outline", "full", "freeform"}),
        (enums.ProjectRole, {"admin", "member", "observer"}),
        (enums.PlatformRole, {"admin", "operator", "viewer"}),
    ],
)
def test_each_enum_has_exactly_the_listed_values(enum: Any, values: set[str]) -> None:
    assert {str(member.value) for member in enum} == values


def test_enum_columns_match_their_check_constraints(migrated_db: DbEnv) -> None:
    for table, column, enum in (
        ("user_identities", "surface", enums.UserIdentitySurface),
        ("projects", "state", enums.ProjectState),
        ("projects", "default_workflow_profile", enums.WorkflowProfile),
        ("project_members", "role", enums.ProjectRole),
        ("users", "platform_role", enums.PlatformRole),
    ):
        assert_enum_matches_check(migrated_db.owner, table, column, enum)


# --- Model structure -------------------------------------------------------------


def test_the_models_register_the_identity_tables() -> None:
    assert set(TABLES) <= set(Base.metadata.tables)


@pytest.mark.parametrize("model", [User, UserIdentity, Project, RepoBinding])
def test_every_table_with_an_id_has_its_registry_prefix_check(model: type) -> None:
    table = _table(model)
    assert table.name in ids.TABLE_ENTITY
    assert_id_format(table)


def test_project_members_is_an_id_less_join_table() -> None:
    table = _table(ProjectMember)
    assert "id" not in table.c
    assert [column.name for column in table.primary_key.columns] == [
        "project_id",
        "user_id",
    ]


def test_owner_scoping_and_composite_foreign_keys() -> None:
    assert "owner_id" not in _table(User).c
    for model in (UserIdentity, Project, ProjectMember, RepoBinding):
        assert_owner_scoped(_table(model))
    for model in (ProjectMember, RepoBinding):
        assert_owner_project_fk(_table(model))
    for model in (UserIdentity, Project, RepoBinding):
        assert_unique(_table(model), ("owner_id", "id"))
    assert_unique(_table(RepoBinding), ("project_id", "id"))
    assert_unique(_table(Project), ("owner_id", "slug"))
    assert_unique(_table(RepoBinding), ("project_id", "slug"))
    assert_composite_fk(
        _table(UserIdentity), ("user_id",), "users", ("id",), ondelete="RESTRICT"
    )
    assert_composite_fk(
        _table(ProjectMember), ("user_id",), "users", ("id",), ondelete="RESTRICT"
    )


def test_slug_and_login_columns_carry_the_registry_built_rule() -> None:
    for model, column in ((User, "login"), (Project, "slug"), (RepoBinding, "slug")):
        table = _table(model)
        rule = next(
            constraint
            for constraint in table.constraints
            if isinstance(constraint, CheckConstraint)
            and constraint.name == f"ck_{table.name}_{column}_not_an_id"
        )
        assert str(rule.sqltext) == ids.not_an_id_sql(column)


def test_no_column_can_hold_a_secret() -> None:
    assert_no_secret_columns(Base.metadata)
    assert "auto_advance_implement_to_publish" not in _table(Project).c


def test_the_pipeline_column_is_jsonb_with_a_server_default() -> None:
    column = _table(Project).c.validation_pipeline
    assert column.nullable is False
    assert "[]" in str(cast(Any, column.server_default).arg)


# --- users -----------------------------------------------------------------------


def test_user_defaults(migrated_db: DbEnv) -> None:
    identifier = _user(migrated_db.owner)
    row = scalar(
        migrated_db.owner,
        "SELECT (platform_role, is_active, is_break_glass, version, origin)::text "
        f"FROM users WHERE id = '{identifier}'",
    )
    assert row == "(viewer,t,f,1,native)"


def test_login_must_be_lowercase(migrated_db: DbEnv) -> None:
    assert_check_rejects(
        migrated_db.owner,
        "INSERT INTO users (id, login, display_name) VALUES (%s, %s, 'x')",
        (make_id("user"), "Alice@x"),
        "ck_users_login_lowercase",
    )


@pytest.mark.parametrize("prefix", ["user", "gh", "project", "cred"])
def test_an_id_shaped_login_is_rejected(migrated_db: DbEnv, prefix: str) -> None:
    assert_check_rejects(
        migrated_db.owner,
        "INSERT INTO users (id, login, display_name) VALUES (%s, %s, 'x')",
        (make_id("user"), f"{prefix}-{_BODY}"),
        "ck_users_login_not_an_id",
    )
    assert is_not_an_id(f"{prefix}-{_BODY}") is False
    with pytest.raises(RowValidationError) as caught:
        validate_row(User, {"login": f"{prefix}-{_BODY}"})
    assert caught.value.column == "login"


@pytest.mark.parametrize(
    "login",
    [
        "user-abc",
        f"user-{_BODY}x",
        f"user-{_BODY[:23]}",
        f"nope-{_BODY}",
        f"user-1{'a' * 23}",
        "alice@example.com",
    ],
)
def test_logins_that_only_resemble_ids_are_accepted(
    migrated_db: DbEnv, login: str
) -> None:
    _user(migrated_db.owner, login)
    assert validate_row(User, {"login": login}) == {"login": login}


def test_platform_role_is_constrained(migrated_db: DbEnv) -> None:
    assert_check_rejects(
        migrated_db.owner,
        "INSERT INTO users (id, login, display_name, platform_role)"
        " VALUES (%s, 'root', 'x', 'root')",
        (make_id("user"),),
        "ck_users_platform_role_values",
    )
    for role in ("admin", "operator", "viewer"):
        _run(
            migrated_db.owner,
            "INSERT INTO users (id, login, display_name, platform_role)"
            " VALUES (%s, %s, 'x', %s)",
            (make_id("user"), f"u-{role}", role),
        )


def test_login_is_unique(migrated_db: DbEnv) -> None:
    _user(migrated_db.owner, "dup")
    error = error_of_sql(
        migrated_db.owner,
        "INSERT INTO users (id, login, display_name) VALUES (%s, 'dup', 'x')",
        (make_id("user"),),
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)


# --- user_identities --------------------------------------------------------------


def test_a_tailscale_identity_needs_a_tailnet(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner)
    statement, params = _identity_sql(owner, owner, "tailscale", "a@x", None)
    assert_check_rejects(
        migrated_db.owner, statement, params, "ck_user_identities_tailnet_iff_tailscale"
    )
    statement, params = _identity_sql(owner, owner, "slack", "U1", "ex.ts.net")
    assert_check_rejects(
        migrated_db.owner, statement, params, "ck_user_identities_tailnet_iff_tailscale"
    )


def test_one_external_identity_per_surface_and_tailnet(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner)
    first = _identity_sql(owner, owner, "tailscale", "a@x", "one.ts.net")
    _run(migrated_db.owner, *first)
    # The same external id on another tailnet is another identity.
    _run(
        migrated_db.owner,
        *_identity_sql(owner, owner, "tailscale", "a@x", "two.ts.net"),
    )
    duplicate = error_of_sql(
        migrated_db.owner,
        *_identity_sql(owner, owner, "tailscale", "a@x", "one.ts.net"),
    )
    assert isinstance(duplicate, psycopg.errors.UniqueViolation)


def test_two_slack_identities_with_one_external_id_are_rejected(
    migrated_db: DbEnv,
) -> None:
    owner = _user(migrated_db.owner)
    _run(migrated_db.owner, *_identity_sql(owner, owner, "slack", "U1", None))
    duplicate = error_of_sql(
        migrated_db.owner, *_identity_sql(owner, owner, "slack", "U1", None)
    )
    assert isinstance(duplicate, psycopg.errors.UniqueViolation)


@pytest.mark.parametrize(
    "tailnet",
    ["", "ex.ts.net.", " ex.ts.net", "Ex.ts.net", "a b", "a\u00a0b", "\u00c9x.ts.net"],
)
def test_a_tailnet_must_be_in_normal_form(migrated_db: DbEnv, tailnet: str) -> None:
    owner = _user(migrated_db.owner)
    statement, params = _identity_sql(owner, owner, "tailscale", "a@x", tailnet)
    assert_check_rejects(
        migrated_db.owner, statement, params, "ck_user_identities_tailnet_normal_form"
    )


def test_login_based_surfaces_are_lowercase(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner)
    for surface, tailnet in (("tailscale", "ex.ts.net"), ("cli", None)):
        for external_id in ("Alice@x", "\u00c9ve@x", "\u00c9"):
            statement, params = _identity_sql(
                owner, owner, surface, external_id, tailnet
            )
            assert_check_rejects(
                migrated_db.owner,
                statement,
                params,
                "ck_user_identities_external_id_normalized",
            )
    # Other surfaces keep the external id as the surface wrote it.
    _run(migrated_db.owner, *_identity_sql(owner, owner, "slack", "U0ABC", None))


@pytest.mark.parametrize(
    "external_id", ["", " a", "a ", "a\n", "\ta", "\u00a0a", "a\u3000", "\x85"]
)
def test_an_external_id_has_no_surrounding_whitespace(
    migrated_db: DbEnv, external_id: str
) -> None:
    owner = _user(migrated_db.owner)
    statement, params = _identity_sql(owner, owner, "slack", external_id, None)
    assert_check_rejects(
        migrated_db.owner, statement, params, "ck_user_identities_external_id_trimmed"
    )


def test_an_identity_with_an_unknown_surface_is_rejected(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner)
    statement, params = _identity_sql(owner, owner, "fax", "x", None)
    assert_check_rejects(
        migrated_db.owner, statement, params, "ck_user_identities_surface_values"
    )


# --- projects ---------------------------------------------------------------------


def test_project_defaults(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner)
    identifier = _project(migrated_db.owner, owner)
    row = scalar(
        migrated_db.owner,
        "SELECT (state, default_workflow_profile, validation_pipeline,"
        " auto_advance_questions_to_research, auto_advance_research_to_design,"
        " auto_advance_design_to_outline, auto_advance_outline_to_implement)::text"
        f" FROM projects WHERE id = '{identifier}'",
    )
    assert row == "(active,full,[],t,t,f,f)"


def test_archived_state_and_archived_at_agree(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner)
    for state, archived_at in (("archived", None), ("active", "now()")):
        assert_check_rejects(
            migrated_db.owner,
            "INSERT INTO projects (id, owner_id, slug, name, state, archived_at)"
            f" VALUES (%s, %s, 'p', 'p', %s, {archived_at or 'NULL'})",
            (make_id("project"), owner, state),
            "ck_projects_archived_at_matches_state",
        )
    _run(
        migrated_db.owner,
        "INSERT INTO projects (id, owner_id, slug, name, state, archived_at)"
        " VALUES (%s, %s, 'p', 'p', 'archived', now())",
        (make_id("project"), owner),
    )


@pytest.mark.parametrize("column", ["state", "default_workflow_profile"])
def test_project_enums_are_constrained(migrated_db: DbEnv, column: str) -> None:
    owner = _user(migrated_db.owner)
    assert_check_rejects(
        migrated_db.owner,
        f"INSERT INTO projects (id, owner_id, slug, name, {column}) VALUES (%s, %s, 'p', 'p', 'nope')",
        (make_id("project"), owner),
        f"ck_projects_{column}_values",
    )


def test_the_pipeline_must_be_a_json_array(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner)
    assert_check_rejects(
        migrated_db.owner,
        "INSERT INTO projects (id, owner_id, slug, name, validation_pipeline)"
        " VALUES (%s, %s, 'p', 'p', '{}'::jsonb)",
        (make_id("project"), owner),
        "ck_projects_validation_pipeline_is_array",
    )


def test_project_slugs_are_unique_per_owner_and_never_id_shaped(
    migrated_db: DbEnv,
) -> None:
    one, two = _user(migrated_db.owner, "one"), _user(migrated_db.owner, "two")
    _project(migrated_db.owner, one, "shared")
    _project(migrated_db.owner, two, "shared")
    duplicate = error_of_sql(
        migrated_db.owner,
        "INSERT INTO projects (id, owner_id, slug, name) VALUES (%s, %s, 'shared', 'x')",
        (make_id("project"), one),
    )
    assert isinstance(duplicate, psycopg.errors.UniqueViolation)
    for slug, constraint in (
        (f"project-{_BODY}", "ck_projects_slug_not_an_id"),
        (f"gh-{_BODY}", "ck_projects_slug_not_an_id"),
        ("Upper", "ck_projects_slug_format"),
        ("-lead", "ck_projects_slug_format"),
        ("a" * 64, "ck_projects_slug_format"),
    ):
        assert_check_rejects(
            migrated_db.owner,
            "INSERT INTO projects (id, owner_id, slug, name) VALUES (%s, %s, %s, 'x')",
            (make_id("project"), one, slug),
            constraint,
        )
    _project(migrated_db.owner, one, "project-abc")


def test_a_row_owned_by_another_tenant_is_rejected(migrated_db: DbEnv) -> None:
    one, two = _user(migrated_db.owner, "one"), _user(migrated_db.owner, "two")
    project = _project(migrated_db.owner, one)
    member = error_of_sql(
        migrated_db.owner,
        "INSERT INTO project_members (project_id, user_id, owner_id, role)"
        " VALUES (%s, %s, %s, 'member')",
        (project, two, two),
    )
    assert isinstance(member, psycopg.errors.ForeignKeyViolation)
    assert (
        member.diag.constraint_name == "fk_project_members_owner_id_project_id_projects"
    )
    repo = error_of_sql(
        migrated_db.owner,
        _REPO,
        (make_id("repo"), two, project, "r", "https://h/o/r", 0),
    )
    assert isinstance(repo, psycopg.errors.ForeignKeyViolation)
    assert repo.diag.constraint_name == "fk_repo_bindings_owner_id_project_id_projects"
    # The owner's own rows are accepted.
    _run(
        migrated_db.owner,
        "INSERT INTO project_members (project_id, user_id, owner_id, role)"
        " VALUES (%s, %s, %s, 'member')",
        (project, two, one),
    )
    _repo(migrated_db.owner, one, project, "r", "https://h/o/r", 0)


def test_project_members_roles_and_uniqueness(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner)
    project = _project(migrated_db.owner, owner)
    assert_check_rejects(
        migrated_db.owner,
        "INSERT INTO project_members (project_id, user_id, owner_id, role)"
        " VALUES (%s, %s, %s, 'root')",
        (project, owner, owner),
        "ck_project_members_role_values",
    )
    insert_member = (
        "INSERT INTO project_members (project_id, user_id, owner_id, role)"
        " VALUES (%s, %s, %s, 'admin')"
    )
    _run(migrated_db.owner, insert_member, (project, owner, owner))
    duplicate = error_of_sql(migrated_db.owner, insert_member, (project, owner, owner))
    assert isinstance(duplicate, psycopg.errors.UniqueViolation)


def test_deletes_are_restricted(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner)
    project = _project(migrated_db.owner, owner)
    _repo(migrated_db.owner, owner, project, "r", "https://h/o/r", 0)
    for statement, params in (
        ("DELETE FROM projects WHERE id = %s", (project,)),
        ("DELETE FROM users WHERE id = %s", (owner,)),
    ):
        error = error_of_sql(migrated_db.owner, statement, params)
        assert isinstance(error, psycopg.errors.RestrictViolation)


# --- repo_bindings ----------------------------------------------------------------

_ACCEPTED_URLS = [
    "https://github.com/o/r.git",
    "https://h:8443/o/r",
    "ssh://git@github.com/o/r.git",
    "ssh://git@h:22/o/r",
    "ssh://h:22/o@x",
    "ssh://git@h/o@x",
]
_REJECTED_URLS = [
    "file:///etc",
    "git://h/o/r",
    "http://h/o/r",
    "HTTPS://h/o/r",
    " https://h/o/r",
    "https://" + "token@github.com/o/r",
    "https://" + "u:p@h/o",
    "ssh://" + "git:pw@h/o",
    "https://h/o/r?" + "a=b",
    "https://h/o/r#frag",
    "https://h/o/\\r",
    "https://h/o/r name",
    "https://h/o/r\tx",
    "https://h/o/r\x01",
    "https://h/o/r\n",
    "https://h/o/r\x7f",
    "https://h/o/r\x85",
    "https://h/o/r\u00a0x",
    "https://h/o/r\u3000",
]


def _accepts_clone_url(
    env: Mapping[str, str], project: str, owner: str, n: int, url: str
) -> bool:
    try:
        _repo(env, owner, project, f"r{n}", url, n)
    except psycopg.errors.CheckViolation:
        return False
    return True


def test_clone_url_matrix_and_python_parity(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner)
    project = _project(migrated_db.owner, owner)
    for number, url in enumerate(_ACCEPTED_URLS + _REJECTED_URLS):
        expected = url in _ACCEPTED_URLS
        assert (
            _accepts_clone_url(migrated_db.owner, project, owner, number, url)
            is expected
        ), repr(url)
        assert clone_url_is_valid(url) is expected, repr(url)


def test_clone_url_python_predicate_refuses_nul() -> None:
    assert clone_url_is_valid("https://h/o/r\x00") is False


def test_a_query_string_token_is_rejected_by_the_database(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner)
    project = _project(migrated_db.owner, owner)
    assert_check_rejects(
        migrated_db.owner,
        _REPO,
        (make_id("repo"), owner, project, "r", "https://h/o/r?" + "access=1", 0),
        "ck_repo_bindings_clone_url_no_query_or_control",
    )


def test_credentials_in_the_userinfo_are_rejected(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner)
    project = _project(migrated_db.owner, owner)
    for number, url in enumerate(
        ("https://" + "token@github.com/o/r", "ssh://" + "git:pw@h/o")
    ):
        assert_check_rejects(
            migrated_db.owner,
            _REPO,
            (make_id("repo"), owner, project, f"r{number}", url, number),
            "ck_repo_bindings_clone_url_no_credentials",
        )
    assert_check_rejects(
        migrated_db.owner,
        _REPO,
        (make_id("repo"), owner, project, "r9", "file:///etc", 9),
        "ck_repo_bindings_clone_url_scheme",
    )


def test_repo_positions_are_unique_per_project_but_reorderable(
    migrated_db: DbEnv,
) -> None:
    owner = _user(migrated_db.owner)
    project = _project(migrated_db.owner, owner)
    other = _project(migrated_db.owner, owner, "beta")
    _repo(migrated_db.owner, owner, project, "a", "https://h/o/a", 0)
    _repo(migrated_db.owner, owner, project, "b", "https://h/o/b", 1)
    _repo(migrated_db.owner, owner, other, "a", "https://h/o/a", 0)

    # The constraint is deferred: the clash shows at commit, not at the statement.
    with connect(migrated_db.owner, autocommit=False) as connection:
        run_sql(
            connection,
            _REPO,
            (make_id("repo"), owner, project, "c", "https://h/o/c", 0),
        )
        with pytest.raises(psycopg.errors.UniqueViolation):
            connection.commit()
    with connect(migrated_db.owner, autocommit=False) as connection:
        run_sql(connection, "SET CONSTRAINTS ALL IMMEDIATE")
        with pytest.raises(psycopg.errors.UniqueViolation):
            run_sql(
                connection,
                _REPO,
                (make_id("repo"), owner, project, "c", "https://h/o/c", 1),
            )
    # Swapping two positions inside one transaction is allowed.
    with connect(migrated_db.owner, autocommit=False) as connection:
        run_sql(
            connection,
            "UPDATE repo_bindings SET position = 1 - position WHERE project_id = %s",
            (project,),
        )
        connection.commit()
    assert (
        scalar(
            migrated_db.owner,
            f"SELECT position FROM repo_bindings WHERE project_id = '{project}' AND slug = 'a'",
        )
        == 1
    )


def test_repo_slugs_are_unique_per_project_and_never_id_shaped(
    migrated_db: DbEnv,
) -> None:
    owner = _user(migrated_db.owner)
    project = _project(migrated_db.owner, owner)
    _repo(migrated_db.owner, owner, project, "a", "https://h/o/a", 0)
    duplicate = error_of_sql(
        migrated_db.owner,
        _REPO,
        (make_id("repo"), owner, project, "a", "https://h/o/a", 1),
    )
    assert isinstance(duplicate, psycopg.errors.UniqueViolation)
    assert_check_rejects(
        migrated_db.owner,
        _REPO,
        (make_id("repo"), owner, project, f"repo-{_BODY}", "https://h/o/a", 2),
        "ck_repo_bindings_slug_not_an_id",
    )


# --- Text rules agree with the database --------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "alice",
        "Alice",
        f"user-{_BODY}",
        f"ws-{_BODY}",
        f"jira-{_BODY}",
        f"user-{_BODY}0",
        f"user-{_DIGEST_BODY}",
        f"user-1{'a' * 23}",
        "user-",
        "a",
        "a b",
        "",
        " ",
        " alice",
        "alice ",
        "\talice",
        "alice\n",
        "two/parts",
        "/",
        "/alice",
        "alice/",
        "\u00e9ve",
        "\u00c9ve",
        "\u00c9",
        "\u0130",
        "\u212a",
        "\u03a3",
        "\u03c3",
    ],
)
def test_the_login_rule_gives_the_database_verdict(
    migrated_db: DbEnv, value: str
) -> None:
    accepted = _accepts(
        migrated_db.owner,
        "INSERT INTO users (id, login, display_name) VALUES (%s, %s, 'x')",
        (make_id("user"), value),
    )
    try:
        validate_row(User, {"login": value})
    except RowValidationError:
        python_accepts = False
    else:
        python_accepts = True
    try:
        BundleUser(
            login=value,
            display_name="x",
            is_active=True,
            is_break_glass=False,
            platform_role="viewer",
            created_at=_STAMP,
            updated_at=_STAMP,
            version=1,
        )
    except ValidationError:
        bundle_accepts = False
    else:
        bundle_accepts = True
    assert accepted == python_accepts == bundle_accepts, repr(value)


def _every_character() -> Iterator[str]:
    """Every character but NUL, which PostgreSQL cannot store, and the surrogates."""
    return (chr(code) for code in range(1, 0x110000) if not 0xD800 <= code <= 0xDFFF)


def _is_lowercase(value: str) -> bool:
    return value == value.lower()


def _is_trimmed(value: str) -> bool:
    return value == value.strip()


def _is_tailnet_text(value: str) -> bool:
    return _is_lowercase(value) and not any(c.isspace() for c in value)


@pytest.mark.parametrize(
    ("table", "constraint", "column", "text", "python"),
    [
        ("users", "login_format", "login", "{}x", is_login),
        ("users", "login_lowercase", "login", "{}", _is_lowercase),
        (
            "user_identities",
            "external_id_trimmed",
            "external_id",
            "x{}",
            _is_trimmed,
        ),
        (
            "user_identities",
            "external_id_normalized",
            "external_id",
            "{}",
            _is_lowercase,
        ),
        (
            "user_identities",
            "tailnet_normal_form",
            "tailnet",
            "a{}b",
            _is_tailnet_text,
        ),
        (
            "repo_bindings",
            "clone_url_no_query_or_control",
            "clone_url",
            "https://h/{}",
            clone_url_is_valid,
        ),
    ],
)
def test_the_database_and_python_agree_on_every_character(
    migrated_db: DbEnv,
    table: str,
    constraint: str,
    column: str,
    text: str,
    python: Callable[[str], bool],
) -> None:
    """A value that only the database accepts is exported but cannot be imported.

    The predicate is read from the migrated database, whose locale is ``C``.
    """
    values = [text.format(character) for character in _every_character()]
    with connect(migrated_db.owner) as connection:
        predicate = run_sql(
            connection,
            "SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint WHERE conname = %s",
            (f"ck_{table}_{constraint}",),
        ).fetchone()
        assert predicate is not None
        rows = run_sql(
            connection,
            f"SELECT {column}, {predicate[0]}"
            f" FROM unnest(%s::text[]) AS t({column}), (SELECT 'cli' AS surface) AS s",
            (values,),
        ).fetchall()
    assert len(rows) == len(values)
    assert [value for value, accepted in rows if accepted is not python(value)] == []


@pytest.mark.parametrize(
    "login", ["", " ", " alice", "alice ", "alice\n", "two/parts", "/", "\u00a0alice"]
)
def test_a_login_is_not_blank_padded_or_split_by_a_slash(
    migrated_db: DbEnv, login: str
) -> None:
    """``<owner login>/<slug>`` names a project, so a login holds no slash."""
    assert_check_rejects(
        migrated_db.owner,
        "INSERT INTO users (id, login, display_name) VALUES (%s, %s, 'x')",
        (make_id("user"), login),
        "ck_users_login_format",
    )
    with pytest.raises(RowValidationError) as caught:
        validate_row(User, {"login": login})
    assert caught.value.column == "login"


@pytest.mark.parametrize(
    "value",
    [
        "alpha",
        "a",
        "a-b",
        "-a",
        "A",
        "a_b",
        f"project-{_BODY}",
        f"project-{_BODY}0",
        "a" * 63,
        "a" * 64,
    ],
)
def test_the_slug_rule_gives_the_database_verdict(
    migrated_db: DbEnv, value: str
) -> None:
    owner = _user(migrated_db.owner)
    accepted = _accepts(
        migrated_db.owner,
        "INSERT INTO projects (id, owner_id, slug, name) VALUES (%s, %s, %s, 'x')",
        (make_id("project"), owner, value),
    )
    try:
        validate_row(Project, {"slug": value})
    except RowValidationError:
        python_accepts = False
    else:
        python_accepts = True
    assert accepted == python_accepts, repr(value)


def _accepts(
    env: Mapping[str, str], statement: str, params: tuple[object, ...]
) -> bool:
    try:
        _run(env, statement, params)
    except psycopg.errors.CheckViolation:
        return False
    return True


# --- ORM writes ---------------------------------------------------------------------


def _session_user(session: Session, login: str = "orm") -> User:
    user = User(login=login, display_name=login)
    session.add(user)
    session.flush()
    return user


def test_an_orm_write_validates_and_stores_the_pipeline(migrated_db: DbEnv) -> None:
    engine = create_sync(migrated_db.owner)
    try:
        with Session(engine) as session:
            user = _session_user(session)
            project = Project(
                owner_id=user.id,
                slug="orm",
                name="ORM",
                validation_pipeline=[{"command": "make test"}],
            )
            session.add(project)
            session.commit()
            session.refresh(project)
            assert project.validation_pipeline == [{"command": "make test"}]
            assert project.version == 1
            assert project.id.startswith("project-")
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "pipeline",
    [
        [{"command": "make", "api_key": "x"}],
        [{"command": "make", "shell": "sh"}],
        [{"cmd": "make"}],
        {"command": "make"},
    ],
)
def test_an_orm_write_of_an_invalid_pipeline_is_refused(
    migrated_db: DbEnv, pipeline: Any
) -> None:
    engine = create_sync(migrated_db.owner)
    try:
        with Session(engine) as session:
            user = _session_user(session)
            session.add(
                Project(
                    owner_id=user.id,
                    slug="orm",
                    name="ORM",
                    validation_pipeline=pipeline,
                )
            )
            with pytest.raises(RowValidationError) as caught:
                session.flush()
            assert caught.value.column == "validation_pipeline"
    finally:
        engine.dispose()


@pytest.mark.parametrize("model", [Project, RepoBinding])
def test_the_write_path_refuses_a_malformed_slug(model: type) -> None:
    for slug in ("Bad", "-a", "a_b", f"repo-{_BODY}", "a" * 64):
        with pytest.raises(RowValidationError) as caught:
            validate_row(model, {"slug": slug})
        assert caught.value.column == "slug"
    assert validate_row(model, {"slug": "fine"}) == {"slug": "fine"}


def test_an_orm_write_of_an_id_shaped_slug_or_login_is_refused(
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(migrated_db.owner)
    try:
        with Session(engine) as session:
            with pytest.raises(RowValidationError) as caught:
                session.add(User(login=f"user-{_BODY}", display_name="x"))
                session.flush()
            assert caught.value.column == "login"
        with Session(engine) as session:
            user = _session_user(session)
            session.add(Project(owner_id=user.id, slug=f"project-{_BODY}", name="x"))
            with pytest.raises(RowValidationError) as caught:
                session.flush()
            assert caught.value.column == "slug"
    finally:
        engine.dispose()


def test_a_userinfo_clone_url_never_reaches_the_database(migrated_db: DbEnv) -> None:
    sentinel = "SENTINEL"
    hostile = "https://" + sentinel + "@github.com/o/r"
    engine = create_sync(migrated_db.owner)
    seen: list[str] = []
    try:
        with Session(engine) as session:
            user = _session_user(session)
            project = Project(owner_id=user.id, slug="orm", name="ORM")
            session.add(project)
            session.commit()
            owner_id, project_id = user.id, project.id

        @event.listens_for(engine, "before_cursor_execute")
        def _spy(
            _conn: Any,
            _cursor: Any,
            statement: str,
            parameters: Any,
            _context: Any,
            _many: bool,
        ) -> None:
            seen.append(f"{statement} {parameters!r}")

        with Session(engine) as session:
            session.add(
                RepoBinding(
                    owner_id=owner_id,
                    project_id=project_id,
                    slug="r",
                    clone_url=hostile,
                    default_branch="main",
                    position=0,
                )
            )
            with pytest.raises(RowValidationError) as caught:
                session.flush()
        error = caught.value
        assert error.column == "clone_url"
        for rendered in (str(error), repr(error), repr(error.args)):
            assert sentinel not in rendered
        assert error.__cause__ is None
        assert error.__context__ is None
        assert not any(sentinel in entry for entry in seen)
        assert not any("repo_bindings" in entry for entry in seen)
    finally:
        engine.dispose()


def test_an_explicit_none_in_a_not_null_json_column(migrated_db: DbEnv) -> None:
    """An ORM insert treats ``None`` as omitted; Core inserts and ORM updates fail."""
    engine = create_sync(migrated_db.owner)
    try:
        with Session(engine) as session:
            user = _session_user(session)
            project = Project(
                owner_id=user.id, slug="orm", name="ORM", validation_pipeline=None
            )
            session.add(project)
            session.commit()
            session.refresh(project)
            assert project.validation_pipeline == []
            owner_id = user.id
            project.validation_pipeline = None  # pyrefly: ignore[bad-argument-type]
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()
        core = insert(_table(Project)).values(
            id=make_id("project"),
            owner_id=owner_id,
            slug="core",
            name="core",
            validation_pipeline=None,
        )
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(core)
    finally:
        engine.dispose()


# --- schema_asserts self-test ---------------------------------------------------------


def test_the_check_helpers_pass_and_fail_correctly(fresh_db: DbEnv) -> None:
    _run(
        fresh_db.owner,
        "CREATE TABLE public.gadgets (id int PRIMARY KEY, kind text,"
        " CONSTRAINT ck_gadgets_kind_values CHECK (kind IN ('a', 'b')))",
    )
    assert_check_rejects(
        fresh_db.owner,
        "INSERT INTO public.gadgets VALUES (1, 'c')",
        (),
        "ck_gadgets_kind_values",
    )
    with pytest.raises(AssertionError, match="accepted"):
        assert_check_rejects(
            fresh_db.owner,
            "INSERT INTO public.gadgets VALUES (2, 'a')",
            (),
            "ck_gadgets_kind_values",
        )
    with pytest.raises(AssertionError, match="expected other"):
        assert_check_rejects(
            fresh_db.owner,
            "INSERT INTO public.gadgets VALUES (3, 'c')",
            (),
            "other",
        )

    class Kind(StrEnum):
        A = "a"
        B = "b"

    assert_enum_matches_check(fresh_db.owner, "gadgets", "kind", Kind)

    class Wrong(StrEnum):
        A = "a"

    with pytest.raises(AssertionError, match="CHECK"):
        assert_enum_matches_check(fresh_db.owner, "gadgets", "kind", Wrong)
    with pytest.raises(AssertionError, match="no enum CHECK"):
        assert_enum_matches_check(fresh_db.owner, "gadgets", "id", Kind)

    with connect(fresh_db.owner) as connection:
        run_sql(
            connection,
            "ALTER TABLE public.gadgets ADD CONSTRAINT ck_gadgets_cross "
            "CHECK (id = 1 OR kind IN ('a', 'b'))",
        )
    assert_enum_matches_check(fresh_db.owner, "gadgets", "kind", Kind)

    with connect(fresh_db.owner) as connection:
        run_sql(
            connection,
            "ALTER TABLE public.gadgets ADD CONSTRAINT ck_gadgets_kind_dup "
            "CHECK (kind IN ('a', 'b'))",
        )
    with pytest.raises(AssertionError, match="two value lists"):
        assert_enum_matches_check(fresh_db.owner, "gadgets", "kind", Kind)


def test_the_structure_helpers_fail_on_a_table_that_breaks_the_rule() -> None:
    metadata = MetaData()
    Table("users", metadata, Column("id", Text, primary_key=True))
    loose = Table(
        "loose",
        metadata,
        Column("id", Text, primary_key=True),
        Column("owner_id", Text),
    )
    with pytest.raises(AssertionError, match="nullable"):
        assert_owner_scoped(loose)
    with pytest.raises(AssertionError, match="no foreign key"):
        assert_owner_project_fk(loose)
    with pytest.raises(AssertionError, match="UNIQUE"):
        assert_unique(loose, ("owner_id", "id"))
    with pytest.raises(ValueError, match="no id prefix"):
        assert_id_format(loose)


def test_assert_no_secret_columns_flags_names_that_could_hold_a_secret() -> None:
    bad = MetaData()
    Table(
        "bad",
        bad,
        Column("id", Integer, primary_key=True),
        Column("secret", Text),
        Column("password", Text),
        Column("github_token", Text),
        Column("db_credentials", Text),
        Column("value", Text),
    )
    assert secret_column_names(bad) == [
        "bad.db_credentials",
        "bad.github_token",
        "bad.password",
        "bad.secret",
        "bad.value",
    ]
    with pytest.raises(AssertionError):
        assert_no_secret_columns(bad)
    good = MetaData()
    Table(
        "good",
        good,
        Column("id", Integer, primary_key=True),
        Column("secret_name", Text),
        Column("node_key", Text),
        Column("credential_id", Text),
        Column("name_len", Integer, Computed("1", persisted=True)),
    )
    assert_no_secret_columns(good)


def test_the_append_only_and_immutable_helpers(migrated_db: DbEnv) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        connection.execute(
            text("CREATE TABLE public.ledger (id int primary key, note text)")
        )
        connection.execute(text("INSERT INTO public.ledger VALUES (1, 'first')"))
        helpers.make_append_only(ConnectionOp(connection), "ledger")
        connection.execute(
            text("CREATE TABLE public.stamped (id int primary key, owner_ref text)")
        )
        connection.execute(text("INSERT INTO public.stamped VALUES (1, 'x')"))
        helpers.make_immutable_columns(
            ConnectionOp(connection), "stamped", ["owner_ref"]
        )
    engine.dispose()
    assert_append_only(migrated_db.owner, migrated_db.app, "ledger", "note")
    assert_immutable(migrated_db.owner, "stamped", "owner_ref", "id", 1, "y")
    with pytest.raises(AssertionError):
        assert_immutable(migrated_db.owner, "stamped", "id", "id", 1, 2)


# --- migrated_db isolation ---------------------------------------------------------------


@pytest.mark.parametrize("attempt", [1, 2])
def test_each_test_gets_its_own_migrated_database(
    migrated_db: DbEnv, attempt: int
) -> None:
    assert attempt in (1, 2)
    _run(migrated_db.owner, "CREATE TABLE public.throwaway (id int)")
    assert scalar(migrated_db.owner, "SELECT count(*) FROM public.throwaway") == 0


def test_the_migrated_database_is_at_head(migrated_db: DbEnv) -> None:
    assert scalar(migrated_db.owner, "SELECT version_num FROM alembic_version") == (
        packaged_head()
    )
