"""``--project``: the rows a project's bundle carries, and nothing of another project."""

import copy
import dataclasses
from pathlib import Path
from typing import Any

import pytest
import yaml
from _import_support import (
    Signer,
    app_engine,
    export_signed,
    owner_engine,
    read_tree,
    rewrite_rows,
)
from _migration_support import DbEnv, scalar
from fixtures.seed_records import RecordsInfo, seed_records
from sqlalchemy import insert
from sqlalchemy.orm import Session

from agent_director_db.base import Base
from agent_director_db.ids import make_id
from agent_director_db.models.bindings import BINDING_ENTITIES, entity_column
from agent_director_db.models.catalogue import Agent, Block
from agent_director_db.models.identity import Project, User, UserIdentity
from agent_director_db.yamlio import ImportRejected
from agent_director_db.yamlio.closure import ProjectRef, RecordSelection
from agent_director_db.yamlio.errors import ExportRefused
from agent_director_db.yamlio.export import export_definitions
from agent_director_db.yamlio.import_ import import_bundle
from agent_director_db.yamlio.manifest import emit_manifest, parse_manifest
from agent_director_db.yamlio.records import export_records
from agent_director_db.yamlio.registry import DEFINITION_KINDS, RECORD_KINDS
from agent_director_db.yamlio.snapshot import Snapshot

ACTOR = "tests@host"
FOREIGN = "text-of-another-owner"


def _load(bundle: Path, name: str) -> list[Any]:
    return yaml.safe_load((bundle / name).read_bytes())


def _slugs(bundle: Path, kind: str, field: str = "slug") -> list[str]:
    return sorted(row[field] for row in _load(bundle, f"{kind}.yaml"))


def _record_rows(bundle: Path, kind: str) -> list[Any]:
    return [
        row
        for path in sorted(bundle.glob(f"{kind}.[0-9][0-9][0-9][0-9].yaml"))
        for row in yaml.safe_load(path.read_bytes())
    ]


def _seed(env: DbEnv) -> RecordsInfo:
    """The records seed, plus bindings: ``beta`` alone binds a block and an agent, both
    projects bind ``reviewer``, and ``alpha`` binds an override of a global agent."""
    info = seed_records(owner_engine(env.owner), 0)
    owner = info.definitions.users["alice"]
    beta = info.definitions.projects["beta"]
    with Session(owner_engine(env.owner), expire_on_commit=False) as session:
        block = Block(
            owner_id=owner,
            slug="beta-only",
            name="Beta only",
            block_kind="deterministic",
            contract={"inputs": {}, "outputs": {}},
            command=["make"],
        )
        agent = Agent(
            owner_id=owner,
            slug="beta-agent",
            name="Beta agent",
            logical_model_id=info.definitions.definitions["code-writer"],
            default_tool_scope={"tools": ["gh-http/read@1"]},
        )
        session.add_all([block, agent])
        session.flush()
        override = session.query(Agent).filter_by(slug="custom-agent").one()
        for project, entity, subject in (
            (beta, "blocks", block.id),
            (beta, "agents", info.definitions.definitions["reviewer"]),
            (beta, "agents", agent.id),
            (info.definitions.projects["alpha"], "agents", override.id),
        ):
            binding = BINDING_ENTITIES[entity]
            values: dict[str, Any] = {
                "owner_id": owner,
                "project_id": project,
                "auto_created": False,
                entity_column(binding.__tablename__): subject,
            }
            session.add(binding(**values))
        session.commit()
    return info


def _export(
    env: DbEnv, signer: Signer, directory: Path, project: str, **options: Any
) -> Path:
    return export_signed(app_engine(env), signer, directory, project=project, **options)


def _apply(env: DbEnv, bundle: Path, signer: Signer, **options: Any) -> Any:
    return import_bundle(
        app_engine(env),
        bundle,
        apply=True,
        allow_role_grants=True,
        actor=ACTOR,
        trusted_keys=signer.trusted,
        **options,
    )


# --- What the closure holds -----------------------------------------------------------


def test_a_project_bundle_holds_the_project_and_what_it_binds(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    _seed(source)
    signer = Signer(tmp_path)
    bundle = _export(source, signer, tmp_path / "alpha", "alpha")
    manifest = parse_manifest((bundle / "manifest.yaml").read_bytes())
    assert manifest.project == "alice/alpha"
    assert manifest.scope == "definitions"
    assert manifest.kinds is None
    assert _slugs(bundle, "projects") == ["alpha"]
    assert _slugs(bundle, "repo_bindings") == ["app", "docs"]
    blocks = _slugs(bundle, "blocks")
    assert "ask" in blocks
    assert "beta-only" not in blocks
    # A tool that the project binds twice comes once, with both of its bindings.
    assert _slugs(bundle, "integrations") == ["gh-http", "local-stdio", "sheets-stdio"]
    assert [
        (row["name"], row["integration"], row["access"])
        for row in _load(bundle, "project_integration_bindings.yaml")
    ] == [
        ("a-tracker", "gh-http", "change"),
        ("gh-http", "gh-http", "read"),
        ("gh-personal", "gh-http", "read"),
        ("local-stdio", "local-stdio", "read"),
        ("sheets-stdio", "sheets-stdio", "read"),
    ]
    # The shared agent comes with its model, and the model with its credential.
    assert "reviewer" in _slugs(bundle, "agents")
    assert "code-writer" in _slugs(bundle, "logical_models")
    assert "model-key" in _slugs(bundle, "credentials")
    # The project's own credential is there; the other project binds none.
    assert any(row["project"] == "alpha" for row in _load(bundle, "credentials.yaml"))
    assert {row["project"] for row in _load(bundle, "project_block_bindings.yaml")} == {
        "alpha"
    }
    # The owner and the members come along; nobody else.
    assert _slugs(bundle, "users", "login") == ["alice", "bob", "carol"]
    for kind in RECORD_KINDS:
        assert not list(bundle.glob(f"{kind.name}.*"))


# It looks like a generated key, which the database holds no CHECK against.
KEY_SLUG = "sk-" + "a1b2c3d4e5f6" * 3


def test_a_project_bundle_follows_nested_workflows_and_overrides(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    _seed(source)
    signer = Signer(tmp_path)
    bundle = _export(source, signer, tmp_path / "alpha", "alpha")
    workflows = _slugs(bundle, "workflows")
    assert {"a-parent", "z-child"} <= set(workflows)
    # The override of a global agent brings its global target.
    assert {"custom-agent", "base-agent"} <= set(_slugs(bundle, "agents"))
    # Without the binding of the override, neither of the two is carried.
    beta = _export(source, signer, tmp_path / "beta", "beta")
    assert _slugs(beta, "agents") == ["beta-agent", "reviewer"]


def test_a_tool_reference_is_neither_followed_nor_resolved(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    _seed(source)
    signer = Signer(tmp_path)
    # `beta-agent` names a tool of `gh-http`, which `beta` does not bind.
    beta = _export(source, signer, tmp_path / "beta", "beta")
    assert "beta-agent" in _slugs(beta, "agents")
    assert _slugs(beta, "integrations") == []
    assert _apply(target, beta, signer).applied is True


@pytest.mark.parametrize(
    ("project", "statement", "kind", "stored", "message"),
    [
        (
            "beta",
            (
                """UPDATE agents SET default_tool_scope = '{"tools": ["read"]}'"""
                " WHERE slug = 'beta-agent'"
            ),
            "agents",
            {"slug": "beta-agent", "default_tool_scope": {"tools": ["read"]}},
            r"agents\[0\]: default_tool_scope\.tools",
        ),
        (
            "alpha",
            f"UPDATE logical_models SET slug = '{KEY_SLUG}' WHERE slug = 'code-writer'",
            "logical_models",
            {"slug": KEY_SLUG},
            r"logical_models\[\d\].*slug",
        ),
        (
            "alpha",
            "UPDATE workflow_edges SET condition = 'free text' WHERE condition <> ''",
            "workflows",
            {
                "slug": "a-parent",
                "edges": [
                    {"from": "nested", "to": "end", "condition": None},
                    {"from": "start", "to": "nested", "condition": "free text"},
                    {"from": "start", "to": "end", "condition": None},
                ],
            },
            r"workflows\[0\]: edges\[1\]\.condition",
        ),
    ],
    ids=[
        "bare tool name",
        "model slug like a key",
        "free text condition",
    ],
)
def test_a_row_stored_under_an_older_rule_is_exported_and_refused_by_the_import(
    pair: Any,
    tmp_path: Path,
    project: str,
    statement: str,
    kind: str,
    stored: dict[str, Any],
    message: str,
) -> None:
    source, target = pair
    _seed(source)
    with owner_engine(source.owner).begin() as connection:
        connection.exec_driver_sql(statement)
    signer = Signer(tmp_path)
    bundle = _export(source, signer, tmp_path / project, project)
    assert any(stored.items() <= row.items() for row in _load(bundle, f"{kind}.yaml"))
    with pytest.raises(ImportRejected, match=message):
        _apply(target, bundle, signer)


def test_the_closure_ends_when_workflows_nest_each_other(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    info = _seed(source)
    owner = info.definitions.users["alice"]
    parent = info.definitions.definitions["a-parent"]
    child = info.definitions.definitions["z-child"]
    with owner_engine(source.owner).begin() as connection:
        connection.execute(
            insert(Base.metadata.tables["workflow_nodes"]),
            [
                {
                    "id": "wnode-" + "q" * 24,
                    "owner_id": owner,
                    "workflow_id": child,
                    "node_key": "back",
                    "node_kind": "workflow",
                    "child_workflow_id": parent,
                }
            ],
        )
    signer = Signer(tmp_path)
    bundle = _export(source, signer, tmp_path / "alpha", "alpha")
    assert {"a-parent", "z-child"} <= set(_slugs(bundle, "workflows"))


def test_a_project_bundle_round_trips_byte_identically(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    _seed(source)
    signer = Signer(tmp_path)
    first = _export(source, signer, tmp_path / "one", "alpha")
    report = _apply(target, first, signer)
    assert report.applied is True
    second = tmp_path / "two"
    export_definitions(app_engine(target), second, project="alice/alpha")
    expected = read_tree(first)
    expected.pop("manifest.yaml.sig")
    assert expected == read_tree(second)
    assert scalar(target.owner, "SELECT count(*) FROM projects") == 1


_TOOL_REGISTRY_KINDS = frozenset(
    {
        "integration_revisions",
        "integration_tools",
        "integration_tool_approvals",
        "integration_activations",
    }
)


def test_a_project_bundle_with_records_holds_only_that_projects_records(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    info = _seed(source)
    signer = Signer(tmp_path)
    bundle = _export(
        source, signer, tmp_path / "alpha", "alice/alpha", include_records=True
    )
    alpha, beta = info.projects["alpha"], info.projects["beta"]
    manifest = parse_manifest((bundle / "manifest.yaml").read_bytes())
    assert manifest.scope == "definitions+records"
    assert manifest.project == "alice/alpha"
    for kind in RECORD_KINDS:
        rows = _record_rows(bundle, kind.name)
        if kind.name in ("audit_events", "outside_actions"):
            # Only the project's own rows: not beta's, not the global one, and not
            # the row the purge wrote for a project that no longer exists.
            assert {row["project_id"] for row in rows} == {alpha.project}
            continue
        if kind.name in _TOOL_REGISTRY_KINDS:
            assert rows, kind.name
            continue
        if kind.name == "decisions":
            assert info.global_decision not in {row["id"] for row in rows}
        assert {row["project"] for row in rows} == {"alpha"}, kind.name
    runs = {row["id"] for row in _record_rows(bundle, "runs")}
    assert runs == set(alpha.runs)
    assert runs.isdisjoint(beta.runs)


def test_a_project_records_bundle_scopes_tool_registry_rows_to_bound_integrations(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    info = _seed(source)
    local_id = info.definitions.definitions["local-stdio"]
    shared_id = info.definitions.definitions["shared-tool"]
    signer = Signer(tmp_path)

    # alpha binds local-stdio (not shared-tool).
    alpha_bundle = _export(
        source, signer, tmp_path / "alpha", "alice/alpha", include_records=True
    )
    revs = _record_rows(alpha_bundle, "integration_revisions")
    acts = _record_rows(alpha_bundle, "integration_activations")
    tools = _record_rows(alpha_bundle, "integration_tools")
    approvals = _record_rows(alpha_bundle, "integration_tool_approvals")
    assert {row["integration_id"] for row in revs} == {local_id}
    assert {row["integration_id"] for row in acts} == {local_id}
    assert shared_id not in {row["integration_id"] for row in revs}
    rev_ids = {row["id"] for row in revs}
    assert {row["integration_revision_id"] for row in tools} <= rev_ids
    tool_ids = {row["id"] for row in tools}
    assert {row["integration_tool_id"] for row in approvals} <= tool_ids
    assert len(revs) == 2
    assert len(acts) == 3
    assert len(tools) == 4
    assert len(approvals) == 8

    # beta binds no integrations, so no tool registry rows travel with it.
    beta_bundle = _export(
        source, signer, tmp_path / "beta", "alice/beta", include_records=True
    )
    for kind in _TOOL_REGISTRY_KINDS:
        assert _record_rows(beta_bundle, kind) == [], kind

    # Applying alpha's bundle restores local-stdio's active tools only.
    assert _apply(target, alpha_bundle, signer).applied is True
    assert (
        scalar(
            target.owner,
            "SELECT count(DISTINCT integration_id) FROM active_integration_tools",
        )
        == 1
    )
    assert (
        scalar(
            target.owner,
            "SELECT DISTINCT integration_slug FROM active_integration_tools",
        )
        == "local-stdio"
    )


@pytest.mark.parametrize("include_records", [False, True])
def test_a_project_bundle_holds_no_platform_role_and_no_linked_account(
    include_records: bool, pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    info = _seed(source)
    signer = Signer(tmp_path)
    whole = export_signed(
        app_engine(source), signer, tmp_path / "whole", include_records=include_records
    )
    bundle = _export(
        source, signer, tmp_path / "alpha", "alpha", include_records=include_records
    )
    # The database holds every platform role and a linked account of each user, and
    # a whole export carries them.
    assert {row["platform_role"] for row in _load(whole, "users.yaml")} == {
        "admin",
        "operator",
        "viewer",
    }
    assert len(_load(whole, "user_identities.yaml")) == 6
    assert _load(bundle, "user_identities.yaml") == []
    stored = {row["login"]: row for row in _load(whole, "users.yaml")}
    for row in _load(bundle, "users.yaml"):
        assert row == {**stored[row["login"]], "platform_role": "viewer"}
    if not include_records:
        return
    before, after = (
        next(
            row
            for row in _record_rows(directory, "audit_events")
            if row["event_type"] == "test.pointer"
        )
        for directory in (whole, bundle)
    )
    assert before["actor_identity_id"] is not None
    # The user and the surface stay, and so does the id of the decision left out.
    assert after == {**before, "actor_identity_id": None}
    assert after["actor"] == "alice"
    assert after["subject_id"] == info.global_decision


def test_the_people_behind_an_audit_rows_linked_account_stay_out(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    info = _seed(source)
    alice = info.definitions.users["alice"]
    with Session(owner_engine(source.owner)) as session:
        mapped, holder = (
            User(login=login, display_name=login) for login in ("mapped", "holder")
        )
        session.add_all([mapped, holder])
        session.flush()
        identity = UserIdentity(
            owner_id=holder.id, user_id=mapped.id, surface="cli", external_id="x"
        )
        session.add(identity)
        session.flush()
        session.execute(
            insert(Base.metadata.tables["audit_events"]).values(
                id=make_id("audit"),
                owner_id=alice,
                project_id=info.projects["alpha"].project,
                event_type="test.identity",
                actor_kind="human",
                actor_user_id=alice,
                actor_identity_id=identity.id,
                surface="cli",
                details={},
            )
        )
        session.commit()
    signer = Signer(tmp_path)
    bundle = _export(source, signer, tmp_path / "alpha", "alpha", include_records=True)
    assert _slugs(bundle, "users", "login") == ["alice", "bob", "carol"]


def _foreign_rows(env: DbEnv, info: RecordsInfo) -> str:
    """Rows of ``bob`` that name ``alice``'s project, and a row of ``alice`` that
    points at a decision of ``bob``. Returns the id of the last one."""
    alice, bob = (info.definitions.users[login] for login in ("alice", "bob"))
    alpha = info.projects["alpha"].project
    decision, pointer = make_id("decision"), make_id("audit")
    common = {"actor_kind": "system", "surface": "api"}
    with owner_engine(env.owner).begin() as connection:
        connection.execute(
            insert(Base.metadata.tables["decisions"]).values(
                id=decision,
                owner_id=bob,
                decision_kind="definition_proposal",
                subject_type="agents",
                subject_id=info.definitions.definitions["reviewer"],
                outcome="accept",
                reason=FOREIGN,
                reasoning=FOREIGN,
                **common,
            )
        )
        for identifier, owner, details, subject in (
            (make_id("audit"), bob, {"note": FOREIGN}, info.projects["alpha"].tasks[0]),
            (pointer, alice, {"note": "own row"}, decision),
        ):
            connection.execute(
                insert(Base.metadata.tables["audit_events"]).values(
                    id=identifier,
                    owner_id=owner,
                    project_id=alpha,
                    event_type="test.foreign",
                    subject_type="decisions" if subject == decision else "tasks",
                    subject_id=subject,
                    details=details,
                    **common,
                )
            )
    return pointer


def test_rows_of_another_owner_that_name_the_project_stay_out_of_its_bundle(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    info = _seed(source)
    pointer = _foreign_rows(source, info)
    signer = Signer(tmp_path)
    bundle = _export(source, signer, tmp_path / "alpha", "alpha", include_records=True)
    assert FOREIGN.encode() not in b"".join(read_tree(bundle).values())
    audit = _record_rows(bundle, "audit_events")
    assert {row["owner"] for row in audit} == {"alice"}
    # The project's own row is carried although the decision it names is not.
    assert pointer in {row["id"] for row in audit}
    assert {row["owner"] for row in _record_rows(bundle, "decisions")} == {"alice"}
    assert _dry(target, bundle, signer).conflicts == []


def _older_bundle(env: DbEnv, info: RecordsInfo, base: Path) -> tuple[Path, Signer]:
    """``alpha`` with its records and the project-less decision that one of its audit
    rows points at. Export leaves that decision out; import accepts it."""
    base.mkdir()
    signer = Signer(base)
    whole = export_signed(app_engine(env), signer, base / "whole", include_records=True)
    (decision,) = (
        row
        for row in _record_rows(whole, "decisions")
        if row["id"] == info.global_decision
    )
    bundle = _export(env, signer, base / "alpha", "alpha", include_records=True)

    def add(rows: list[Any]) -> None:
        rows.append(decision)
        rows.sort(key=lambda row: row["id"])

    rewrite_rows(bundle, signer, "decisions.0001.yaml", add)
    return bundle, signer


def test_a_project_bundle_that_carries_a_pointed_at_decision_still_imports(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    info = _seed(source)
    bundle, signer = _older_bundle(source, info, tmp_path / "older")
    assert _apply(target, bundle, signer).applied is True
    assert (
        scalar(target.owner, "SELECT id FROM decisions WHERE project_id IS NULL")
        == info.global_decision
    )


def test_a_row_of_another_owner_is_refused_by_the_import_of_a_project_bundle(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    info = _seed(source)
    for kind in (
        "audit_events",
        "decisions",
        "integration_revisions",
        "integration_tools",
        "integration_tool_approvals",
        "integration_activations",
    ):
        bundle, signer = _older_bundle(source, info, tmp_path / kind)

        def edit(rows: list[Any], kind: str = kind) -> None:
            row = next(
                row for row in rows if kind != "decisions" or row["project"] is None
            )
            row["owner"] = "bob"

        rewrite_rows(bundle, signer, f"{kind}.0001.yaml", edit)
        with pytest.raises(ImportRejected) as error:
            _dry(target, bundle, signer)
        _claim(error, f"{kind}: a row is outside the named project")


def test_tool_registry_rows_outside_bound_integrations_are_refused_in_project_bundle(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    info = _seed(source)
    shared_id = info.definitions.definitions["shared-tool"]
    cases: list[tuple[str, str, Any]] = [
        (
            "unbound-revision",
            "integration_revisions",
            lambda rows: rows[0].__setitem__("integration_id", shared_id),
        ),
        (
            "unknown-tool-revision",
            "integration_tools",
            lambda rows: rows[0].__setitem__(
                "integration_revision_id", make_id("integrev")
            ),
        ),
        (
            "unknown-approval-tool",
            "integration_tool_approvals",
            lambda rows: rows[0].__setitem__("integration_tool_id", make_id("tool")),
        ),
        (
            "unbound-activation-integration",
            "integration_activations",
            lambda rows: rows[0].__setitem__("integration_id", shared_id),
        ),
        (
            "mismatched-activation-revision",
            "integration_activations",
            lambda rows: rows[0].__setitem__(
                "integration_revision_id", make_id("integrev")
            ),
        ),
    ]
    for case_id, kind, mutate in cases:
        bundle, signer = _older_bundle(source, info, tmp_path / case_id)
        rewrite_rows(bundle, signer, f"{kind}.0001.yaml", mutate)
        with pytest.raises(ImportRejected) as error:
            _dry(target, bundle, signer)
        _claim(error, f"{kind}: a row is outside the named project")


def test_a_project_records_bundle_round_trips_byte_identically(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    _seed(source)
    signer = Signer(tmp_path)
    first = _export(source, signer, tmp_path / "one", "alpha", include_records=True)
    report = _apply(target, first, signer)
    assert report.applied is True
    second = tmp_path / "two"
    export_definitions(
        app_engine(target), second, project="alice/alpha", include_records=True
    )
    expected = read_tree(first)
    expected.pop("manifest.yaml.sig")
    assert expected == read_tree(second)
    assert scalar(target.owner, "SELECT count(*) FROM tasks") == 4
    assert scalar(target.owner, "SELECT count(*) FROM projects") == 1


def test_a_project_owned_by_an_existing_user_exports_by_reference_and_merges(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    _seed(source)
    signer = Signer(tmp_path)
    bundle = _export(
        source, signer, tmp_path / "ref", "alpha", references_only_users=True
    )
    assert _load(bundle, "users.yaml") == []
    assert _load(bundle, "user_identities.yaml") == []
    with Session(owner_engine(target.owner)) as session:
        session.add_all(
            [
                User(login=login, display_name=login)
                for login in ("alice", "bob", "carol")
            ]
        )
        session.commit()
    report = import_bundle(
        app_engine(target),
        bundle,
        merge=True,
        actor=ACTOR,
        trusted_keys=signer.trusted,
    )
    assert report.conflicts == []
    applied = _apply(target, bundle, signer, merge=True)
    assert applied.applied is True
    assert scalar(target.owner, "SELECT count(*) FROM projects") == 1
    assert scalar(target.owner, "SELECT count(*) FROM users") == 3


def test_a_project_with_kinds_writes_only_those_kinds_of_the_closure(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    _seed(source)
    out = tmp_path / "out"
    export_definitions(
        app_engine(source), out, project="alpha", kinds=["agents", "projects"]
    )
    assert _slugs(out, "projects") == ["alpha"]
    assert _slugs(out, "agents") == ["base-agent", "custom-agent", "reviewer"]
    for kind in DEFINITION_KINDS:
        if kind.name not in ("agents", "projects"):
            assert _load(out, f"{kind.name}.yaml") == [], kind.name
    manifest = parse_manifest((out / "manifest.yaml").read_bytes())
    assert manifest.kinds == ("agents", "projects")
    assert manifest.project == "alice/alpha"


# --- Naming the project ---------------------------------------------------------------


def _second_alpha(env: DbEnv) -> None:
    with Session(owner_engine(env.owner)) as session:
        bob = session.query(User).filter_by(login="bob").one()
        session.add(Project(owner_id=bob.id, slug="alpha", name="Bob's alpha"))
        session.commit()


def test_an_ambiguous_bare_slug_is_refused_with_the_owners(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    _seed(source)
    _second_alpha(source)
    with pytest.raises(ExportRefused) as error:
        export_definitions(app_engine(source), tmp_path / "out", project="alpha")
    assert str(error.value) == (
        "more than one project has that slug; name it as <owner login>/<slug> with "
        "one of the owners: alice, bob"
    )
    assert not (tmp_path / "out").exists()


def test_a_qualified_name_picks_one_of_two_projects_with_one_slug(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    _seed(source)
    _second_alpha(source)
    bobs = tmp_path / "bobs"
    export_definitions(app_engine(source), bobs, project="bob/alpha")
    assert _load(bobs, "projects.yaml")[0]["owner"] == "bob"
    assert [row["slug"] for row in _load(bobs, "projects.yaml")] == ["alpha"]
    assert parse_manifest((bobs / "manifest.yaml").read_bytes()).project == "bob/alpha"
    alices = tmp_path / "alices"
    export_definitions(app_engine(source), alices, project="alice/alpha")
    assert [row["owner"] for row in _load(alices, "projects.yaml")] == ["alice"]


@pytest.mark.parametrize(
    ("argument", "message"),
    [
        ("project-" + "a" * 24, "--project takes a project slug, never a project id"),
        (
            "alice/project-" + "a" * 24,
            "--project takes a project slug, never a project id",
        ),
        ("nope", "no project matches --project"),
        ("bob/beta", "no project matches --project"),
        ("a/b/c", "--project takes <slug> or <owner login>/<slug>"),
        ("/alpha", "--project takes <slug> or <owner login>/<slug>"),
        ("alice/", "--project takes <slug> or <owner login>/<slug>"),
    ],
)
def test_the_project_argument_is_a_slug_and_is_never_echoed(
    argument: str, message: str, pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    _seed(source)
    with pytest.raises(ExportRefused) as error:
        export_definitions(app_engine(source), tmp_path / "out", project=argument)
    assert str(error.value) == message
    assert not (tmp_path / "out").exists()


def test_a_hostile_project_argument_is_never_sql(pair: Any, tmp_path: Path) -> None:
    source, _target = pair
    _seed(source)
    hostile = "x'; DROP TABLE users; --"
    with pytest.raises(ExportRefused) as error:
        export_definitions(app_engine(source), tmp_path / "out", project=hostile)
    assert str(error.value) == "no project matches --project"
    assert scalar(source.owner, "SELECT count(*) FROM users") > 0


# --- A bundle must match its claim ----------------------------------------------------


def _claim(error: pytest.ExceptionInfo[ImportRejected], message: str) -> None:
    assert error.value.code.value == "invalid"
    assert str(error.value) == message


def _records_closure(env: DbEnv, tmp_path: Path) -> tuple[Path, Signer]:
    _seed(env)
    signer = Signer(tmp_path)
    return (
        _export(env, signer, tmp_path / "alpha", "alpha", include_records=True),
        signer,
    )


def _dry(target: DbEnv, bundle: Path, signer: Signer) -> Any:
    return import_bundle(
        app_engine(target), bundle, actor=ACTOR, trusted_keys=signer.trusted
    )


def test_a_whole_bundle_that_names_a_project_is_refused(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    _seed(source)
    signer = Signer(tmp_path)
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "whole", include_records=True
    )
    manifest = parse_manifest((bundle / "manifest.yaml").read_bytes())
    (bundle / "manifest.yaml").write_bytes(
        emit_manifest(dataclasses.replace(manifest, project="alice/alpha"))
    )
    signer.sign_directory(bundle)
    with pytest.raises(ImportRejected) as error:
        _dry(target, bundle, signer)
    _claim(error, "manifest: a row of projects is outside the named project")


@pytest.mark.parametrize(
    ("kind", "changes"),
    [
        ("variants", {}),
        (
            "credentials",
            {"id": "cred-" + "z" * 24, "integration": None, "account": None},
        ),
        ("data_areas", {}),
        ("outside_accounts", {"id": "acct-" + "z" * 24}),
    ],
)
def test_an_unrelated_definition_of_another_owner_is_refused(
    kind: str, changes: dict[str, Any], pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    _seed(source)
    signer = Signer(tmp_path)
    bundle = _export(source, signer, tmp_path / "alpha", "alpha")

    def add(rows: list[Any]) -> None:
        # A variant names no project, and neither does a global credential; nothing
        # refers to the new row and it refers to nothing that is absent.
        row = next(row for row in rows if row.get("project") is None)
        rows.append({**row, "owner": "bob", "slug": "unrelated", **changes})

    rewrite_rows(bundle, signer, f"{kind}.yaml", add)
    with pytest.raises(ImportRejected) as error:
        _dry(target, bundle, signer)
    _claim(error, f"manifest: a row of {kind} is outside the named project")


@pytest.mark.parametrize(
    ("kind", "changes"),
    [
        # A first area is no role grant, so nothing else would show or refuse it.
        ("project_areas", {}),
        ("project_integration_bindings", {}),
        ("credentials", {"id": "cred-" + "z" * 24, "slug": "unrelated"}),
        ("project_agent_bindings", {}),
    ],
)
def test_a_row_of_another_project_of_the_owner_is_refused(
    kind: str, changes: dict[str, Any], pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    _seed(source)
    signer = Signer(tmp_path)
    bundle = _export(source, signer, tmp_path / "alpha", "alpha")

    def add(rows: list[Any]) -> None:
        row = next(row for row in rows if row["project"] == "alpha")
        rows.append({**copy.deepcopy(row), "project": "beta", **changes})

    rewrite_rows(bundle, signer, f"{kind}.yaml", add)
    with pytest.raises(ImportRejected) as error:
        _dry(target, bundle, signer)
    _claim(error, f"manifest: a row of {kind} is outside the named project")


def test_a_linked_account_in_a_project_bundle_may_have_another_owner(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    _seed(source)
    signer = Signer(tmp_path)
    whole = export_signed(app_engine(source), signer, tmp_path / "whole")
    bundle = _export(source, signer, tmp_path / "alpha", "alpha")

    def add(rows: list[Any]) -> None:
        rows.extend(
            {**row, "owner": "bob"}
            for row in _load(whole, "user_identities.yaml")
            if row["user"] == "bob"
        )

    rewrite_rows(bundle, signer, "user_identities.yaml", add)
    assert _dry(target, bundle, signer).counts["user_identities"] == 1


@pytest.mark.parametrize("project_only", [False, True])
def test_records_need_a_snapshot_of_the_same_scope(project_only: bool) -> None:
    """A project's records with a whole snapshot would name linked accounts."""
    unused: Any = None
    project = ProjectRef("project-x", "user-x", "alice", "alpha")
    with pytest.raises(ValueError, match="differ in scope"):
        export_records(
            unused,
            Snapshot(project_only=project_only),
            RecordSelection(None if project_only else project),
            unused,
            unused,
            written_members=0,
            written_bytes=0,
        )


def test_a_record_of_another_project_is_refused(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    bundle, signer = _records_closure(source, tmp_path)
    rewrite_rows(
        bundle,
        signer,
        "tasks.0001.yaml",
        lambda rows: rows[0].update(project="beta"),
    )
    with pytest.raises(ImportRejected) as error:
        _dry(target, bundle, signer)
    _claim(error, "tasks: a row is outside the named project")


def test_an_audit_row_of_another_project_or_of_none_is_refused(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    info = _seed(source)
    signer = Signer(tmp_path)
    bundle = _export(source, signer, tmp_path / "alpha", "alpha", include_records=True)
    for replacement in (info.projects["beta"].project, None):
        rewrite_rows(
            bundle,
            signer,
            "audit_events.0001.yaml",
            lambda rows, value=replacement: rows[0].update(project_id=value),
        )
        with pytest.raises(ImportRejected) as error:
            _dry(target, bundle, signer)
        _claim(error, "audit_events: a row is outside the named project")


def test_a_project_less_decision_that_no_record_points_at_is_refused(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _records_closure(source, tmp_path)

    def edit(rows: list[Any]) -> None:
        # A decision of the project becomes a project-less one nobody points at.
        row = next(row for row in rows if row["project"] == "alpha")
        row["project"] = None

    rewrite_rows(bundle, signer, "decisions.0001.yaml", edit)
    with pytest.raises(ImportRejected) as error:
        _dry(target, bundle, signer)
    _claim(error, "decisions: a row is outside the named project")


def test_a_project_less_decision_pointed_at_only_by_another_one_is_refused(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _older_bundle(source, _seed(source), tmp_path / "older")

    def edit(rows: list[Any]) -> None:
        first = next(row for row in rows if row["project"] is None)
        extra = {**first, "id": "decision-" + "z" * (len(first["id"]) - 9)}
        # The project's audit row reaches the first global decision; the first
        # one reaches the extra one; nothing of the project reaches that one.
        first["subject_type"] = "decisions"
        first["subject_id"] = extra["id"]
        rows.append(extra)

    rewrite_rows(bundle, signer, "decisions.0001.yaml", edit)
    with pytest.raises(ImportRejected) as error:
        _dry(target, bundle, signer)
    _claim(error, "decisions: a row is outside the named project")
