"""The ``db.import`` audit rows: one per owner, each with that owner's grants only."""

import json
from pathlib import Path
from typing import Any

from _import_support import Signer, app_engine, export_signed, owner_engine
from _migration_support import DbEnv, connect, run_sql
from fixtures.seed_definitions import seed_definitions
from fixtures.seed_records import seed_records
from sqlalchemy.orm import Session

from agent_director_db.models.audit import AuditEvent
from agent_director_db.models.catalogue import Credential
from agent_director_db.models.identity import ProjectMember, User, UserIdentity
from agent_director_db.yamlio.guards import records_import_manifests
from agent_director_db.yamlio.import_ import ImportReport, import_bundle

ACTOR = "tests@host"
BOBS_IDENTITY = "U-CAROL-AT-BOBS"
BOBS_CREDENTIAL = "bobs-token"


def _apply(target: DbEnv, bundle: Path, signer: Signer) -> ImportReport:
    return import_bundle(
        app_engine(target),
        bundle,
        apply=True,
        allow_role_grants=True,
        actor=ACTOR,
        trusted_keys=signer.trusted,
    )


def _audit_rows(env: DbEnv) -> dict[str, dict[str, Any]]:
    """The details of each ``db.import`` row, by its owner's login."""
    with connect(env.owner) as connection:
        rows = run_sql(
            connection,
            "SELECT u.login, a.details FROM audit_events a "
            "JOIN users u ON u.id = a.owner_id WHERE a.event_type = 'db.import'",
        ).fetchall()
    found = {row[0]: row[1] for row in rows}
    assert len(found) == len(rows), "an owner has more than one row"
    return found


def _seed_bobs_grants(source: DbEnv) -> None:
    """The seed, and grants under ``bob``: carol as admin of his project, a login of
    hers that he owns, and a credential."""
    info = seed_definitions(owner_engine(source.owner), 1)
    bob, carol = info.users["bob"], info.users["carol"]
    with Session(owner_engine(source.owner)) as session:
        session.add_all(
            [
                ProjectMember(
                    owner_id=bob,
                    project_id=info.projects["gamma"],
                    user_id=carol,
                    role="admin",
                ),
                UserIdentity(
                    owner_id=bob,
                    user_id=carol,
                    surface="slack",
                    external_id=BOBS_IDENTITY,
                    verified_at=session.get_one(User, carol).created_at,
                ),
                Credential(
                    owner_id=bob,
                    slug=BOBS_CREDENTIAL,
                    scope="global",
                    credential_type="generic",
                ),
            ]
        )
        session.commit()


def test_each_owners_row_holds_only_that_owners_grants(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    _seed_bobs_grants(source)
    signer = Signer(tmp_path)
    bundle = export_signed(app_engine(source), signer, tmp_path / "bundle")
    report = _apply(target, bundle, signer)
    rows = _audit_rows(target)

    alices, bobs = json.dumps(rows["alice"]), json.dumps(rows["bob"])
    for text in (BOBS_IDENTITY, BOBS_CREDENTIAL, "gamma"):
        assert text in bobs
        assert text not in alices
    for text in ("alice@example.com", "tail-a.example.ts.net", "alpha"):
        assert text in alices
        assert text not in bobs

    # Carol's login under bob names her role in his project, and says that another
    # membership was left out without naming it.
    (identity,) = [e for e in rows["bob"]["role_grants"] if e["scope"] == "identity"]
    assert identity["memberships"] == ["bob/gamma:admin"]
    assert identity["other_memberships"] == 1

    # A platform role is recorded with the user who holds it.
    for login, role in (("alice", "admin"), ("carol", "operator"), ("glass", "viewer")):
        platform = [e for e in rows[login]["role_grants"] if e["scope"] == "platform"]
        assert [(e["login"], e["role"]) for e in platform] == [(login, role)]

    # Nothing is lost: the rows add up to the batch, and each one binds the whole.
    assert set(rows) == {"alice", "bob", "carol", "glass"}
    shown = sum(len(details["role_grants"]) for details in rows.values())
    assert shown == len(report.role_grants)
    for details in rows.values():
        assert details["role_grants_sha256"] == report.role_grants_sha256
        assert details["role_grants_total"] == len(report.role_grants)
    assert len({details["batch_id"] for details in rows.values()}) == 1


def test_an_owner_who_receives_only_records_gets_a_row(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    seed_records(owner_engine(source.owner), 0)
    with Session(owner_engine(source.owner)) as session:
        dave = User(login="dave", display_name="Dave")
        erin = User(login="erin", display_name="Erin")
        session.add_all([dave, erin])
        session.flush()
        session.add(
            AuditEvent(
                owner_id=dave.id,
                event_type="test.dave",
                actor_kind="system",
                surface="api",
                details={},
            )
        )
        session.commit()
    signer = Signer(tmp_path)
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "bundle", include_records=True
    )
    _apply(target, bundle, signer)
    rows = _audit_rows(target)
    assert rows["dave"]["role_grants"] == []
    assert rows["dave"]["manifest_sha256"] == rows["alice"]["manifest_sha256"]
    # A user who owns nothing and is granted nothing has no row.
    assert "erin" not in rows
    with app_engine(target).connect() as connection:
        assert records_import_manifests(connection) == [
            rows["alice"]["manifest_sha256"]
        ]
