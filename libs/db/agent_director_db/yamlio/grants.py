"""Role grants: the rows an import would insert that confer privilege.

An import is insert-only, so a grant is any row it would add that gives someone
access they did not have: a privileged or break-glass user, a project admin, a
login attached to a person who already exists (or a verified one on a privileged
new user, or a break-glass one), every row that adds or uses a credential
(the credential itself, each model deployment or integration binding that sends it
somewhere, and each binding of a model with such a deployment to a project), every
binding of an outside account, with or without a credential, and every project that
gets an area and then has more than one. Applying a bundle with any grant needs an
explicit flag, and the CLI also needs the SHA-256 of the grant list, so a signature
alone never grants access.

Every entry has the same 14 keys, ``null`` where a key does not apply, and the
list is sorted by each entry's own serialization. The hash covers the grant
definition, the user's role and memberships after the import, and the whole
``target``: a deployment's endpoint and ``extra_body``, a binding's integration, its
transport, ``config``, ``access`` and account, the account of a credential itself, and
the areas of a mixed project. So a change to any of them between a dry run and the
apply changes the hash.
"""

import hashlib
import json
from collections import defaultdict
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, TypedDict, cast

from agent_director_db.models.bindings import BINDING_ENTITIES, entity_column
from agent_director_db.yamlio.plan import Key, Plan, PlannedRow
from agent_director_db.yamlio.registry import DEFINITION_KINDS
from agent_director_db.yamlio.snapshot import Snapshot

__all__ = [
    "ENTRY_KEYS",
    "DefinitionLocks",
    "LockTargets",
    "RoleGrantEntry",
    "audit_view",
    "compute_role_grants",
    "lock_targets",
    "role_grants_by_owner",
    "role_grants_sha256",
]


class RoleGrantEntry(TypedDict):
    """One grant: the same 14 keys in every entry, ``None`` where a key does not apply.

    ``target`` holds a credential grant's endpoint for a deployment (``provider``,
    ``upstream_model``, ``api_base``, ``query_params``, ``extra_body``) or, for an
    integration binding, the ``integration``'s slug and ``transport`` and the
    binding's ``config``, ``access`` and ``account``. A credential's own entry has
    its ``account``, if any, and the entry of a mixed project its ``areas``.
    """

    scope: str
    login: str | None
    role: str | None
    project_owner: str | None
    project_slug: str | None
    identity: str | None
    tailnet: str | None
    verified: bool | None
    memberships: list[str] | None
    break_glass: bool
    credential_ref: str | None
    credential_id: str | None
    used_by: str | None
    target: dict[str, Any] | None


ENTRY_KEYS: Final = (
    "scope",
    "login",
    "role",
    "project_owner",
    "project_slug",
    "identity",
    "tailnet",
    "verified",
    "memberships",
    "break_glass",
    "credential_ref",
    "credential_id",
    "used_by",
    "target",
)
_VIEWER: Final = "viewer"
_ADMIN: Final = "admin"


def _identity_login(row: PlannedRow) -> str:
    """The login an inserted identity row belongs to."""
    return str(row.model.model_dump()["user"])


def _entry(scope: str, **values: Any) -> dict[str, Any]:
    entry: dict[str, Any] = dict.fromkeys(ENTRY_KEYS)
    entry["scope"] = scope
    entry["break_glass"] = False
    for name, value in values.items():
        if name not in entry:
            raise KeyError(name)
        entry[name] = value
    return entry


def _dumps(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def role_grants_sha256(entries: Sequence[Mapping[str, Any]]) -> str:
    """The SHA-256 of the sorted grant list; the empty list hashes ``[]``."""
    return hashlib.sha256(
        _dumps(sorted(entries, key=_dumps)).encode("utf-8")
    ).hexdigest()


@dataclass
class _World:
    """The rows the import would insert, and the target state grants depend on."""

    plan: Plan
    target: Snapshot
    existing: frozenset[tuple[str, Key]]
    target_users: dict[str, dict[str, Any]] = field(default_factory=dict)
    inserted_users: dict[str, dict[str, Any]] = field(default_factory=dict)
    memberships: dict[str, set[str]] = field(default_factory=dict)
    admin_of: dict[str, bool] = field(default_factory=dict)
    accounts: dict[str, dict[str, Any]] = field(default_factory=dict)

    def rows(self, kind: str) -> list[PlannedRow]:
        return [
            row
            for row in self.plan.rows.get(kind, [])
            if (kind, row.key) not in self.existing
        ]

    def user_state(self, login: str) -> dict[str, Any]:
        return self.target_users.get(login) or self.inserted_users[login]

    def acts_as_break_glass(self, account: str | None) -> bool:
        """Whether the account represents the break-glass user."""
        login = None if account is None else self.accounts[account]["represents"]
        return login is not None and bool(self.user_state(login)["is_break_glass"])


def _world(
    plan: Plan, target: Snapshot, existing: frozenset[tuple[str, Key]]
) -> _World:
    world = _World(plan, target, existing)
    for row in target.table("users"):
        world.target_users[row["login"]] = row
    for row in world.rows("users"):
        world.inserted_users[str(row.key[0])] = {
            "platform_role": row.values["platform_role"],
            "is_break_glass": row.values["is_break_glass"],
        }
    memberships: dict[str, set[str]] = defaultdict(set)
    for row in target.table("project_members"):
        user = target.row("users", row["user_id"])["login"]
        project = target.row("projects", row["project_id"])
        owner = target.row("users", project["owner_id"])["login"]
        memberships[user].add(f"{owner}/{project['slug']}:{row['role']}")
    for row in world.rows("project_members"):
        owner, project, user = row.key
        memberships[str(user)].add(f"{owner}/{project}:{row.values['role']}")
    world.memberships = dict(memberships)
    world.accounts = _account_views(plan, target)
    return world


def _account_views(plan: Plan, target: Snapshot) -> dict[str, dict[str, Any]]:
    """What a grant shows of each outside account of the target or the bundle, by id."""
    views: dict[str, dict[str, Any]] = {}
    for row in target.table("outside_accounts"):
        user = row["represents_user_id"]
        views[row["id"]] = {
            "id": row["id"],
            "slug": row["slug"],
            "provider": row["provider"],
            "kind": row["kind"],
            "represents": target.row("users", user)["login"] if user else None,
            "area": target.row("data_areas", row["area_id"])["slug"],
        }
    for planned in plan.rows.get("outside_accounts", []):
        fields = planned.model.model_dump()
        views[planned.id] = {
            "id": planned.id,
            **{
                name: fields[name]
                for name in ("slug", "provider", "kind", "represents", "area")
            },
        }
    return views


def _credential_names(world: _World) -> dict[str, tuple[str, str]]:
    """Map a credential id to its ``(reference, id)`` for the bundle and the target."""
    names: dict[str, tuple[str, str]] = {}
    for row in world.target.table("credentials"):
        owner = world.target.row("users", row["owner_id"])["login"]
        names[row["id"]] = (
            _reference(
                owner,
                world.target.row("projects", row["project_id"])["slug"]
                if row["project_id"]
                else None,
                row["slug"],
            ),
            row["id"],
        )
    for row in world.plan.rows.get("credentials", []):
        owner, project, slug = row.key
        names[row.id] = (_reference(str(owner), project, str(slug)), row.id)
    return names


def _reference(owner: str, project: object, slug: str) -> str:
    return f"{owner}/{project}/{slug}" if project else f"{owner}/{slug}"


def _integration_of(world: _World, integration_id: str) -> Mapping[str, Any]:
    for row in world.plan.rows.get("integrations", []):
        if row.id == integration_id:
            return row.values
    return world.target.row("integrations", integration_id)


@dataclass(frozen=True)
class _Use:
    """One inserted row that sends a credential somewhere or uses an account.

    The grant entry and the rows to lock are both built from these, so a kind
    that is granted is also locked. A use without a credential has an account. The
    row, the credential, the account and the integration have one owner (composite
    foreign keys).
    """

    owner: str
    credential_id: str | None
    used_by: str
    target: dict[str, Any]
    integration_id: str | None = None
    account_id: str | None = None


def _planned_deployments(row: PlannedRow) -> list[dict[str, Any]]:
    return next(rows for child, rows in row.children if child.field == "deployments")


def _deployments_of(world: _World, model_id: str) -> list[dict[str, Any]]:
    """The deployments of a model of the bundle or the target, in list order."""
    for row in world.plan.rows.get("logical_models", []):
        if row.id == model_id:
            return _planned_deployments(row)
    stored = world.target.children.get("model_deployments", {}).get(model_id, [])
    return sorted(stored, key=lambda deployment: deployment["position"])


def _uses_of_deployments(
    owner: object, used_by: str, deployments: Sequence[Mapping[str, Any]]
) -> Iterator[_Use]:
    """One use for each deployment that has a credential; ``used_by`` gets its index."""
    for index, deployment in enumerate(deployments):
        if deployment["credential_id"] is None:
            continue
        yield _Use(
            str(owner),
            deployment["credential_id"],
            f"{used_by}/{index}",
            {
                "provider": deployment["provider"],
                "upstream_model": deployment["upstream_model"],
                "api_base": deployment["api_base"],
                "query_params": deployment["query_params"],
                "extra_body": deployment["extra_body"],
            },
        )


def _deployment_uses(world: _World) -> Iterator[_Use]:
    for row in world.rows("logical_models"):
        owner, slug = row.key
        yield from _uses_of_deployments(
            owner, f"model_deployments:{owner}/{slug}", _planned_deployments(row)
        )


def _model_binding_uses(world: _World) -> Iterator[_Use]:
    """A model bound to a project lets the project use its deployments' credentials."""
    for row in world.rows("project_logical_model_bindings"):
        owner, project, model = row.key
        yield from _uses_of_deployments(
            owner,
            f"project_logical_model_bindings:{owner}/{project}/{model}",
            _deployments_of(world, row.values["logical_model_id"]),
        )


def _binding_uses(world: _World) -> Iterator[_Use]:
    for row in world.rows("project_integration_bindings"):
        owner, project, name = row.key
        credential, account = row.values["credential_id"], row.values["account_id"]
        if credential is None and account is None:
            continue
        integration = _integration_of(world, row.values["integration_id"])
        yield _Use(
            str(owner),
            credential,
            f"project_integration_bindings:{owner}/{project}/{name}",
            {
                # The binding's name is free text: only this says which tool it is.
                "integration": integration["slug"],
                "transport": integration["transport"],
                "config": row.values["config"],
                "access": row.values["access"],
                "account": None if account is None else world.accounts[account],
            },
            row.values["integration_id"],
            account,
        )


# One extractor per kind that sends a credential somewhere or uses an account, itself
# or through the model it binds. A binding of an agent, a block or a workflow, which
# reaches a model or a tool only through other definitions, is not a use.
_USE_EXTRACTORS: Final = (_deployment_uses, _binding_uses, _model_binding_uses)


def _mixed_projects(world: _World) -> Iterator[tuple[str, str, list[str]]]:
    """Each project that gets an area and then has several: owner, slug, all areas."""
    areas: dict[tuple[str, str], set[str]] = defaultdict(set)
    for row in world.target.table("project_areas"):
        project = world.target.row("projects", row["project_id"])
        owner = world.target.row("users", project["owner_id"])["login"]
        area = world.target.row("data_areas", row["area_id"])["slug"]
        areas[owner, project["slug"]].add(area)
    changed: set[tuple[str, str]] = set()
    for row in world.rows("project_areas"):
        owner, project, area = (str(part) for part in row.key)
        areas[owner, project].add(area)
        changed.add((owner, project))
    for owner, project in sorted(changed):
        if len(areas[owner, project]) > 1:
            yield owner, project, sorted(areas[owner, project])


def _uses(world: _World) -> Iterator[_Use]:
    for extract in _USE_EXTRACTORS:
        yield from extract(world)


def compute_role_grants(
    plan: Plan, target: Snapshot, existing: frozenset[tuple[str, Key]]
) -> list[RoleGrantEntry]:
    """The sorted grant entries for ``plan`` against ``target``.

    ``existing`` holds the ``(kind, natural key)`` of every row the target already
    has: a bundle row with such a key would fail the import, not insert, so it is
    not a grant.
    """
    entries = [entry for _owner, entry in _owned_grants(plan, target, existing)]
    return cast("list[RoleGrantEntry]", sorted(entries, key=_dumps))


def role_grants_by_owner(
    plan: Plan, target: Snapshot, existing: frozenset[tuple[str, Key]]
) -> dict[str, list[dict[str, Any]]]:
    """The entries of ``compute_role_grants`` by the login of the row's owner.

    The owner is the one whose tenant the granting row belongs to: the project's,
    the credential's or the identity row's. A platform role belongs to no tenant,
    so it goes to the user who receives it. An identity's memberships of other
    owners' projects are replaced by their number, ``other_memberships``.
    """
    owned: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for owner, entry in _owned_grants(plan, target, existing):
        shown = dict(entry)
        if shown["memberships"] is not None:
            own = [
                item for item in shown["memberships"] if item.startswith(f"{owner}/")
            ]
            shown["other_memberships"] = len(shown["memberships"]) - len(own)
            shown["memberships"] = own
        owned[owner].append(shown)
    return {owner: sorted(entries, key=_dumps) for owner, entries in owned.items()}


def _owned_grants(
    plan: Plan, target: Snapshot, existing: frozenset[tuple[str, Key]]
) -> list[tuple[str, dict[str, Any]]]:
    """Each grant entry with the login of the owner it belongs to."""
    world = _world(plan, target, existing)
    entries: list[tuple[str, dict[str, Any]]] = []

    for row in world.rows("users"):
        role = row.values["platform_role"]
        broken = bool(row.values["is_break_glass"])
        if role != _VIEWER or broken:
            login = str(row.key[0])
            entries.append(
                (login, _entry("platform", login=login, role=role, break_glass=broken))
            )

    for row in world.rows("project_members"):
        owner, project, user = row.key
        if row.values["role"] == _ADMIN:
            entries.append(
                (
                    str(owner),
                    _entry(
                        "project",
                        login=user,
                        role=_ADMIN,
                        project_owner=owner,
                        project_slug=project,
                        break_glass=bool(world.user_state(str(user))["is_break_glass"]),
                    ),
                )
            )

    for row in world.rows("user_identities"):
        login = _identity_login(row)
        surface = str(row.values["surface"])
        verified = row.values["verified_at"] is not None
        held = world.memberships.get(login, set())
        inserted = login in world.inserted_users and login not in world.target_users
        privileged = inserted and (
            world.inserted_users[login]["platform_role"] != _VIEWER
            or any(item.endswith(f":{_ADMIN}") for item in held)
        )
        if (
            login in world.target_users
            or (verified and privileged)
            or surface == "break_glass"
        ):
            state = world.user_state(login)
            entries.append(
                (
                    str(row.owner),
                    _entry(
                        "identity",
                        login=login,
                        role=state["platform_role"],
                        identity=f"{surface}:{row.values['external_id']}",
                        tailnet=row.values["tailnet"],
                        verified=verified,
                        memberships=sorted(held),
                        break_glass=surface == "break_glass"
                        or bool(state["is_break_glass"]),
                    ),
                )
            )

    entries.extend(_credential_and_account_grants(world))
    return entries


def _credential_and_account_grants(
    world: _World,
) -> Iterator[tuple[str, dict[str, Any]]]:
    """The entries of credentials, of their uses and of accounts, with their owner."""
    names = _credential_names(world)
    for row in world.rows("credentials"):
        owner, project, slug = row.key
        account = row.values["account_id"]
        yield (
            str(owner),
            _entry(
                "credential",
                break_glass=world.acts_as_break_glass(account),
                credential_ref=_reference(str(owner), project, str(slug)),
                credential_id=row.id,
                target=None
                if account is None
                else {"account": world.accounts[account]},
            ),
        )

    for use in _uses(world):
        break_glass = world.acts_as_break_glass(use.account_id)
        if use.credential_id is not None:
            reference, identifier = names[use.credential_id]
            entry = _entry(
                "credential",
                break_glass=break_glass,
                credential_ref=reference,
                credential_id=identifier,
                used_by=use.used_by,
                target=use.target,
            )
        else:
            entry = _entry(
                "account",
                login=world.accounts[str(use.account_id)]["represents"],
                break_glass=break_glass,
                used_by=use.used_by,
                target=use.target,
            )
        yield use.owner, entry

    for owner, project, areas in _mixed_projects(world):
        yield (
            owner,
            _entry(
                "account",
                project_owner=owner,
                project_slug=project,
                target={"areas": areas},
            ),
        )


_CLEAR_TARGET_FIELDS: Final = frozenset(
    {"provider", "upstream_model", "api_base", "integration", "access"}
)
_CLEAR_TRANSPORT_FIELDS: Final = frozenset({"kind"})


def _digested(view: Mapping[str, Any], clear: frozenset[str]) -> dict[str, Any]:
    """``view`` with every field outside ``clear`` replaced by ``<field>_sha256``."""
    return {
        (name if name in clear else f"{name}_sha256"): (
            value
            if name in clear
            else hashlib.sha256(_dumps(value).encode("utf-8")).hexdigest()
        )
        for name, value in view.items()
    }


def audit_view(entries: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The grant list as the permanent audit row stores it.

    The audit trail is append-only, so a value that can be edited or purged in its
    own row must not be copied into it. In the ``target`` of a credential or account the
    endpoint (``provider``, ``upstream_model``, ``api_base``) and a binding's
    ``integration`` and ``access`` stay in clear and every other field (the
    deployment's ``query_params`` and ``extra_body``, the binding's ``config``)
    becomes ``<field>_sha256``, the SHA-256 of the canonical JSON that
    ``role_grants_sha256`` hashes. A binding's ``transport`` keeps only its ``kind``
    in clear; its other fields (``url``, ``command``, ``image``, ``query_params``)
    are stored the same way. An ``account`` keeps only its ``id``, which never
    changes, and no hash of its other fields: they come from short lists, so a hash
    of one is easily guessed. For the same reason only the number of a project's
    ``areas`` is kept. The entry's ``login`` and ``break_glass`` stay in clear in every
    scope, so the row can show that an account represents the break-glass user. The
    import's own ``role_grants_sha256`` still binds the whole target, so an operator
    can tell what was approved. It covers the fields that are left out too, so it can
    confirm a guess of them when the import has few grants.
    """
    shown: list[dict[str, Any]] = []
    for entry in entries:
        item = dict(entry)
        target = item.get("target")
        if isinstance(target, Mapping):
            rest = dict(target)
            reduced: dict[str, Any] = {}
            if isinstance(rest.get("transport"), Mapping):
                reduced["transport"] = _digested(
                    rest.pop("transport"), _CLEAR_TRANSPORT_FIELDS
                )
            if isinstance(rest.get("account"), Mapping):
                reduced["account"] = {"id": rest.pop("account")["id"]}
            if "areas" in rest:
                reduced["areas_total"] = len(rest.pop("areas"))
            item["target"] = {**_digested(rest, _CLEAR_TARGET_FIELDS), **reduced}
        shown.append(item)
    return shown


@dataclass(frozen=True)
class DefinitionLocks:
    """The rows of one table of definitions that an apply locks, as sorted ids."""

    table: str
    bound: tuple[str, ...]
    overridden: tuple[str, ...]


@dataclass(frozen=True)
class LockTargets:
    """The target rows an apply locks, as sorted ids; ``definitions`` per table."""

    users: tuple[str, ...]
    represented_users: tuple[str, ...]
    credentials: tuple[str, ...]
    accounts: tuple[str, ...]
    areas: tuple[str, ...]
    integrations: tuple[str, ...]
    models: tuple[str, ...]
    definitions: tuple[DefinitionLocks, ...]
    projects: tuple[str, ...]


def lock_targets(
    plan: Plan, target: Snapshot, existing: frozenset[tuple[str, Key]]
) -> LockTargets:
    """The target rows the grants depend on.

    Users are those that receive an inserted identity (their role and
    memberships feed the entry). Credentials are those that an inserted deployment or
    binding uses, accounts those of an inserted binding or credential, integrations
    those of an inserted binding with an account, and represented users those that
    such an account names. Projects are those that receive an area, so
    that no other session can add or change one before the commit. Areas are those of
    these accounts, and those that these projects receive or have already. Models
    are those that an inserted binding gives to a project, also one without a
    credential: a deployment that got one before the commit would make the binding a
    grant that nobody approved. A bundle's own rows are not locked, because nothing
    else can reach them.

    ``definitions`` serves the lock order and not the grants (``_definition_locks``).
    """
    world = _world(plan, target, existing)
    logins = {
        _identity_login(row)
        for row in world.rows("user_identities")
        if _identity_login(row) in world.target_users
    }
    users = sorted(world.target_users[login]["id"] for login in logins)

    bundle_credentials = {row.id for row in plan.rows.get("credentials", [])}
    bundle_integrations = {row.id for row in plan.rows.get("integrations", [])}
    bundle_models = {row.id for row in plan.rows.get("logical_models", [])}
    credentials: set[str] = set()
    integrations: set[str] = set()
    accounts = {
        str(row.values["account_id"])
        for row in world.rows("credentials")
        if row.values["account_id"] is not None
    }
    for use in _uses(world):
        if use.account_id is not None:
            accounts.add(use.account_id)
        if (
            use.credential_id is not None
            and use.credential_id not in bundle_credentials
        ):
            credentials.add(use.credential_id)
        if (
            use.integration_id is not None
            and use.integration_id not in bundle_integrations
        ):
            integrations.add(use.integration_id)
    models = {
        str(row.values["logical_model_id"])
        for row in world.rows("project_logical_model_bindings")
    } - bundle_models
    represented = {
        world.target_users[login]["id"]
        for login in (world.accounts[account]["represents"] for account in accounts)
        if login in world.target_users
    }
    # The slugs of these areas are part of the entries.
    stored_accounts = {row["id"]: row for row in target.table("outside_accounts")}
    planned_accounts = {
        row.id: row.values for row in plan.rows.get("outside_accounts", [])
    }
    areas = {
        str((planned_accounts.get(account) or stored_accounts[account])["area_id"])
        for account in accounts
    }
    projects: set[str] = set()
    for row in world.rows("project_areas"):
        areas.add(str(row.values["area_id"]))
        projects.add(str(row.values["project_id"]))
    areas.update(
        row["area_id"]
        for row in target.table("project_areas")
        if row["project_id"] in projects
    )
    stored_areas = {row["id"] for row in target.table("data_areas")}
    stored_projects = {row["id"] for row in target.table("projects")}
    return LockTargets(
        users=tuple(users),
        represented_users=tuple(sorted(represented)),
        credentials=tuple(sorted(credentials)),
        accounts=tuple(sorted(accounts & stored_accounts.keys())),
        areas=tuple(sorted(areas & stored_areas)),
        integrations=tuple(sorted(integrations)),
        models=tuple(sorted(models)),
        definitions=_definition_locks(world),
        projects=tuple(sorted(projects & stored_projects)),
    )


def _definition_locks(world: _World) -> tuple[DefinitionLocks, ...]:
    """The target's definitions that the triggers lock for the inserted rows.

    An inserted binding makes a trigger lock its definition and then the global that
    this overrides; an inserted override locks its global. Any other session that
    binds an override does the same and then locks the project, so the import has to
    lock both, in that order, before the projects.
    """
    found: list[DefinitionLocks] = []
    for kind in DEFINITION_KINDS:
        column = kind.override_column
        if column is None:
            continue
        stored = {row["id"]: row[column] for row in world.target.table(kind.table)}
        binding = BINDING_ENTITIES[kind.table].__tablename__
        # A definition of the bundle is locked by nobody, but its global can be.
        bound = {
            row.values[entity_column(binding)] for row in world.rows(binding)
        } & stored.keys()
        overridden = {row.values[column] for row in world.rows(kind.name)}
        overridden.update(stored[identifier] for identifier in bound)
        overridden &= stored.keys()
        if bound or overridden:
            found.append(
                DefinitionLocks(
                    kind.table, tuple(sorted(bound)), tuple(sorted(overridden))
                )
            )
    return tuple(found)
