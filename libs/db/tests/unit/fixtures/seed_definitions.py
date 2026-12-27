"""A dataset that touches every definition kind and every nested child.

The rows go through the ORM, so each one passes the same write-time validation the
API's writes do (canonical JSONB, the text rule, the slug rules). The order in
which independent rows are added depends on ``order_seed``, so two databases built
from different seeds hold the same data with a different physical layout, and a
byte-identical export proves the exporter does not depend on it.

The text values are written to be hard on a YAML emitter: multi-line bodies,
unicode, strings that YAML 1.1 reads as booleans or numbers, trailing spaces,
carriage returns and U+2028.

Each column has a value in at least one row, and each allowed value is used
(``test_seed_coverage.py``). The archived project ``omega`` holds the values that the
other projects have no use for.
"""

import hashlib
import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Engine, update
from sqlalchemy.orm import Session

from agent_director_db import enums
from agent_director_db.base import Base
from agent_director_db.models.accounts import DataArea, OutsideAccount
from agent_director_db.models.bindings import (
    BINDING_ENTITIES,
    default_binding_name,
    entity_column,
)
from agent_director_db.models.catalogue import (
    Agent,
    AgentInstructionProfile,
    AgentVariant,
    Block,
    BlockIntegrationRequirement,
    Credential,
    InstructionProfile,
    Integration,
    LogicalModel,
    ModelDeployment,
    Variant,
    Workflow,
    WorkflowEdge,
    WorkflowNode,
)
from agent_director_db.models.identity import (
    Project,
    ProjectArea,
    ProjectMember,
    RepoBinding,
    User,
    UserIdentity,
)
from agent_director_db.models.policy import (
    OpenappaBattery,
    OpenappaBatteryRevision,
    OpenappaPolicy,
    OpenappaPolicyRevision,
)
from agent_director_db.models.risk import PathZoneOverride, ProjectRiskProfile

OWNER = "alice"
TAILNET_A = "tail-a.example.ts.net"
TAILNET_B = "tail-b.example.ts.net"
AMBIGUOUS = ("on", "no", "08", "1e5", "0o7", "null", "y", "~", "2026-01-01")
HARD_TEXT = "trailing   \r\nline two and a separator, é中文 \x85"
SOURCE = 'title = "base"\nlines = [\n  1,\n  2,\n]\n\ntrailing = "a"  \n'


@dataclass
class SeedInfo:
    """Ids the tests need to find rows again."""

    users: dict[str, str]
    credentials: dict[str, str]
    projects: dict[str, str]
    definitions: dict[str, str]
    areas: dict[str, str]
    accounts: dict[str, str]


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _seeded(key: str) -> dict[str, str]:
    """The columns of a definition that the platform ships."""
    return {
        "description": f"Shipped as {key}.\n",
        "seed_key": f"seed/{key}",
        "seed_version": "1",
        "seed_content_hash": _sha(key),
    }


def _shuffled(order: random.Random, items: list[Any]) -> list[Any]:
    copy = list(items)
    order.shuffle(copy)
    return copy


def seed_definitions(engine: Engine, order_seed: int = 0) -> SeedInfo:
    """Insert the dataset into the database ``engine`` is connected to as its owner."""
    order = random.Random(order_seed)
    now = datetime.now(UTC)
    info = SeedInfo({}, {}, {}, {}, {}, {})

    with Session(engine, expire_on_commit=False) as session:

        def add(layer: list[Any]) -> None:
            session.add_all(_shuffled(order, layer))
            session.flush()

        def named(items: dict[str, Any], store: dict[str, str]) -> None:
            for name, row in items.items():
                store[name] = row.id

        # Users: a privileged one, a break-glass one and plain ones.
        users = {
            "alice": User(login="alice", display_name="Alice Ä", platform_role="admin"),
            "bob": User(login="bob", display_name="Bob", platform_role="viewer"),
            "carol": User(
                login="carol", display_name="Carol", platform_role="operator"
            ),
            "glass": User(
                login="glass",
                display_name="Break glass",
                platform_role="viewer",
                is_break_glass=True,
                is_active=False,
            ),
        }
        add(list(users.values()))
        named(users, info.users)
        owner = users[OWNER].id

        add(
            [
                UserIdentity(
                    owner_id=owner,
                    user_id=users["alice"].id,
                    surface="tailscale",
                    tailnet=TAILNET_A,
                    external_id="alice@example.com",
                    verified_at=now,
                ),
                UserIdentity(
                    owner_id=owner,
                    user_id=users["alice"].id,
                    surface="tailscale",
                    tailnet=TAILNET_B,
                    external_id="alice@example.com",
                ),
                UserIdentity(
                    owner_id=owner,
                    user_id=users["bob"].id,
                    surface="slack",
                    tailnet=None,
                    external_id="U0BOB",
                ),
                UserIdentity(
                    owner_id=owner,
                    user_id=users["carol"].id,
                    surface="cli",
                    external_id="carol",
                ),
                UserIdentity(
                    owner_id=owner,
                    user_id=users["glass"].id,
                    surface="break_glass",
                    external_id="glass-1",
                ),
                UserIdentity(
                    owner_id=owner,
                    user_id=users["glass"].id,
                    surface="acp",
                    external_id="glass-editor",
                ),
            ]
        )

        areas = {
            "work": DataArea(owner_id=owner, slug="work", name="Work ☕"),
            "personal": DataArea(owner_id=owner, slug="personal", name="Personal"),
        }
        add(list(areas.values()))
        named(areas, info.areas)
        accounts = {
            "gh-bot": OutsideAccount(
                owner_id=owner,
                slug="gh-bot",
                name="GitHub bot",
                provider="github",
                kind="bot",
                area_id=areas["work"].id,
            ),
            # It belongs to a member, not to the owner of the row.
            "gh-bob": OutsideAccount(
                owner_id=owner,
                slug="gh-bob",
                name="Bob on GitHub",
                provider="github",
                kind="person",
                represents_user_id=users["bob"].id,
                area_id=areas["personal"].id,
            ),
            "sheets-robot": OutsideAccount(
                owner_id=owner,
                slug="sheets-robot",
                name="Sheets robot",
                provider="google",
                kind="service_account",
                area_id=areas["work"].id,
            ),
        }
        add(list(accounts.values()))
        named(accounts, info.accounts)

        projects = {
            "alpha": Project(
                owner_id=owner,
                slug="alpha",
                name="Alpha ☃",
                goals="Goals\nwith lines\n" + HARD_TEXT,
                validation_pipeline=[
                    {"command": "make test"},
                    {"command": "make lint"},
                ],
            ),
            "beta": Project(
                owner_id=owner,
                slug="beta",
                name="Beta",
                default_workflow_profile="outline",
            ),
            "gamma": Project(
                owner_id=users["bob"].id,
                slug="gamma",
                name="Gamma",
                default_workflow_profile="oneshot",
            ),
            "omega": Project(
                owner_id=owner,
                slug="omega",
                name="Omega",
                default_workflow_profile="freeform",
                auto_advance_questions_to_research=False,
                auto_advance_research_to_design=False,
                auto_advance_design_to_outline=True,
                auto_advance_outline_to_implement=True,
                state="archived",
                archived_at=now - timedelta(days=2),
            ),
        }
        add(list(projects.values()))
        named(projects, info.projects)
        alpha, beta = projects["alpha"].id, projects["beta"].id

        # ``alpha`` is a mixed project.
        add(
            [
                ProjectArea(owner_id=owner, project_id=project, area_id=areas[area].id)
                for project, area in (
                    (alpha, "work"),
                    (alpha, "personal"),
                    (beta, "personal"),
                )
            ]
        )
        add(
            [
                ProjectMember(
                    owner_id=owner,
                    project_id=alpha,
                    user_id=users["alice"].id,
                    role="admin",
                ),
                ProjectMember(
                    owner_id=owner,
                    project_id=alpha,
                    user_id=users["bob"].id,
                    role="member",
                ),
                ProjectMember(
                    owner_id=owner,
                    project_id=beta,
                    user_id=users["carol"].id,
                    role="observer",
                ),
            ]
        )
        repos = {
            "app": RepoBinding(
                owner_id=owner,
                project_id=alpha,
                slug="app",
                clone_url="ssh://git@github.com/example/app.git",
                default_branch="main",
                role_label="primary",
                position=0,
            ),
            "docs": RepoBinding(
                owner_id=owner,
                project_id=alpha,
                slug="docs",
                clone_url="https://github.com/example/docs.git",
                default_branch="trunk",
                position=2,
            ),
            "tool": RepoBinding(
                owner_id=owner,
                project_id=beta,
                slug="tool",
                clone_url="https://github.com/example/tool.git",
                default_branch="main",
                position=0,
            ),
            "attic": RepoBinding(
                owner_id=owner,
                project_id=projects["omega"].id,
                slug="attic",
                clone_url="https://github.com/example/attic.git",
                default_branch="main",
                position=0,
            ),
        }
        add(list(repos.values()))

        integrations = {
            "gh-http": Integration(
                owner_id=owner,
                slug="gh-http",
                name="GitHub over HTTPS",
                description="Reads\r\nissues  ",
                kind="platform_mcp",
                provider="github",
                transport={
                    "kind": "http",
                    "url": "https://mcp.example.com/gh",
                    "query_params": {"z": "1", "a": "2"},
                },
            ),
            "local-stdio": Integration(
                owner_id=owner,
                slug="local-stdio",
                name="Local tool",
                kind="sandbox_mcp",
                transport={
                    "kind": "stdio",
                    "command": ["python", "-m", "tool", "on"],
                    "image": "ghcr.io/example/local-tool",
                },
            ),
            "sheets-stdio": Integration(
                owner_id=owner,
                slug="sheets-stdio",
                name="Sheets",
                kind="platform_mcp",
                provider="google",
                transport={"kind": "stdio", "command": ["sheets-server"]},
            ),
            "shared-tool": Integration(
                owner_id=owner,
                slug="shared-tool",
                name="Shared tool",
                kind="platform_mcp",
                is_global=True,
                transport={"kind": "http", "url": "https://mcp.example.com/shared"},
                **_seeded("shared-tool"),
            ),
        }
        add(list(integrations.values()))
        named(integrations, info.definitions)

        credentials = {
            "global": Credential(
                owner_id=owner,
                slug="gh-token",
                scope="global",
                credential_type="api_token",
                integration_id=integrations["gh-http"].id,
                account_id=accounts["gh-bot"].id,
            ),
            "project": Credential(
                owner_id=owner,
                project_id=alpha,
                slug="gh-token",
                scope="project",
                credential_type="github_app",
                account_id=accounts["sheets-robot"].id,
                rotated_at=now - timedelta(days=1),
            ),
            "model": Credential(
                owner_id=owner,
                slug="model-key",
                scope="global",
                credential_type="generic",
            ),
            "deploy-key": Credential(
                owner_id=owner,
                slug="deploy-key",
                scope="global",
                credential_type="ssh_key",
                revoked_at=now - timedelta(days=1),
            ),
            "login-client": Credential(
                owner_id=owner,
                slug="login-client",
                scope="global",
                credential_type="oauth_client",
            ),
        }
        add(list(credentials.values()))
        named(credentials, info.credentials)

        # Definitions with children are added with them: a parent needs its
        # children by the end of the transaction.
        models = {
            "code-writer": LogicalModel(
                owner_id=owner,
                slug="code-writer",
                name="Code writer",
                cache_enabled=False,
            ),
            "base-model": LogicalModel(
                owner_id=owner,
                slug="base-model",
                name="Base",
                is_global=True,
                **_seeded("base-model"),
            ),
        }
        add(list(models.values()))
        named(models, info.definitions)
        add(
            [
                ModelDeployment(
                    owner_id=owner,
                    logical_model_id=models["code-writer"].id,
                    position=0,
                    provider="provider-a",
                    upstream_model="model-1",
                ),
                ModelDeployment(
                    owner_id=owner,
                    logical_model_id=models["code-writer"].id,
                    position=2,
                    provider="provider-b",
                    upstream_model="model-2",
                    api_base="https://llm.example.com/v1",
                    query_params={"api-version": "2024-01", "b": "on"},
                    extra_body={"zeta": 1, "alpha": {"y": [3, 2], "x": None}},
                    cache_enabled=True,
                    credential_id=credentials["model"].id,
                ),
                ModelDeployment(
                    owner_id=owner,
                    logical_model_id=models["code-writer"].id,
                    position=5,
                    provider="provider-c",
                    upstream_model="model-3",
                    cache_enabled=False,
                ),
                ModelDeployment(
                    owner_id=owner,
                    logical_model_id=models["base-model"].id,
                    position=0,
                    provider="provider-a",
                    upstream_model="base",
                ),
            ]
        )

        profiles = {
            "identity": InstructionProfile(
                owner_id=owner,
                slug="identity",
                name="Identity",
                category="identity",
                body="You are careful.\n\n  Indented line\nTab\there\n" + HARD_TEXT,
                seed_key="seed/identity",
                seed_version="1",
                seed_content_hash="0" * 64,
            ),
            "domain": InstructionProfile(
                owner_id=owner,
                slug="domain",
                name="Domain",
                category="domain",
                body="Answer in: " + ", ".join(AMBIGUOUS) + "\n",
            ),
            "habits": InstructionProfile(
                owner_id=owner,
                slug="habits",
                name="Habits",
                category="behaviors",
                is_global=True,
                body="Read first.\n",
                **_seeded("habits"),
            ),
            "imperatives": InstructionProfile(
                owner_id=owner,
                slug="imperatives",
                name="Imperatives",
                category="imperatives",
                body="Never guess.\n",
            ),
        }
        variants = {
            "terse": Variant(
                owner_id=owner, slug="terse", name="Terse", prompt_prefix="Be brief.\n"
            ),
            "verbose": Variant(
                owner_id=owner, slug="verbose", name="Verbose", prompt_prefix="Explain."
            ),
            "plain": Variant(
                owner_id=owner,
                slug="plain",
                name="Plain",
                is_global=True,
                prompt_prefix="Use plain words.",
                **_seeded("plain"),
            ),
        }
        add([*profiles.values(), *variants.values()])
        named(profiles, info.definitions)
        named(variants, info.definitions)

        agents = {
            "base-agent": Agent(
                owner_id=owner,
                slug="base-agent",
                name="Helper",
                is_global=True,
                logical_model_id=models["code-writer"].id,
                default_tool_scope={"tools": ["gh-http/read@1", "gh-http/write@1"]},
                **_seeded("base-agent"),
            ),
            "reviewer": Agent(
                owner_id=owner,
                slug="reviewer",
                name="Reviewer",
                logical_model_id=models["code-writer"].id,
                default_tool_scope={"tools": ["gh-http/read@1"]},
            ),
        }
        add(list(agents.values()))
        add(
            [
                Agent(
                    owner_id=owner,
                    slug="custom-agent",
                    name="Helper",
                    overrides_id=agents["base-agent"].id,
                    logical_model_id=models["code-writer"].id,
                    default_tool_scope={
                        "tools": ["gh-http/read@1", "platform/run_bash@1"]
                    },
                )
            ]
        )
        info.definitions["base-agent"] = agents["base-agent"].id
        info.definitions["reviewer"] = agents["reviewer"].id
        add(
            [
                AgentInstructionProfile(
                    owner_id=owner,
                    agent_id=agents["reviewer"].id,
                    instruction_profile_id=profiles["domain"].id,
                    priority=1,
                    position=0,
                ),
                AgentInstructionProfile(
                    owner_id=owner,
                    agent_id=agents["reviewer"].id,
                    instruction_profile_id=profiles["identity"].id,
                    priority=-5,
                    position=3,
                ),
                AgentVariant(
                    owner_id=owner,
                    agent_id=agents["reviewer"].id,
                    variant_id=variants["verbose"].id,
                ),
                AgentVariant(
                    owner_id=owner,
                    agent_id=agents["reviewer"].id,
                    variant_id=variants["terse"].id,
                ),
            ]
        )

        blocks = {
            "ask": Block(
                owner_id=owner,
                slug="ask",
                name="Ask",
                block_kind="llm",
                agent_id=agents["reviewer"].id,
                contract={
                    "inputs": {
                        "type": "object",
                        "properties": {"q": {"type": "string"}},
                    },
                    "outputs": {"type": "object"},
                },
                override_logical_model_id=models["code-writer"].id,
                override_instructions="Do it.\n",
            ),
            "lint": Block(
                owner_id=owner,
                slug="lint",
                name="Lint",
                block_kind="deterministic",
                contract={
                    "inputs": {},
                    "outputs": {"zz": 1, "aa": 2},
                    "required_inputs": ["b", "a"],
                },
                command=["make", "lint", "--on"],
                workspace_mode="rw",
                inline_script="echo hi  \n",
            ),
            "decide": Block(
                owner_id=owner,
                slug="decide",
                name="Decide",
                block_kind="decision",
                contract={"inputs": {}, "outputs": {}},
            ),
            "format": Block(
                owner_id=owner,
                slug="format",
                name="Format",
                block_kind="deterministic",
                is_global=True,
                contract={"inputs": {}, "outputs": {}},
                command=["make", "format"],
                **_seeded("format"),
            ),
        }
        add(list(blocks.values()))
        named(blocks, info.definitions)
        add(
            [
                BlockIntegrationRequirement(
                    owner_id=owner,
                    block_id=blocks["ask"].id,
                    name="local-stdio",
                    integration_id=integrations["local-stdio"].id,
                ),
                BlockIntegrationRequirement(
                    owner_id=owner,
                    block_id=blocks["ask"].id,
                    name="gh-http",
                    integration_id=integrations["gh-http"].id,
                ),
                # One integration required twice, under two names.
                BlockIntegrationRequirement(
                    owner_id=owner,
                    block_id=blocks["ask"].id,
                    name="a-tracker",
                    integration_id=integrations["gh-http"].id,
                    access="change",
                ),
            ]
        )

        parent = Workflow(owner_id=owner, slug="a-parent", name="Parent")
        child = Workflow(owner_id=owner, slug="z-child", name="Child")
        shared = Workflow(
            owner_id=owner,
            slug="shared-flow",
            name="Shared flow",
            is_global=True,
            **_seeded("shared-flow"),
        )
        add([parent, child, shared])
        info.definitions["a-parent"] = parent.id
        info.definitions["z-child"] = child.id
        nodes = {
            "start": WorkflowNode(
                owner_id=owner,
                workflow_id=parent.id,
                node_key="start",
                node_kind="block",
                block_id=blocks["ask"].id,
                parameter_overrides={
                    "temperature": 0.25,
                    "stop": ["a", "b"],
                    "big": 1e20,
                },
            ),
            "nested": WorkflowNode(
                owner_id=owner,
                workflow_id=parent.id,
                node_key="nested",
                node_kind="workflow",
                child_workflow_id=child.id,
            ),
            "end": WorkflowNode(
                owner_id=owner,
                workflow_id=parent.id,
                node_key="end",
                node_kind="block",
                block_id=blocks["decide"].id,
            ),
            "only": WorkflowNode(
                owner_id=owner,
                workflow_id=child.id,
                node_key="only",
                node_kind="block",
                block_id=blocks["lint"].id,
            ),
            "shared": WorkflowNode(
                owner_id=owner,
                workflow_id=shared.id,
                node_key="only",
                node_kind="block",
                block_id=blocks["format"].id,
            ),
        }
        add(list(nodes.values()))
        add(
            [
                WorkflowEdge(
                    owner_id=owner,
                    workflow_id=parent.id,
                    from_node_id=nodes["start"].id,
                    to_node_id=nodes["nested"].id,
                    condition="output.ok == 'yes'",
                    position=0,
                ),
                WorkflowEdge(
                    owner_id=owner,
                    workflow_id=parent.id,
                    from_node_id=nodes["start"].id,
                    to_node_id=nodes["end"].id,
                    position=3,
                ),
                WorkflowEdge(
                    owner_id=owner,
                    workflow_id=parent.id,
                    from_node_id=nodes["nested"].id,
                    to_node_id=nodes["end"].id,
                    position=1,
                ),
            ]
        )

        batteries = {
            "reader": OpenappaBattery(
                owner_id=owner,
                slug="reader",
                name="Reader",
                is_global=True,
                integration_id=integrations["gh-http"].id,
                **_seeded("reader"),
            )
        }
        policies = {
            "base-policy": OpenappaPolicy(
                owner_id=owner,
                slug="base-policy",
                name="Base policy",
                layer="global_base",
                is_global=True,
                **_seeded("base-policy"),
            ),
            "agent-policy": OpenappaPolicy(
                owner_id=owner,
                slug="agent-policy",
                name="Agent policy",
                layer="agent_override",
                agent_id=agents["reviewer"].id,
            ),
        }
        add([*batteries.values(), *policies.values()])
        info.definitions["base-policy"] = policies["base-policy"].id
        info.definitions["agent-policy"] = policies["agent-policy"].id
        info.definitions["reader"] = batteries["reader"].id
        add(
            [
                OpenappaPolicyRevision(
                    owner_id=owner,
                    policy_id=policies["base-policy"].id,
                    revision=1,
                    toml_source=SOURCE,
                    toml_sha256=_sha(SOURCE),
                ),
                OpenappaBatteryRevision(
                    owner_id=owner,
                    battery_id=batteries["reader"].id,
                    revision=1,
                    toml_source="x = 1\n",
                    toml_sha256=_sha("x = 1\n"),
                    published_by_user_id=users["carol"].id,
                    published_at=now - timedelta(seconds=30),
                ),
            ]
        )
        # A later revision is a later statement: the revision trigger reads the
        # rows that earlier statements wrote.
        add(
            [
                OpenappaPolicyRevision(
                    owner_id=owner,
                    policy_id=policies["base-policy"].id,
                    revision=2,
                    toml_source='title = "two"\n',
                    toml_sha256=_sha('title = "two"\n'),
                    published_by_user_id=users["carol"].id,
                    published_at=now - timedelta(seconds=10),
                )
            ]
        )

        # An override of one global definition per kind. The agents have theirs above.
        custom_model = LogicalModel(
            owner_id=owner,
            slug="custom-model",
            name=models["base-model"].name,
            overrides_id=models["base-model"].id,
        )
        custom_flow = Workflow(
            owner_id=owner,
            slug="custom-flow",
            name=shared.name,
            overrides_id=shared.id,
        )
        add(
            [
                custom_model,
                custom_flow,
                Integration(
                    owner_id=owner,
                    slug="custom-tool",
                    name=integrations["shared-tool"].name,
                    overrides_id=integrations["shared-tool"].id,
                    kind="sandbox_mcp",
                    transport={"kind": "stdio", "command": ["tool"]},
                ),
                InstructionProfile(
                    owner_id=owner,
                    slug="custom-habits",
                    name=profiles["habits"].name,
                    overrides_id=profiles["habits"].id,
                    category="tools",
                    body="Prefer the project's own tools.\n",
                ),
                Variant(
                    owner_id=owner,
                    slug="custom-plain",
                    name=variants["plain"].name,
                    overrides_id=variants["plain"].id,
                    prompt_prefix="Use short words.",
                ),
                Block(
                    owner_id=owner,
                    slug="custom-format",
                    name=blocks["format"].name,
                    overrides_id=blocks["format"].id,
                    block_kind="deterministic",
                    contract={"inputs": {}, "outputs": {}},
                    command=["make", "format-all"],
                ),
                OpenappaBattery(
                    owner_id=owner,
                    slug="custom-reader",
                    name=batteries["reader"].name,
                    overrides_id=batteries["reader"].id,
                    integration_id=integrations["gh-http"].id,
                ),
                OpenappaPolicy(
                    owner_id=owner,
                    slug="custom-policy",
                    name=policies["base-policy"].name,
                    overrides_id=policies["base-policy"].id,
                    layer="project_override",
                ),
            ]
        )
        add(
            [
                ModelDeployment(
                    owner_id=owner,
                    logical_model_id=custom_model.id,
                    position=0,
                    provider="provider-b",
                    upstream_model="base",
                ),
                WorkflowNode(
                    owner_id=owner,
                    workflow_id=custom_flow.id,
                    node_key="only",
                    node_kind="block",
                    block_id=blocks["lint"].id,
                ),
            ]
        )

        # One binding per binding table, each with a guarded config.
        subjects: dict[str, Any] = {
            "integrations": integrations["gh-http"],
            "logical_models": models["code-writer"],
            "instruction_profiles": profiles["identity"],
            "variants": variants["terse"],
            "agents": agents["reviewer"],
            "blocks": blocks["ask"],
            "workflows": parent,
            "openappa_policies": policies["base-policy"],
            "openappa_batteries": batteries["reader"],
        }
        binding_rows: list[Any] = []
        binding_classes: dict[str, Any] = dict(BINDING_ENTITIES)
        for entity, cls in binding_classes.items():
            row = cls(
                owner_id=owner,
                project_id=alpha,
                auto_created=entity == "agents",
            )
            setattr(row, entity_column(cls.__tablename__), subjects[entity].id)
            if entity == "integrations":
                row.name = default_binding_name(integrations["gh-http"].slug)
                row.account_id = accounts["gh-bot"].id
                row.credential_id = credentials["global"].id
                row.config = {
                    "settings": {"zeta": "z", "alpha": ["a", "b"], "on": True}
                }
            binding_rows.append(row)
            other = cls(
                owner_id=owner,
                project_id=projects["omega"].id,
                auto_created=entity != "agents",
            )
            # A model without a credential, so that ``omega`` is granted none.
            subject = {**subjects, "logical_models": models["base-model"]}[entity]
            setattr(other, entity_column(cls.__tablename__), subject.id)
            if entity == "integrations":
                other.name = default_binding_name(subject.slug)
            binding_rows.append(other)
        # A tool in the sandbox takes no account and no credential.
        local = binding_classes["integrations"](
            owner_id=owner,
            project_id=alpha,
            auto_created=False,
        )
        local.name = default_binding_name(integrations["local-stdio"].slug)
        local.integration_id = integrations["local-stdio"].id
        binding_rows.append(local)
        # This binding uses the project credential of the same slug as the global one.
        sheets = binding_classes["integrations"](
            owner_id=owner,
            project_id=alpha,
            auto_created=False,
        )
        sheets.name = default_binding_name(integrations["sheets-stdio"].slug)
        sheets.integration_id = integrations["sheets-stdio"].id
        sheets.account_id = accounts["sheets-robot"].id
        sheets.credential_id = credentials["project"].id
        binding_rows.append(sheets)
        # One integration bound twice in a project, under two names.
        tracker = binding_classes["integrations"](
            owner_id=owner,
            project_id=alpha,
            auto_created=False,
        )
        tracker.name = "a-tracker"
        tracker.access = "change"
        tracker.integration_id = integrations["gh-http"].id
        tracker.account_id = accounts["gh-bot"].id
        tracker.credential_id = credentials["global"].id
        binding_rows.append(tracker)
        # A second account of that integration, of another area and not yet connected.
        personal = binding_classes["integrations"](
            owner_id=owner,
            project_id=alpha,
            auto_created=False,
        )
        personal.name = "gh-personal"
        personal.integration_id = integrations["gh-http"].id
        personal.account_id = accounts["gh-bob"].id
        binding_rows.append(personal)
        add(binding_rows)

        profile = ProjectRiskProfile(
            owner_id=owner,
            project_id=alpha,
            profile_version=1,
            prescan_facts={"detected_surfaces": ["web", "api"], "ci_maturity": "basic"},
            inferred_floor_tier="T1",
            audience=enums.AUDIENCE.values[1],
            financial_compliance=enums.FINANCIAL_COMPLIANCE.values[0],
            fips199=enums.FIPS199.values[0],
            safety_nets=enums.SAFETY_NETS.values[0],
            verification_oracle=enums.VERIFICATION_ORACLE.values[0],
            landing_posture=enums.LANDING_POSTURE.values[0],
            answered_by_user_id=users["alice"].id,
            override_tier="T0",
            override_justification="Prototype only.\n",
            overridden_by_user_id=users["alice"].id,
            override_attested_at=now - timedelta(minutes=1),
            override_expires_at=now + timedelta(days=30),
            error_budget_policy={"window": "30d", "budget": 0.001},
        )
        add([profile])
        add(
            [
                PathZoneOverride(
                    owner_id=owner,
                    project_id=alpha,
                    risk_profile_id=profile.id,
                    repo_binding_id=repos["docs"].id,
                    path_glob="docs/**",
                    tier="T0",
                    position=0,
                    justification="Text only.\n",
                    attested_by_user_id=users["alice"].id,
                    attested_at=now - timedelta(minutes=1),
                    expires_at=now + timedelta(days=30),
                ),
                PathZoneOverride(
                    owner_id=owner,
                    project_id=alpha,
                    risk_profile_id=profile.id,
                    repo_binding_id=repos["app"].id,
                    path_glob="src/auth/**",
                    tier="T3",
                    position=4,
                ),
            ]
        )

        # Three more profiles. A version follows the one before it in a later statement.
        answers = (
            # floor, override and one position in each answer's list of values
            ("T0", None, (0, 1, 1, 1, 1, 1)),
            ("T2", "T1", (2, 2, 1, 2, 1, 2)),
            ("T3", "T2", (3, 3, 2, 3, 2, 3)),
        )
        for version, (floor, override, picks) in enumerate(answers, start=1):
            audience, compliance, fips199, nets, oracle, posture = picks
            attested: dict[str, Any] = {}
            if override is not None:
                attested = {
                    "override_tier": override,
                    "override_justification": "Not in use.\n",
                    "overridden_by_user_id": users["alice"].id,
                    "override_attested_at": now - timedelta(minutes=1),
                    "override_expires_at": now + timedelta(days=30),
                }
            versioned = ProjectRiskProfile(
                owner_id=owner,
                project_id=projects["omega"].id,
                profile_version=version,
                prescan_facts={},
                inferred_floor_tier=floor,
                audience=enums.AUDIENCE.values[audience],
                financial_compliance=enums.FINANCIAL_COMPLIANCE.values[compliance],
                fips199=enums.FIPS199.values[fips199],
                safety_nets=enums.SAFETY_NETS.values[nets],
                verification_oracle=enums.VERIFICATION_ORACLE.values[oracle],
                landing_posture=enums.LANDING_POSTURE.values[posture],
                answered_by_user_id=users["alice"].id,
                **attested,
            )
            add([versioned])
            if version == 1:
                add(
                    [
                        PathZoneOverride(
                            owner_id=owner,
                            project_id=projects["omega"].id,
                            risk_profile_id=versioned.id,
                            repo_binding_id=repos["attic"].id,
                            path_glob=f"{tier}/**",
                            tier=tier,
                            position=position,
                        )
                        for position, tier in enumerate(("T1", "T2"))
                    ]
                )
        # The ORM always inserts version 1, which is the default.
        session.flush()
        for table in Base.metadata.sorted_tables:
            if "version" in table.c:
                session.execute(update(table).values(version=2))
        session.commit()
    return info
