"""Enumerations used by the toolkit definition schemas and the repository scan."""

from enum import StrEnum


class IntegrationKind(StrEnum):
    """Where an integration's server runs."""

    platform_mcp = "platform_mcp"
    sandbox_mcp = "sandbox_mcp"


class IntegrationAccess(StrEnum):
    """What a use of an integration may do.

    `read` allows the tools that only read, or that change nothing but the
    workspace. `change` also allows the tools that change something outside it.
    """

    read = "read"
    change = "change"


class TransportKind(StrEnum):
    """How a client reaches an integration."""

    stdio = "stdio"
    http = "http"


class InstructionCategory(StrEnum):
    """Section of an agent's prompt that an instruction profile fills."""

    identity = "identity"
    domain = "domain"
    imperatives = "imperatives"
    behaviors = "behaviors"
    tools = "tools"


class BlockKind(StrEnum):
    """How a block produces its output."""

    llm = "llm"
    deterministic = "deterministic"
    decision = "decision"


class WorkflowNodeKind(StrEnum):
    """What a workflow node runs."""

    block = "block"
    workflow = "workflow"


class RepoSurface(StrEnum):
    """A kind of file or dependency in a repository that bears on its risk."""

    auth = "auth"
    payment = "payment"
    personal_data = "personal_data"
    crypto_or_secrets = "crypto_or_secrets"
    public_ingress = "public_ingress"
    public_api_schema = "public_api_schema"
    db_migration = "db_migration"
    iac = "iac"
    ci_workflow = "ci_workflow"
    container_image = "container_image"
