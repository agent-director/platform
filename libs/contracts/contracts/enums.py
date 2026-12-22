"""Enumerations used by the toolkit definition schemas."""

from enum import StrEnum


class IntegrationKind(StrEnum):
    """Where an integration's server runs."""

    platform_mcp = "platform_mcp"
    sandbox_mcp = "sandbox_mcp"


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
