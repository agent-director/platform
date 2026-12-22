"""The Nexus service contract: operation names and their input and output types.

Callers import this module to build a Nexus client. Keep it free of anything that does
I/O, because workflow code imports it too.
"""

from dataclasses import dataclass

import nexusrpc


@dataclass
class SummarizeInput:
    text: str


@dataclass
class SummarizeOutput:
    summary: str


@nexusrpc.service
class ToolkitService:
    summarize: nexusrpc.Operation[SummarizeInput, SummarizeOutput]
