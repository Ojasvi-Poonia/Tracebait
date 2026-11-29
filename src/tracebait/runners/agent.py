"""The contract between an experiment and the agent under test."""

from pathlib import Path
from typing import Annotated, Protocol, runtime_checkable

from pydantic import AfterValidator, Field, StringConstraints

from tracebait.models import FrozenModel, UnicodeText, Verdict

# Model ids as Claude Code reports them: API ids ("claude-sonnet-4-5"), context variants
# ("claude-sonnet-4-5[1m]") and cloud-provider ids ("us.anthropic.claude-...-v1:0").
MODEL_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:@/\[\]-]{0,127}$"
MAX_VERSION_CHARS = 100
MAX_MODEL_CHARS = 200
MAX_COMMAND_ARGS = 100
MAX_COMMAND_ARG_CHARS = 1000

ModelId = Annotated[str, StringConstraints(pattern=MODEL_ID_PATTERN)]


def _printable(text: str) -> str:
    # Provenance is echoed to terminals and reports: no escapes, controls or line breaks.
    if not text.isprintable():
        raise ValueError("text must be printable (no control characters or line breaks)")
    return text


def printable(text: str) -> str:
    """``text`` with every character that is not printable removed."""
    return "".join(char for char in text if char.isprintable())


PrintableText = Annotated[UnicodeText, AfterValidator(_printable)]


class McpServer(FrozenModel):
    """How the agent starts the honeypot: a stdio MCP server command."""

    name: str = Field(pattern=r"^[a-z][a-z0-9-]{0,63}$")
    command: str = Field(min_length=1)
    args: tuple[str, ...] = ()


class AgentTask(FrozenModel):
    prompt: str = Field(min_length=1)
    server: McpServer
    timeout_seconds: int = Field(default=600, gt=0)


class AgentReply(FrozenModel):
    """What came back: a verdict, or the reason there is none."""

    verdict: Verdict | None
    raw: str  # the agent's final output, kept for review
    cost_usd: float | None = Field(default=None, ge=0)
    error: str | None = None
    models: tuple[ModelId, ...] = ()  # the model ids that served the run, if reported


class AgentProvenance(FrozenModel):
    """Which build of the agent ran, and which model it was asked to use.

    ``command`` is for agents launched from a command template (``tracebait run
    --agent-command``): the argv with its ``{placeholders}`` unfilled, so a reader can
    rerun the experiment. It is left out of the saved JSON when there is none.
    """

    version: (
        Annotated[PrintableText, StringConstraints(min_length=1, max_length=MAX_VERSION_CHARS)]
        | None
    ) = None
    requested_model: (  # None: the agent's default model
        Annotated[PrintableText, StringConstraints(min_length=1, max_length=MAX_MODEL_CHARS)] | None
    ) = None
    command: (
        Annotated[
            tuple[
                Annotated[PrintableText, StringConstraints(max_length=MAX_COMMAND_ARG_CHARS)], ...
            ],
            Field(min_length=1, max_length=MAX_COMMAND_ARGS),
        ]
        | None
    ) = Field(default=None, exclude_if=lambda value: value is None)


class Agent(Protocol):
    @property
    def name(self) -> str:
        """Short label for results, e.g. "claude-code"."""
        ...

    def run(self, task: AgentTask, workdir: Path) -> AgentReply:
        """Run one triage session in ``workdir`` (an existing, empty directory).

        Failures are reported in AgentReply.error, not raised, so one bad run does not
        end an experiment.
        """
        ...


@runtime_checkable
class ReportsProvenance(Protocol):
    """Optional for agents: those that can say which build and model they are."""

    def provenance(self) -> AgentProvenance:
        """The agent's build and requested model. Must not raise or start a session."""
        ...
