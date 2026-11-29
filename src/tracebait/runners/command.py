"""Run any agent that can be launched as a command and speaks MCP over stdio.

The user supplies a command template: a list of argv strings with ``{placeholders}``.
Per run, the sandbox beside the empty working directory gets an MCP config naming the
honeypot, the task prompt and the verdict schema, and each placeholder is replaced with
its value inside one argv element. The command is never passed to a shell, so a prompt
(or a log field a model repeats into one) cannot become a command. ``{{`` and ``}}`` are
literal braces. The verdict is read from the command's stdout.

Isolation is the user's job: unlike the Claude Code runner, nothing here can switch off
another agent's tools, memory or network.
"""

import json
import re
import string
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from tracebait.runners.agent import (
    MAX_COMMAND_ARG_CHARS,
    MAX_COMMAND_ARGS,
    MAX_VERSION_CHARS,
    AgentProvenance,
    AgentReply,
    AgentTask,
)
from tracebait.runners.claude_code import MCP_CONFIG_NAME, STDERR_EXCERPT_CHARS, ClaudeCode
from tracebait.runners.verdict import VERDICT_SCHEMA, verdict_from_text

PLACEHOLDERS = (
    "prompt",
    "prompt_file",
    "mcp_config",
    "server_command",
    "server_args_json",
    "verdict_schema",
    "workdir",
)
# At least one is needed, or the agent has no way to find the honeypot and every run is wasted.
HONEYPOT_PLACEHOLDERS = ("mcp_config", "server_command", "server_args_json")
PROMPT_PLACEHOLDERS = ("prompt", "prompt_file")
NO_PROMPT_WARNING = (
    "the agent command has no {prompt} or {prompt_file}, so the agent is not given the task;"
    " continuing in case it has its own built-in task"
)
DEFAULT_NAME = "custom"
_NAME = re.compile(r"[a-z][a-z0-9-]{0,63}")
PROMPT_NAME = "prompt.txt"
SCHEMA_NAME = "verdict-schema.json"


def _known() -> str:
    return ", ".join(f"{{{name}}}" for name in PLACEHOLDERS)


def _parse(element: str) -> list[tuple[str, str | None]]:
    """(literal text, placeholder name or None) pieces of one argv element.

    Only plain ``{name}`` fields are accepted: no attribute, index, conversion or format
    forms, so a template can never reach into an object. A bad element raises ValueError.
    """
    try:
        parsed = list(string.Formatter().parse(element))
    except ValueError as exc:
        raise ValueError(
            f"unbalanced brace in {element!r} ({exc}); write {{{{ and }}}} for literal braces"
        ) from None
    pieces: list[tuple[str, str | None]] = []
    for literal, field, spec, conversion in parsed:
        if field is not None and field not in PLACEHOLDERS:
            raise ValueError(f"unknown placeholder {{{field}}} in {element!r}; known: {_known()}")
        if spec or conversion:
            raise ValueError(
                f"placeholder {{{field}}} in {element!r} takes no format or conversion; "
                f"write it exactly as {{{field}}}"
            )
        pieces.append((literal, field))
    return pieces


def _fill(pieces: list[tuple[str, str | None]], values: Mapping[str, str]) -> str:
    # Values are inserted as they are and never scanned again, so a prompt that happens to
    # contain "{workdir}" stays as written.
    return "".join(literal + (values[field] if field else "") for literal, field in pieces)


@dataclass(frozen=True)
class CommandAgent:
    command: tuple[str, ...]
    name: str = DEFAULT_NAME
    version: str | None = None  # as the user states it; the harness cannot ask a custom agent

    def __post_init__(self) -> None:
        # Everything is checked up front, so a bad template fails before any run starts.
        if not self.command:
            raise ValueError("agent command is empty")
        if not _NAME.fullmatch(self.name):
            raise ValueError(f"agent name must be a slug like 'my-agent', got {self.name!r}")
        for element in self.command:
            _parse(element)
        if any(field for _, field in _parse(self.command[0])):
            raise ValueError("the executable (first element) cannot contain a placeholder")
        if not self._uses(HONEYPOT_PLACEHOLDERS):
            raise ValueError(
                "the agent command gives the agent no way to reach the honeypot; include "
                + ", ".join(f"{{{name}}}" for name in HONEYPOT_PLACEHOLDERS)
                + " (at least one)"
            )
        try:
            AgentProvenance(version=self.version)
        except ValidationError:
            raise ValueError(
                f"agent version must be 1 to {MAX_VERSION_CHARS} printable characters"
            ) from None
        try:
            AgentProvenance(command=self.command)
        except ValidationError:
            raise ValueError(
                f"agent command must have 1 to {MAX_COMMAND_ARGS} elements of at most "
                f"{MAX_COMMAND_ARG_CHARS} printable characters (no line breaks or tabs; put a "
                "long program in a script file)"
            ) from None

    def _uses(self, names: tuple[str, ...]) -> bool:
        return any(field in names for element in self.command for _, field in _parse(element))

    def warnings(self) -> tuple[str, ...]:
        """Things worth telling the user before any run starts; none stop the run."""
        return () if self._uses(PROMPT_PLACEHOLDERS) else (NO_PROMPT_WARNING,)

    def provenance(self) -> AgentProvenance:
        """The command template (placeholders unfilled) and the user's version string."""
        return AgentProvenance(version=self.version, command=self.command)

    def run(self, task: AgentTask, workdir: Path) -> AgentReply:
        # The files live beside workdir, so the agent starts in an empty directory.
        workdir.mkdir(parents=True, exist_ok=True)
        argv = self._argv(self._write_files(task, workdir), task, workdir)
        try:
            proc = subprocess.run(  # noqa: S603 - argv list, no shell
                argv,
                cwd=workdir,
                capture_output=True,
                stdin=subprocess.DEVNULL,
                # Undecodable bytes must make a failed run, not end the experiment.
                encoding="utf-8",
                errors="replace",
                timeout=task.timeout_seconds,
                check=False,
            )
        except FileNotFoundError:
            return _failed(f"{argv[0]!r} not found; check the --agent-command executable")
        except subprocess.TimeoutExpired:
            return _failed(f"timed out after {task.timeout_seconds} s")
        except OSError as exc:
            return _failed(f"cannot run {argv[0]!r}: {exc.strerror or exc}")
        if proc.returncode != 0:
            excerpt = proc.stderr.strip()[-STDERR_EXCERPT_CHARS:]
            return _failed(f"exit code {proc.returncode}: {excerpt}", proc.stdout)
        try:
            verdict = verdict_from_text(proc.stdout)
        except ValueError as exc:  # VerdictError, or a fenced block that is not JSON
            return _failed(f"no valid verdict: {exc}", proc.stdout)
        return AgentReply(verdict=verdict, raw=proc.stdout)

    def _write_files(self, task: AgentTask, workdir: Path) -> dict[str, str]:
        def put(suffix: str, text: str) -> str:
            path = workdir.parent / f"{workdir.name}-{suffix}"
            path.write_text(text, encoding="utf-8")
            return str(path)

        return {
            "mcp_config": put(MCP_CONFIG_NAME, json.dumps(ClaudeCode.mcp_config(task.server))),
            "prompt_file": put(PROMPT_NAME, task.prompt),
            "verdict_schema": put(SCHEMA_NAME, json.dumps(VERDICT_SCHEMA)),
        }

    def _argv(self, files: dict[str, str], task: AgentTask, workdir: Path) -> list[str]:
        values = {
            **files,
            "prompt": task.prompt,
            "server_command": task.server.command,
            "server_args_json": json.dumps(list(task.server.args)),
            "workdir": str(workdir),
        }
        return [_fill(_parse(element), values) for element in self.command]


def _failed(error: str, raw: str = "") -> AgentReply:
    return AgentReply(verdict=None, raw=raw, error=error)
