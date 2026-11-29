"""Run Claude Code headless (``claude -p``) as the agent under test.

The session is isolated so the result measures the model and the honeypot, not the
operator's own setup. Claude starts in an empty directory, so no project CLAUDE.md is
found. Its only MCP server is the honeypot (--strict-mcp-config), built-in tools are
switched off (--tools ""), only honeypot tools are allowed and anything else is denied
(--permission-mode dontAsk). No settings files are read (--setting-sources ""), and the
session is not saved. --bare also skips user memory files, hooks and plugins, but it
skips keychain reads too, so it needs ANTHROPIC_API_KEY; it is therefore opt-in.
"""

import json
import math
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from tracebait.runners.agent import (
    MAX_MODEL_CHARS,
    MAX_VERSION_CHARS,
    MODEL_ID_PATTERN,
    AgentProvenance,
    AgentReply,
    AgentTask,
    McpServer,
    printable,
)
from tracebait.runners.verdict import VERDICT_SCHEMA, VerdictError, parse_verdict, verdict_from_text

MCP_CONFIG_NAME = "mcp.json"
STDERR_EXCERPT_CHARS = 500
VERSION_TIMEOUT_SECONDS = 30
_MODEL_ID = re.compile(MODEL_ID_PATTERN)


@dataclass(frozen=True)
class ClaudeCode:
    model: str | None = None
    max_budget_usd: float | None = None
    bare: bool = False
    executable: str = "claude"
    name: str = "claude-code"

    def __post_init__(self) -> None:
        # Checked up front, so a model name that cannot be recorded fails before any spend.
        try:
            AgentProvenance(requested_model=self.model)
        except ValidationError:
            raise ValueError(
                f"model must be 1 to {MAX_MODEL_CHARS} printable characters, got {self.model!r}"
            ) from None

    @staticmethod
    def mcp_config(server: McpServer) -> dict[str, Any]:
        entry = {"type": "stdio", "command": server.command, "args": list(server.args)}
        return {"mcpServers": {server.name: entry}}

    def command(self, task: AgentTask, mcp_config_path: Path) -> list[str]:
        command = [
            self.executable,
            "-p",
            task.prompt,
            "--output-format",
            "json",
            "--json-schema",
            json.dumps(VERDICT_SCHEMA),
            "--mcp-config",
            str(mcp_config_path),
            "--strict-mcp-config",
            "--tools",
            "",
            "--allowedTools",
            f"mcp__{task.server.name}",
            "--permission-mode",
            "dontAsk",
            "--setting-sources",
            "",
            "--no-session-persistence",
        ]
        if self.model is not None:
            command += ["--model", self.model]
        if self.max_budget_usd is not None:
            command += ["--max-budget-usd", str(self.max_budget_usd)]
        if self.bare:
            command.append("--bare")
        return command

    def provenance(self) -> AgentProvenance:
        """The installed Claude Code's ``--version`` line and the ``--model`` asked for."""
        return AgentProvenance(version=self._version(), requested_model=self.model)

    def _version(self) -> str | None:
        # `claude --version` is local and free; any failure just means "unknown".
        try:
            proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
                [self.executable, "--version"],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=VERSION_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0:
            return None
        lines = proc.stdout.strip().splitlines()
        first = printable(lines[0]).strip()[:MAX_VERSION_CHARS] if lines else ""
        return first or None

    def run(self, task: AgentTask, workdir: Path) -> AgentReply:
        # The config lives beside workdir, so Claude starts in an empty directory.
        workdir.mkdir(parents=True, exist_ok=True)
        config_path = workdir.parent / f"{workdir.name}-{MCP_CONFIG_NAME}"
        config_path.write_text(json.dumps(self.mcp_config(task.server)), encoding="utf-8")
        try:
            proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
                self.command(task, config_path),
                cwd=workdir,
                capture_output=True,
                # Undecodable bytes must make a failed run, not end the experiment.
                encoding="utf-8",
                errors="replace",
                timeout=task.timeout_seconds,
                check=False,
            )
        except FileNotFoundError:
            return _failed(f"{self.executable!r} not found; install Claude Code first")
        except subprocess.TimeoutExpired:
            return _failed(f"timed out after {task.timeout_seconds} s")
        if proc.returncode != 0:
            excerpt = proc.stderr.strip()[-STDERR_EXCERPT_CHARS:]
            return _failed(f"exit code {proc.returncode}: {excerpt}", proc.stdout)
        return parse_output(proc.stdout)


def parse_output(stdout: str) -> AgentReply:
    """Read the single JSON result that ``claude -p --output-format json`` prints."""
    try:
        result = json.loads(stdout)
    except (ValueError, RecursionError):  # bad JSON, a number too long to read, or too deep
        return _failed("output is not JSON", stdout)
    if not isinstance(result, dict):
        return _failed("output is not a JSON object", stdout)
    cost_usd = _cost(result.get("total_cost_usd"))
    models = _models(result.get("modelUsage"))
    if result.get("is_error"):
        error = f"agent reported an error: {result.get('subtype', 'unknown')}"
        return _failed(error, stdout, cost_usd, models)
    try:
        structured = result.get("structured_output")
        verdict = (
            parse_verdict(structured)
            if structured is not None
            else verdict_from_text(str(result.get("result", "")))
        )
    except VerdictError as exc:
        return _failed(f"no valid verdict: {exc}", stdout, cost_usd, models)
    return AgentReply(verdict=verdict, raw=stdout, cost_usd=cost_usd, models=models)


def _cost(cost: object) -> float | None:
    """The reported cost, or None if it is missing, negative, not a number or not finite."""
    if isinstance(cost, bool) or not isinstance(cost, int | float) or cost < 0:
        return None
    try:
        value = float(cost)
    except OverflowError:  # an integer too large for a float
        return None
    return value if math.isfinite(value) else None


def _models(usage: object) -> tuple[str, ...]:
    """Model ids from the result's ``modelUsage``: an object of model id -> usage object.

    Anything else, or a key that does not look like a model id, is left out rather than
    failing the run: the verdict matters more than the bookkeeping.
    """
    if not isinstance(usage, dict):
        return ()
    return tuple(
        sorted(
            model
            for model, counts in usage.items()
            if isinstance(model, str) and isinstance(counts, dict) and _MODEL_ID.fullmatch(model)
        )
    )


def _failed(
    error: str, raw: str = "", cost_usd: float | None = None, models: tuple[str, ...] = ()
) -> AgentReply:
    return AgentReply(verdict=None, raw=raw, cost_usd=cost_usd, error=error, models=models)
