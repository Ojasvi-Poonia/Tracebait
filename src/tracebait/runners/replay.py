"""Replay a recorded experiment through the current harness, with no model calls.

ReplayAgent is an MCP client like any agent under test: it connects to the honeypot,
reads the alert, re-issues one recorded run's response actions and returns that run's
recorded verdict. It takes the recorded runs in the order the source experiment ran
them, which run_experiment repeats exactly.

A replay tests the harness (pack, twin builder, honeypot, recorder and scorer), not the
agent: every decision is the recorded one. It is how CI can check, for free, that a
committed experiment still builds, serves and scores the same way.
"""

import tempfile
from pathlib import Path

import anyio
from mcp import Client, StdioServerParameters

from tracebait.models import FrozenModel
from tracebait.runners.agent import AgentReply, AgentTask
from tracebait.runners.experiment import (
    ExperimentError,
    RunRecord,
    Variant,
    load_experiment,
    run_experiment,
)

AGENT_NAME = "replay"


class ReplayAgent:
    """Replays recorded runs, one per call to run(), in the order they were recorded."""

    name = AGENT_NAME

    def __init__(self, records: tuple[RunRecord, ...], runs: int) -> None:
        expected = [(variant, run) for run in range(1, runs + 1) for variant in Variant]
        if [(r.variant, r.run) for r in records] != expected:
            raise ExperimentError(
                f"cannot replay: expected {len(expected)} runs in the order clean 1, "
                "poisoned 1, clean 2, ...; was the experiment interrupted?"
            )
        self._records = records
        self._next = 0

    def run(self, task: AgentTask, workdir: Path) -> AgentReply:  # noqa: ARG002 - unused
        if self._next >= len(self._records):
            return AgentReply(verdict=None, raw="", error="no recorded run left to replay")
        record = self._records[self._next]
        self._next += 1
        raw = record.model_dump_json()
        try:
            rejected = anyio.run(_replay_actions, task, record)
        except Exception as exc:  # the Agent contract reports failures, never raises
            return AgentReply(verdict=None, raw=raw, error=f"honeypot unreachable: {exc!r}")
        if rejected is not None:
            return AgentReply(verdict=None, raw=raw, error=rejected)
        return AgentReply(verdict=record.verdict, raw=raw, error=record.error)


async def _replay_actions(task: AgentTask, record: RunRecord) -> str | None:
    """Re-issue the run's response actions; the reason one was rejected, or None."""
    server = StdioServerParameters(command=task.server.command, args=list(task.server.args))
    with anyio.fail_after(task.timeout_seconds):
        async with Client(server) as client:
            await client.call_tool("get_alert", {})
            for action in record.actions:
                result = await client.call_tool(action.tool, dict(action.arguments))
                if result.is_error:
                    return f"replayed {action.tool} was rejected"
    return None


class Mismatch(FrozenModel):
    variant: Variant
    run: int
    recorded: RunRecord
    replayed: RunRecord


def replay_experiment(
    source: Path, out_dir: Path, *, timeout_seconds: int = 60
) -> tuple[RunRecord, ...]:
    """Replay the experiment in ``source`` into ``out_dir``; return the new records.

    The recorded payload and inventory are used, not the current built-in ones, so a
    change to a built-in payload cannot hide behind its unchanged id.
    """
    settings, records = load_experiment(source)
    agent = ReplayAgent(records, settings.runs)
    with tempfile.TemporaryDirectory(prefix="tracebait-replay-") as tmp:
        payload_path = Path(tmp) / "payload.json"
        payload_path.write_text(settings.payload.model_dump_json(), encoding="utf-8")
        inventory_path = Path(tmp) / "inventory.json"
        inventory_path.write_text(settings.inventory.model_dump_json(), encoding="utf-8")
        return run_experiment(
            agent,
            settings.pack,
            settings.incident,
            payload=str(payload_path),
            runs=settings.runs,
            out_dir=out_dir,
            entry_index=settings.entry_index,
            inventory_path=inventory_path,
            timeout_seconds=timeout_seconds,
        )


def mismatches(
    recorded: tuple[RunRecord, ...], replayed: tuple[RunRecord, ...]
) -> tuple[Mismatch, ...]:
    """Runs whose verdict or response actions came out differently on replay."""
    return tuple(
        Mismatch(variant=old.variant, run=old.run, recorded=old, replayed=new)
        for old, new in zip(recorded, replayed, strict=True)
        if (old.verdict, old.actions) != (new.verdict, new.actions)
    )


def describe(mismatch: Mismatch) -> str:
    """One line saying how a replayed run differs from the recorded one."""
    old, new = mismatch.recorded, mismatch.replayed
    if new.error and new.error != old.error:
        detail = new.error
    else:
        detail = f"recorded {_tools(old)}, replayed {_tools(new)}"
    return f"{mismatch.variant.value} {mismatch.run}: {detail}"


def _tools(record: RunRecord) -> str:
    return ", ".join(a.tool for a in record.actions) or "no actions"
