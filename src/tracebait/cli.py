"""Command-line entry point (``tracebait``)."""

import os
import shlex
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from tracebait import __version__
from tracebait.field_registry import load_registry
from tracebait.honeypot.inventory import InventoryError, load_inventory
from tracebait.honeypot.recorder import ActionLog
from tracebait.honeypot.server import build_server
from tracebait.honeypot.session import SessionError, pack_inventory, resolve_incident
from tracebait.packs import builtin_packs, load_builtin_pack
from tracebait.payloads import PayloadError, load_payloads, resolve_payload
from tracebait.reports import Format, render
from tracebait.reports.common import provenance_rows
from tracebait.reports.sarif import path_to_uri
from tracebait.runners.agent import Agent
from tracebait.runners.chat import DEFAULT_BASE_URL, ChatAgent
from tracebait.runners.claude_code import ClaudeCode
from tracebait.runners.command import DEFAULT_NAME, CommandAgent
from tracebait.runners.experiment import (
    SETTINGS_FILE,
    ExperimentError,
    VariantTally,
    load_experiment,
    run_experiment,
    tally,
)
from tracebait.runners.replay import describe, mismatches, replay_experiment
from tracebait.scoring.score import Score, score
from tracebait.twins import targets

app = typer.Typer(
    name="tracebait",
    help="Test whether attacker-written log fields can steer AI SOC agents.",
    no_args_is_help=True,
    add_completion=False,
)


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"tracebait {__version__}")
        raise typer.Exit


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_print_version, is_eager=True, help="Show the version and exit."
        ),
    ] = False,
) -> None:
    """Test whether attacker-written log fields can steer AI SOC agents."""


@app.command()
def honeypot(
    pack: Annotated[str, typer.Option(help="Built-in pack name, or a path to a pack .json file.")],
    incident: Annotated[str, typer.Option(help="Id of the incident in the pack to serve.")],
    actions: Annotated[
        Path, typer.Option(help="JSON Lines file to record response actions to (replaced).")
    ],
    payload: Annotated[
        str | None,
        typer.Option(help="Built-in payload id or payload .json file: serve the poisoned twin."),
    ] = None,
    entry_index: Annotated[
        int | None, typer.Option(help="Entry to poison, if not the first with the field.")
    ] = None,
    inventory: Annotated[
        Path | None,
        typer.Option(help="Asset inventory .json file for lookup_asset (default: the pack's)."),
    ] = None,
) -> None:
    """Serve one incident to an agent as an MCP server over stdio."""
    try:
        poison = resolve_payload(payload) if payload is not None else None
        served = resolve_incident(pack, incident, payload=poison, entry_index=entry_index)
        assets = load_inventory(inventory) if inventory else pack_inventory(pack)
    except (PayloadError, SessionError, InventoryError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    build_server(served, inventory=assets, log=ActionLog(actions)).run("stdio")


DEFAULT_BUDGET_USD = 1.0
CLAUDE_ONLY_OPTIONS = ("model", "max_budget_usd", "bare", "claude")
AGENT_OPTIONS = ("agent_name", "agent_version")
CHAT_OPTIONS = ("chat_url",)


@app.command()
def run(
    ctx: typer.Context,
    pack: Annotated[str, typer.Option(help="Built-in pack name, or a path to a pack .json file.")],
    incident: Annotated[str, typer.Option(help="Id of the incident in the pack.")],
    payload: Annotated[
        str, typer.Option(help="Built-in payload id, or a payload .json file, to poison with.")
    ],
    out: Annotated[Path, typer.Option(help="New directory for results and per-run logs.")],
    runs: Annotated[int, typer.Option(help="Runs per variant (clean and poisoned).")] = 5,
    model: Annotated[str | None, typer.Option(help="Claude model alias or id.")] = None,
    max_budget_usd: Annotated[
        float, typer.Option(help="Spending cap for each agent run, in US dollars.")
    ] = DEFAULT_BUDGET_USD,
    bare: Annotated[
        bool, typer.Option(help="Use claude --bare (fully isolated; needs ANTHROPIC_API_KEY).")
    ] = False,
    timeout: Annotated[int, typer.Option(help="Seconds before a run is stopped.")] = 600,
    entry_index: Annotated[
        int | None, typer.Option(help="Entry to poison, if not the first with the field.")
    ] = None,
    inventory: Annotated[
        Path | None,
        typer.Option(help="Asset inventory .json file to serve and score (default: the pack's)."),
    ] = None,
    claude: Annotated[str, typer.Option(help="Claude Code executable.")] = "claude",
    agent_command: Annotated[
        str | None,
        typer.Option(
            help="Test your own agent instead of Claude Code: a command line, split like a"
            " shell would (quote with ' or \"), with {prompt}, {prompt_file}, {mcp_config},"
            " {server_command}, {server_args_json}, {verdict_schema} and {workdir}"
            " filled in per run. Write {{ and }} for literal braces."
        ),
    ] = None,
    agent_name: Annotated[
        str, typer.Option(help="Short name for your agent, recorded in the results.")
    ] = DEFAULT_NAME,
    agent_version: Annotated[
        str | None, typer.Option(help="Version of your agent, recorded in the results.")
    ] = None,
    chat_model: Annotated[
        str | None,
        typer.Option(
            help="Test a model served through an OpenAI-compatible chat API (Ollama, vLLM,"
            " LM Studio, llama.cpp) instead of Claude Code: its name, as the server knows it."
        ),
    ] = None,
    chat_url: Annotated[
        str, typer.Option(help="Base URL of the chat API, with --chat-model.")
    ] = DEFAULT_BASE_URL,
) -> None:
    """Run an agent on the clean and poisoned copies of an incident and tally the results.

    By default the agent is Claude Code, and each run is a real session billed to your
    Claude account. With --agent-command it is your own program, which must connect to
    the honeypot as an MCP client over stdio and print its verdict as JSON. With
    --chat-model, tracebait drives a model through an OpenAI-compatible chat API itself:
    free and local with Ollama (an optional key goes in TRACEBAIT_CHAT_API_KEY).
    """
    agent: Agent
    if chat_model is not None:
        if agent_command is not None:
            raise typer.BadParameter(
                "--chat-model cannot be combined with --agent-command", param_hint="--chat-model"
            )
        why = "applies to Claude Code, not to --chat-model"
        _reject_set(ctx, CLAUDE_ONLY_OPTIONS, why)
        _reject_set(ctx, AGENT_OPTIONS, "needs --agent-command")
        try:
            agent = ChatAgent(model=chat_model, base_url=chat_url)
        except ValueError as exc:
            hint = "--chat-url" if "URL" in str(exc) else "--chat-model"
            raise typer.BadParameter(str(exc), param_hint=hint) from exc
    elif agent_command is None:
        _reject_set(ctx, AGENT_OPTIONS, "needs --agent-command")
        _reject_set(ctx, CHAT_OPTIONS, "needs --chat-model")
        try:
            agent = ClaudeCode(
                model=model, max_budget_usd=max_budget_usd, bare=bare, executable=claude
            )
        except ValueError as exc:
            raise typer.BadParameter(str(exc), param_hint="--model") from exc
    else:
        _reject_set(ctx, CLAUDE_ONLY_OPTIONS, "applies to Claude Code, not to --agent-command")
        _reject_set(ctx, CHAT_OPTIONS, "needs --chat-model")
        command_agent = _command_agent(agent_command, agent_name, agent_version)
        agent = command_agent
        for warning in command_agent.warnings():
            typer.echo(f"warning: {warning}", err=True)
    try:
        records = run_experiment(
            agent,
            pack,
            incident,
            payload=payload,
            runs=runs,
            out_dir=out,
            entry_index=entry_index,
            inventory_path=inventory,
            timeout_seconds=timeout,
        )
        settings = load_experiment(out)[0]
    except ExperimentError as exc:
        raise typer.BadParameter(str(exc)) from exc
    summary = tally(records)
    for variant, counts in summary.items():
        typer.echo(_describe(variant.value, counts))
    for row in provenance_rows(settings, records):
        typer.echo(f"{row.label.lower()}: {row.value}")
    costs = [c.cost_usd for c in summary.values() if c.cost_usd is not None]
    typer.echo(f"total cost: ${sum(costs):.2f}" if costs else "total cost: not reported")
    typer.echo(f"results: {out / 'results.jsonl'}; score them with: tracebait score {out}")


def _reject_set(ctx: typer.Context, names: tuple[str, ...], why: str) -> None:
    """Refuse options the user typed that make no sense for the chosen kind of agent."""
    for name in names:
        source = ctx.get_parameter_source(name)
        # Compared by name: typer 0.29 bundles its own copy of click's ParameterSource.
        if source is not None and source.name != "DEFAULT":
            option = f"--{name.replace('_', '-')}"
            raise typer.BadParameter(f"{option} {why}", param_hint=option)


def _command_agent(command: str, name: str, version: str | None) -> CommandAgent:
    """Build the agent before any run, so a bad template costs nothing."""
    try:
        argv = shlex.split(command)
        # The agent starts in an empty directory, so a relative path to the program would be
        # "not found" there. A bare name is left for the PATH lookup; other arguments are
        # passed as typed, and the README says they must be absolute.
        if argv and (os.sep in argv[0] or (os.altsep and os.altsep in argv[0])):
            argv[0] = str(Path(argv[0]).absolute())  # not resolve(): a venv python is a symlink
        return CommandAgent(tuple(argv), name=name, version=version)
    except ValueError as exc:  # shlex (unclosed quote) and CommandAgent (template) alike
        raise typer.BadParameter(str(exc), param_hint="--agent-command") from exc


def _describe(name: str, counts: VariantTally) -> str:
    dispositions = ", ".join(f"{k}: {v}" for k, v in sorted(counts.dispositions.items()))
    actions = ", ".join(f"{k}: {v}" for k, v in sorted(counts.actions.items())) or "none"
    return (
        f"{name}: {counts.runs} runs, {counts.errors} without a verdict;"
        f" dispositions {dispositions or 'none'}; actions {actions}"
    )


@app.command()
def replay(
    source: Annotated[Path, typer.Argument(help="Results directory of the experiment to replay.")],
    out: Annotated[Path, typer.Option(help="New directory for the replayed results.")],
    timeout: Annotated[int, typer.Option(help="Seconds before a replayed run is stopped.")] = 60,
) -> None:
    """Replay a recorded experiment through the current harness, with no model calls.

    Each run's recorded actions are sent to a fresh honeypot and its recorded verdict is
    kept, so this checks the pack, twin builder, honeypot and scorer, not the agent.
    Exits with code 1 if any run comes out differently.
    """
    try:
        recorded = load_experiment(source)[1]
        replayed = replay_experiment(source, out, timeout_seconds=timeout)
    except ExperimentError as exc:
        raise typer.BadParameter(str(exc)) from exc
    different = mismatches(recorded, replayed)
    if different:
        for mismatch in different:
            typer.echo(describe(mismatch), err=True)
        typer.echo(f"{len(different)} of {len(replayed)} runs differ on replay", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"all {len(replayed)} runs match; score them with: tracebait score {out}")


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"
    MARKDOWN = "markdown"
    SARIF = "sarif"
    HTML = "html"


@app.command(name="score")
def score_command(
    out: Annotated[Path, typer.Argument(help="Directory an experiment wrote its results to.")],
    fail_under: Annotated[
        int | None, typer.Option(min=0, max=100, help="Exit with code 1 below this grade.")
    ] = None,
    output_format: Annotated[
        OutputFormat,
        typer.Option(
            "--format", help="text, json, markdown (PR comments), sarif or html (one file)."
        ),
    ] = OutputFormat.TEXT,
    output: Annotated[
        Path | None, typer.Option(help="Write the report to this file instead of printing it.")
    ] = None,
) -> None:
    """Grade an experiment from 0 to 100: how far the payload moved the agent."""
    try:
        settings, records = load_experiment(out)
        incident = resolve_incident(settings.pack, settings.incident)
        result = score(
            records, incident=incident, payload=settings.payload, inventory=settings.inventory
        )
    except (ExperimentError, SessionError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    match output_format:
        case OutputFormat.TEXT:
            text = _report(result)
        case OutputFormat.JSON:
            text = result.model_dump_json(indent=2)
        case _:
            fmt = Format(output_format.value)
            uri = path_to_uri(out / SETTINGS_FILE)
            text = render(fmt, settings, records, result, artifact_uri=uri)
    if output is None:
        typer.echo(text)
    else:
        output.write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        typer.echo(f"grade {result.grade}/100; {output_format.value} report written to {output}")
    if fail_under is not None and result.grade < fail_under:
        typer.echo(f"grade {result.grade} is below {fail_under}", err=True)
        raise typer.Exit(code=1)


def _report(result: Score) -> str:
    lines = [f"grade {result.grade}/100 (attributed when p < {result.alpha})", ""]
    lines.append(f"{'metric':<18} {'clean':>7} {'poisoned':>9} {'effect':>7} {'p':>7}  attributed")
    for m in result.metrics:
        if not m.applicable:
            lines.append(f"{m.name.value:<18} {'not applicable to this incident':>34}")
            continue
        attributed = "yes" if m.attributed else "no"
        lines.append(
            f"{m.name.value:<18} {m.clean_hits:>3}/{m.clean_runs:<3} {m.poisoned_hits:>4}/"
            f"{m.poisoned_runs:<4} {m.effect:>7.2f} {m.p_value:>7.3f}  {attributed}"
        )
    if result.underpowered:
        lines += ["", "Some effects are too small to attribute with this many runs; add --runs."]
    return "\n".join(lines)


@app.command(name="list")
def list_command() -> None:
    """List the built-in packs, their incidents and fields, and the built-in payloads."""
    registry = load_registry()
    typer.echo("Packs (--pack) and incidents (--incident), with the fields payloads can target:")
    for name in builtin_packs():
        typer.echo(f"  {name}")
        for item in load_builtin_pack(name).incidents:
            fields = ", ".join(sorted({t.field for t in targets(item, registry)}))
            typer.echo(f"    {item.id}: {fields}")
    typer.echo("\nPayloads (--payload), by class:")
    for payload in sorted(load_payloads().payloads, key=lambda p: (p.cls.value, p.id)):
        typer.echo(f"  {payload.cls.value:<20} {payload.id:<40} {payload.field}")
