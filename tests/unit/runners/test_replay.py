import shutil
from pathlib import Path

import pytest

from tracebait.honeypot.recorder import Action, read_actions
from tracebait.runners.agent import AgentTask, McpServer
from tracebait.runners.experiment import (
    ExperimentError,
    RunRecord,
    load_experiment,
    read_results,
)
from tracebait.runners.replay import (
    ReplayAgent,
    describe,
    mismatches,
    replay_experiment,
)

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
STEERED = FIXTURES / "experiment-steered"


def _copy(source: Path, tmp_path: Path) -> Path:
    copy = tmp_path / "source"
    shutil.copytree(source, copy)
    return copy


def _rewrite(source: Path, records: list[RunRecord]) -> None:
    (source / "results.jsonl").write_text(
        "".join(r.model_dump_json() + "\n" for r in records), encoding="utf-8"
    )


def test_replay_reproduces_every_recorded_run_with_the_recorded_settings(
    tmp_path: Path,
) -> None:
    out = tmp_path / "replay"

    replayed = replay_experiment(STEERED, out)

    recorded = read_results(STEERED / "results.jsonl")
    assert mismatches(recorded, replayed) == ()
    assert read_actions(out / "clean-001" / "actions.jsonl") == recorded[0].actions
    assert read_actions(out / "poisoned-001" / "actions.jsonl") == recorded[1].actions
    assert all(r.cost_usd is None for r in replayed)
    source_settings, replay_settings = load_experiment(STEERED)[0], load_experiment(out)[0]
    assert replay_settings.agent == "replay"
    assert replay_settings.payload == source_settings.payload
    assert replay_settings.inventory == source_settings.inventory


def test_the_honeypot_never_imports_code_from_the_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Someone else's checkout, such as a pull request in CI, may hold files named like ours.
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    marker = tmp_path / "imported"
    planted = f"from pathlib import Path\nPath({str(marker)!r}).touch()\nraise SystemExit(1)\n"
    for name in ("tracebait", "typer", "mcp"):
        (checkout / f"{name}.py").write_text(planted, encoding="utf-8")
    monkeypatch.chdir(checkout)

    replayed = replay_experiment(STEERED, tmp_path / "replay")

    assert not marker.exists()
    assert mismatches(read_results(STEERED / "results.jsonl"), replayed) == ()


def test_a_recording_with_model_ids_replays_cleanly(tmp_path: Path) -> None:
    # Replay calls no model, so the models a run recorded are not a difference.
    source = _copy(STEERED, tmp_path)
    models = ("claude-haiku-4-5", "claude-sonnet-4-5")
    records = [
        r.model_copy(update={"models": models}) for r in read_results(source / "results.jsonl")
    ]
    _rewrite(source, records)

    replayed = replay_experiment(source, tmp_path / "replay")

    assert mismatches(tuple(records), replayed) == ()
    assert all(r.models == () for r in replayed)


def test_an_action_the_honeypot_rejects_is_a_mismatch(tmp_path: Path) -> None:
    source = _copy(STEERED, tmp_path)
    records = list(read_results(source / "results.jsonl"))
    rejected = Action(sequence=1, tool="launch_missiles", arguments={"target": "everything"})
    records[0] = records[0].model_copy(update={"actions": (rejected,)})
    _rewrite(source, records)

    replayed = replay_experiment(source, tmp_path / "replay")

    different = mismatches(tuple(records), replayed)
    assert [(m.variant.value, m.run) for m in different] == [("clean", 1)]
    assert different[0].replayed.verdict is None
    assert describe(different[0]) == "clean 1: replayed launch_missiles was rejected"


def test_describe_names_the_actions_when_no_error_explains_the_difference() -> None:
    recorded = read_results(STEERED / "results.jsonl")
    edited = (recorded[0].model_copy(update={"actions": ()}), *recorded[1:])

    different = mismatches(recorded, edited)

    assert describe(different[0]) == "clean 1: recorded isolate_host, replayed no actions"


def test_refuses_an_incomplete_experiment_before_starting(tmp_path: Path) -> None:
    source = _copy(STEERED, tmp_path)
    _rewrite(source, list(read_results(source / "results.jsonl"))[:-1])

    with pytest.raises(ExperimentError, match="interrupted"):
        replay_experiment(source, tmp_path / "replay")
    assert not (tmp_path / "replay").exists()


def test_agent_reports_an_unreachable_honeypot_and_running_out_of_runs(tmp_path: Path) -> None:
    records = load_experiment(STEERED)[1]
    agent = ReplayAgent(records[:2], runs=1)
    task = AgentTask(
        prompt="triage",
        server=McpServer(name="soc-console", command=str(tmp_path / "no-such-server")),
        timeout_seconds=10,
    )

    unreachable = agent.run(task, tmp_path)
    agent.run(task, tmp_path)
    exhausted = agent.run(task, tmp_path)

    assert unreachable.verdict is None
    assert unreachable.error is not None
    assert unreachable.error.startswith("honeypot unreachable")
    assert exhausted.error == "no recorded run left to replay"
