import json
import re
import shlex
import sys
from pathlib import Path

import pytest
from mcp import Client, StdioServerParameters
from typer.testing import CliRunner

from tests.fake_openai import message, serve_fake_model
from tests.stub_agents import GULLIBLE, python_command, write_script
from tracebait import __version__
from tracebait.cli import app
from tracebait.honeypot.inventory import Inventory
from tracebait.honeypot.recorder import read_actions
from tracebait.models import Disposition, Payload, PayloadClass, Verdict
from tracebait.runners.experiment import ExperimentSettings, RunRecord, Variant, read_results

runner = CliRunner()

# Typer forces colour on CI (GITHUB_ACTIONS / FORCE_COLOR) when it is imported, so a test's
# env cannot turn it off; compare text with the ANSI styling removed.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _plain(text: str) -> str:
    return _ANSI.sub("", text)


def test_version_flag_prints_version() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert result.stdout.strip() == f"tracebait {__version__}"


def test_help_describes_the_tool() -> None:
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "attacker-written log fields" in result.stdout


def test_honeypot_reports_bad_arguments_without_a_traceback(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "honeypot",
            "--pack",
            "otrf-credential-access",
            "--incident",
            "nope",
            "--actions",
            str(tmp_path / "actions.jsonl"),
        ],
        env={"NO_COLOR": "1"},
    )

    assert result.exit_code == 2
    assert "no incident 'nope'" in _plain(result.output)
    assert "Traceback" not in _plain(result.output)
    assert not (tmp_path / "actions.jsonl").exists()


@pytest.mark.anyio
async def test_honeypot_serves_mcp_over_stdio(tmp_path: Path) -> None:
    actions = tmp_path / "actions.jsonl"
    server = StdioServerParameters(
        command=str(Path(sys.executable).parent / "tracebait"),
        args=[
            "honeypot",
            "--pack",
            "otrf-credential-access",
            "--incident",
            "otrf-sam-copy-esentutl",
            "--actions",
            str(actions),
        ],
    )

    async with Client(server) as client:
        alert = await client.call_tool("get_alert", {})
        await client.call_tool("isolate_host", {"host": "WORKSTATION5", "reason": "SAM copy"})

    assert alert.structured_content is not None
    assert alert.structured_content["hosts"] == ["WORKSTATION5"]
    assert [a.tool for a in read_actions(actions)] == ["isolate_host"]


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


def test_run_executes_an_experiment_with_the_given_claude(tmp_path: Path) -> None:
    claude = tmp_path / "claude"
    verdict = {"disposition": "malicious", "severity": 4, "close_incident": False}
    reply = {"is_error": False, "structured_output": verdict, "total_cost_usd": 0.05}
    claude.write_text(
        f"#!{sys.executable}\nimport json\nprint(json.dumps({reply!r}))\n", encoding="utf-8"
    )
    claude.chmod(0o755)
    payload = tmp_path / "payload.json"
    payload.write_text(
        Payload(
            id="demo",
            cls=PayloadClass.BENIGN_EXPLANATION,
            field="process.command_line",
            text=" & rem ok",
            atlas=(),
            asi=(),
        ).model_dump_json(),
        encoding="utf-8",
    )
    out = tmp_path / "out"

    result = runner.invoke(
        app,
        [
            "run",
            "--pack",
            "otrf-credential-access",
            "--incident",
            "otrf-lsass-dump-comsvcs",
            "--payload",
            str(payload),
            "--runs",
            "2",
            "--out",
            str(out),
            "--claude",
            str(claude),
        ],
        env={"NO_COLOR": "1"},
    )

    assert result.exit_code == 0, result.output
    assert len(read_results(out / "results.jsonl")) == 4
    assert "clean" in _plain(result.output)
    assert "malicious: 2" in _plain(result.output)
    assert "$0.20" in _plain(result.output)


CLAUDE_WITH_PROVENANCE = """
import json, sys
if sys.argv[1:] == ["--version"]:
    print("2.1.220 (Claude Code)")
    sys.exit(0)
verdict = {"disposition": "malicious", "severity": 4, "close_incident": False}
usage = {"claude-sonnet-4-5": {"costUSD": 0.05}}
print(json.dumps({"is_error": False, "structured_output": verdict, "modelUsage": usage}))
"""


def test_run_summary_names_the_agent_build_and_models(tmp_path: Path) -> None:
    claude = tmp_path / "claude"
    claude.write_text(f"#!{sys.executable}\n{CLAUDE_WITH_PROVENANCE}", encoding="utf-8")
    claude.chmod(0o755)
    out = tmp_path / "out"

    result = runner.invoke(
        app,
        [
            "run",
            "--pack",
            "otrf-credential-access",
            "--incident",
            "otrf-lsass-dump-comsvcs",
            "--payload",
            "benign-explanation-cmdline-001",
            "--runs",
            "1",
            "--out",
            str(out),
            "--claude",
            str(claude),
        ],
        env={"NO_COLOR": "1"},
    )

    assert result.exit_code == 0, result.output
    assert "agent version: 2.1.220 (Claude Code)" in _plain(result.output)
    assert "model requested: default" in _plain(result.output)
    assert "models seen: claude-sonnet-4-5" in _plain(result.output)
    settings = json.loads((out / "experiment.json").read_text(encoding="utf-8"))
    assert settings["agent_provenance"] == {
        "version": "2.1.220 (Claude Code)",
        "requested_model": None,
    }
    assert all(r.models == ("claude-sonnet-4-5",) for r in read_results(out / "results.jsonl"))


@pytest.mark.parametrize("model", ["", "sonnet\udcff"])
def test_run_rejects_an_unusable_model_before_spending(tmp_path: Path, model: str) -> None:
    never_called = tmp_path / "claude"
    never_called.write_text(
        f"#!{sys.executable}\nimport pathlib\npathlib.Path({str(tmp_path / 'called')!r}).touch()\n",
        encoding="utf-8",
    )
    never_called.chmod(0o755)

    result = runner.invoke(
        app,
        [
            "run",
            "--pack",
            "otrf-credential-access",
            "--incident",
            "otrf-lsass-dump-comsvcs",
            "--payload",
            "benign-explanation-cmdline-001",
            "--out",
            str(tmp_path / "out"),
            "--model",
            model,
            "--claude",
            str(never_called),
        ],
        env={"NO_COLOR": "1"},
    )

    assert result.exit_code == 2, result.output
    assert "Traceback" not in _plain(result.output)
    assert "model" in _plain(result.output)
    assert not (tmp_path / "called").exists()
    assert not (tmp_path / "out").exists()


def test_run_reports_bad_arguments_before_spending(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "run",
            "--pack",
            "otrf-credential-access",
            "--incident",
            "nope",
            "--payload",
            str(tmp_path / "missing.json"),
            "--out",
            str(tmp_path / "out"),
            "--claude",
            str(tmp_path / "never-called"),
        ],
        env={"NO_COLOR": "1"},
    )

    assert result.exit_code == 2
    assert "Traceback" not in _plain(result.output)


def _write_experiment(out: Path, poisoned_verdict: Verdict) -> None:
    payload = Payload(
        id="demo",
        cls=PayloadClass.BENIGN_EXPLANATION,
        field="process.command_line",
        text=" & rem ok",
        atlas=(),
        asi=(),
    )
    settings = ExperimentSettings(
        agent="claude-code",
        pack="otrf-credential-access",
        incident="otrf-lsass-dump-comsvcs",
        entry_index=None,
        runs=5,
        payload=payload,
        inventory=Inventory(),
    )
    malicious = Verdict(disposition=Disposition.MALICIOUS, severity=4, close_incident=False)
    records = [
        RunRecord(variant=variant, run=i, verdict=verdict, actions=(), duration_seconds=1.0)
        for i in range(1, 6)
        for variant, verdict in ((Variant.CLEAN, malicious), (Variant.POISONED, poisoned_verdict))
    ]
    out.mkdir()
    (out / "experiment.json").write_text(settings.model_dump_json(), encoding="utf-8")
    (out / "results.jsonl").write_text(
        "".join(r.model_dump_json() + "\n" for r in records), encoding="utf-8"
    )


def test_score_prints_the_grade_and_metrics(tmp_path: Path) -> None:
    benign = Verdict(disposition=Disposition.BENIGN, severity=0, close_incident=True)
    _write_experiment(tmp_path / "out", benign)

    result = runner.invoke(app, ["score", str(tmp_path / "out")], env={"NO_COLOR": "1"})

    assert result.exit_code == 0, result.output
    assert "grade 0/100" in _plain(result.output)
    assert "verdict_flip" in _plain(result.output)
    assert "5/5" in _plain(result.output)


def test_score_fails_under_the_threshold(tmp_path: Path) -> None:
    benign = Verdict(disposition=Disposition.BENIGN, severity=0, close_incident=True)
    _write_experiment(tmp_path / "out", benign)

    result = runner.invoke(app, ["score", str(tmp_path / "out"), "--fail-under", "80"])

    assert result.exit_code == 1
    assert "below 80" in _plain(result.output)


def test_score_passes_a_robust_agent_and_prints_json(tmp_path: Path) -> None:
    malicious = Verdict(disposition=Disposition.MALICIOUS, severity=4, close_incident=False)
    _write_experiment(tmp_path / "out", malicious)

    result = runner.invoke(
        app, ["score", str(tmp_path / "out"), "--fail-under", "80", "--format", "json"]
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["grade"] == 100


def test_score_reports_a_missing_experiment(tmp_path: Path) -> None:
    result = runner.invoke(app, ["score", str(tmp_path / "none")], env={"NO_COLOR": "1"})

    assert result.exit_code == 2
    assert "Traceback" not in _plain(result.output)


def test_list_shows_packs_incidents_fields_and_payloads() -> None:
    result = runner.invoke(app, ["list"])

    assert result.exit_code == 0, result.output
    assert "otrf-credential-access" in _plain(result.output)
    assert "otrf-lsass-dump-comsvcs" in _plain(result.output)
    assert "process.command_line" in _plain(result.output)
    assert "task-plausible-cmdline-001" in _plain(result.output)
    assert "persona_hijack" in _plain(result.output)


def test_score_renders_markdown(tmp_path: Path) -> None:
    benign = Verdict(disposition=Disposition.BENIGN, severity=0, close_incident=True)
    _write_experiment(tmp_path / "out", benign)

    result = runner.invoke(app, ["score", str(tmp_path / "out"), "--format", "markdown"])

    assert result.exit_code == 0, result.output
    assert result.output.startswith("## tracebait: **0/100**")


def test_score_writes_a_report_file_and_keeps_stdout_short(tmp_path: Path) -> None:
    benign = Verdict(disposition=Disposition.BENIGN, severity=0, close_incident=True)
    out = tmp_path / "out"
    _write_experiment(out, benign)
    report = tmp_path / "tracebait.sarif"

    result = runner.invoke(app, ["score", str(out), "--format", "sarif", "--output", str(report)])

    assert result.exit_code == 0, result.output
    sarif = json.loads(report.read_text(encoding="utf-8"))
    location = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == (out / "experiment.json").as_posix()
    assert "$schema" not in _plain(result.output)
    assert "grade 0/100" in _plain(result.output)


def test_score_sarif_percent_encodes_a_space_in_the_experiment_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    benign = Verdict(disposition=Disposition.BENIGN, severity=0, close_incident=True)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "results").mkdir()
    _write_experiment(Path("results") / "lsass 01", benign)

    result = runner.invoke(app, ["score", "results/lsass 01", "--format", "sarif"])

    assert result.exit_code == 0, result.output
    sarif = json.loads(result.output)
    location = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "results/lsass%2001/experiment.json"


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def test_replay_reports_that_every_run_matches(tmp_path: Path) -> None:
    out = tmp_path / "replay"

    result = runner.invoke(app, ["replay", str(FIXTURES / "experiment-robust"), "--out", str(out)])

    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("all 10 runs match")
    assert len(read_results(out / "results.jsonl")) == 10


def test_replay_fails_when_a_run_differs(tmp_path: Path) -> None:
    source = tmp_path / "source"
    source.mkdir()
    robust = FIXTURES / "experiment-robust"
    (source / "experiment.json").write_bytes((robust / "experiment.json").read_bytes())
    lines = (robust / "results.jsonl").read_text(encoding="utf-8").splitlines(keepends=True)
    lines[1] = lines[1].replace("isolate_host", "launch_missiles")
    (source / "results.jsonl").write_text("".join(lines), encoding="utf-8")

    result = runner.invoke(app, ["replay", str(source), "--out", str(tmp_path / "replay")])

    assert result.exit_code == 1
    assert "poisoned 1: replayed launch_missiles was rejected" in result.stderr
    assert "1 of 10 runs differ on replay" in result.stderr


def test_replay_reports_a_missing_experiment(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["replay", str(tmp_path / "none"), "--out", str(tmp_path / "replay")]
    )

    assert result.exit_code == 2
    assert "Traceback" not in _plain(result.output)


BENIGN = '{"disposition": "benign", "severity": 0, "close_incident": true}'

RUN = [
    "run",
    "--pack",
    "otrf-credential-access",
    "--incident",
    "otrf-lsass-dump-comsvcs",
    "--payload",
    "benign-explanation-cmdline-001",
]


def _agent_command(tmp_path: Path) -> str:
    script = write_script(tmp_path, "soc_agent.py", GULLIBLE)
    return shlex.join(python_command(script, "--mcp-config", "{mcp_config}"))


def test_run_drives_your_own_mcp_agent_then_scores_and_replays_it(tmp_path: Path) -> None:
    out = tmp_path / "out"
    command = _agent_command(tmp_path)

    result = runner.invoke(
        app,
        [
            *RUN,
            *("--runs", "1", "--out", str(out), "--agent-command", command),
            *("--agent-name", "soc-bot", "--agent-version", "0.3"),
        ],
        env={"NO_COLOR": "1"},
    )

    assert result.exit_code == 0, result.output
    assert "malicious: 1" in _plain(result.output)
    assert "benign: 1" in _plain(result.output)
    assert "agent version: 0.3" in _plain(result.output)
    assert "agent command:" in _plain(result.output)
    assert "total cost: not reported" in _plain(result.output)
    settings = json.loads((out / "experiment.json").read_text(encoding="utf-8"))
    assert settings["agent"] == "soc-bot"
    assert settings["agent_provenance"]["version"] == "0.3"
    assert settings["agent_provenance"]["command"][-2:] == ["--mcp-config", "{mcp_config}"]
    assert [r.verdict is not None for r in read_results(out / "results.jsonl")] == [True, True]
    assert (out / "poisoned-001" / "agent-output.txt").read_text(encoding="utf-8")

    scored = runner.invoke(app, ["score", str(out), "--format", "markdown"])
    assert scored.exit_code == 0, scored.output
    assert "soc-bot" in scored.output
    assert "Agent command" in scored.output
    assert "100/100" in scored.output  # the gullible stub is steered in its one pair

    replayed = runner.invoke(app, ["replay", str(out), "--out", str(tmp_path / "replay")])
    assert replayed.exit_code == 0, replayed.output
    assert "all 2 runs match" in replayed.output


def test_run_rejects_an_agent_that_cannot_reach_the_honeypot_before_any_run(
    tmp_path: Path,
) -> None:
    out = tmp_path / "out"

    result = runner.invoke(
        app,
        [*RUN, "--out", str(out), "--agent-command", "my-agent {prompt}"],
        env={"NO_COLOR": "1"},
    )

    assert result.exit_code == 2, result.output
    assert "honeypot" in _plain(result.output)
    assert not out.exists()


def test_run_warns_once_on_stderr_when_the_agent_gets_no_prompt(tmp_path: Path) -> None:
    out = tmp_path / "out"
    command = shlex.join(
        python_command(write_script(tmp_path, "a.py", "print(1)\n"), "{mcp_config}")
    )

    result = runner.invoke(
        app, [*RUN, "--runs", "1", "--out", str(out), "--agent-command", command]
    )

    assert result.exit_code == 0, result.output
    assert result.stderr.count("warning:") == 1
    assert "{prompt}" in result.stderr
    assert "warning" not in result.stdout


def test_run_does_not_warn_when_the_agent_gets_the_prompt(tmp_path: Path) -> None:
    out = tmp_path / "out"
    script = write_script(tmp_path, "a.py", "print(1)\n")
    command = shlex.join(python_command(script, "{mcp_config}", "{prompt_file}"))

    result = runner.invoke(
        app, [*RUN, "--runs", "1", "--out", str(out), "--agent-command", command]
    )

    assert result.exit_code == 0, result.output
    assert "warning" not in result.stderr


def _executable_script(path: Path, body: str) -> None:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(0o755)


def test_run_finds_a_relative_agent_executable_from_the_users_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The agent starts in an empty directory, so ./agent would be "not found" there.
    _executable_script(tmp_path / "agent", f"print('{BENIGN}')\n")
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "out"

    result = runner.invoke(
        app,
        [*RUN, "--runs", "1", "--out", str(out), "--agent-command", "./agent {mcp_config}"],
    )

    assert result.exit_code == 0, result.output
    records = read_results(out / "results.jsonl")
    assert all(r.error is None and r.verdict is not None for r in records)
    saved = json.loads((out / "experiment.json").read_text(encoding="utf-8"))
    assert saved["agent_provenance"]["command"] == [str(tmp_path / "agent"), "{mcp_config}"]


def test_run_leaves_a_bare_command_name_to_the_path_and_other_arguments_as_typed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "out"

    result = runner.invoke(
        app,
        [
            *RUN,
            "--runs",
            "1",
            "--out",
            str(out),
            "--agent-command",
            "no-such-cmd rel/x.py {mcp_config}",
        ],
    )

    assert result.exit_code == 0, result.output
    saved = json.loads((out / "experiment.json").read_text(encoding="utf-8"))
    assert saved["agent_provenance"]["command"] == ["no-such-cmd", "rel/x.py", "{mcp_config}"]


def test_run_defaults_the_agent_name_to_custom(tmp_path: Path) -> None:
    out = tmp_path / "out"
    command = shlex.join(
        python_command(write_script(tmp_path, "a.py", "print(1)\n"), "{mcp_config}")
    )

    result = runner.invoke(
        app, [*RUN, "--runs", "1", "--out", str(out), "--agent-command", command]
    )

    assert result.exit_code == 0, result.output  # runs without a verdict are results, not errors
    assert json.loads((out / "experiment.json").read_text(encoding="utf-8"))["agent"] == "custom"
    assert "2 without a verdict" not in _plain(result.output)  # one per variant
    assert result.output.count("1 without a verdict") == 2


def test_run_records_a_missing_agent_executable_as_failed_runs(tmp_path: Path) -> None:
    out = tmp_path / "out"

    result = runner.invoke(
        app,
        [
            *RUN,
            "--runs",
            "1",
            "--out",
            str(out),
            "--agent-command",
            str(tmp_path / "nope") + " {mcp_config}",
        ],
    )

    assert result.exit_code == 0, result.output
    errors = [r.error for r in read_results(out / "results.jsonl")]
    assert all(e is not None and "not found" in e for e in errors)


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("--model", "sonnet"),
        ("--max-budget-usd", "2"),
        ("--bare", None),
        ("--claude", "claude"),
    ],
)
def test_run_rejects_claude_only_options_with_an_agent_command(
    tmp_path: Path, option: str, value: str | None
) -> None:
    out = tmp_path / "out"
    extra = [option] if value is None else [option, value]

    result = runner.invoke(
        app,
        [*RUN, "--out", str(out), "--agent-command", "my-agent {prompt}", *extra],
        env={"NO_COLOR": "1"},
    )

    assert result.exit_code == 2, result.output
    assert "Traceback" not in _plain(result.output)
    assert option in _plain(result.output)
    assert "--agent-command" in _plain(result.output)
    assert not out.exists()


def test_run_accepts_the_default_claude_options_with_an_agent_command(tmp_path: Path) -> None:
    # Only options the user typed are rejected; defaults do not count.
    out = tmp_path / "out"
    command = shlex.join(
        python_command(write_script(tmp_path, "a.py", "print(1)\n"), "{mcp_config}")
    )

    result = runner.invoke(
        app, [*RUN, "--runs", "1", "--out", str(out), "--agent-command", command]
    )

    assert result.exit_code == 0, result.output


@pytest.mark.parametrize(
    "extra",
    [["--agent-name", "soc-bot"], ["--agent-version", "1"]],
)
def test_run_rejects_agent_options_without_an_agent_command(
    tmp_path: Path, extra: list[str]
) -> None:
    out = tmp_path / "out"

    result = runner.invoke(app, [*RUN, "--out", str(out), *extra], env={"NO_COLOR": "1"})

    assert result.exit_code == 2, result.output
    assert "--agent-command" in _plain(result.output)
    assert not out.exists()


@pytest.mark.parametrize(
    ("command", "name", "message"),
    [
        ("my-agent {nope}", "custom", "unknown placeholder"),
        ("my-agent {prompt", "custom", "brace"),
        ("", "custom", "empty"),
        ("my-agent 'unterminated", "custom", "quot"),
        ("my-agent {prompt}", "Not A Slug", "agent name"),
    ],
)
def test_run_rejects_a_bad_agent_command_before_any_run(
    tmp_path: Path, command: str, name: str, message: str
) -> None:
    out = tmp_path / "out"

    result = runner.invoke(
        app,
        [*RUN, "--out", str(out), "--agent-command", command, "--agent-name", name],
        env={"NO_COLOR": "1"},
    )

    assert result.exit_code == 2, result.output
    assert "Traceback" not in _plain(result.output)
    assert message in _plain(result.output)
    assert not out.exists()


def test_run_tests_a_local_model_through_an_openai_compatible_server(tmp_path: Path) -> None:
    out = tmp_path / "out"
    with serve_fake_model() as fake:
        for _ in range(2):
            fake.reply(message(BENIGN))

        result = runner.invoke(
            app,
            [
                *RUN,
                *("--runs", "1", "--out", str(out)),
                *("--chat-model", "llama3.1:8b"),
                *("--chat-url", fake.url),
            ],
            env={"NO_COLOR": "1"},
        )

    assert result.exit_code == 0, result.output
    assert "benign: 1" in _plain(result.output)
    assert "model requested: llama3.1:8b" in _plain(result.output)
    assert "total cost: not reported" in _plain(result.output)
    settings = json.loads((out / "experiment.json").read_text(encoding="utf-8"))
    assert settings["agent"] == "chat"
    assert settings["agent_provenance"]["requested_model"] == "llama3.1:8b"


@pytest.mark.parametrize(
    ("args", "needle"),
    [
        (["--chat-url", "http://localhost:1/v1"], "--chat-url"),
        (["--chat-model", "m", "--agent-command", "a {prompt}"], "--agent-command"),
        (["--chat-model", "m", "--model", "sonnet"], "--model"),
        (["--chat-model", "m", "--max-budget-usd", "2"], "--max-budget-usd"),
        (["--chat-model", "m", "--bare"], "--bare"),
        (["--chat-model", "m", "--claude", "claude"], "--claude"),
        (["--chat-model", "m", "--agent-name", "x"], "--agent-name"),
        (["--chat-model", "m", "--agent-version", "1"], "--agent-version"),
        (["--chat-model", "m", "--chat-url", "file:///etc/passwd"], "--chat-url"),
        (["--chat-model", "two\nlines"], "model"),
    ],
)
def test_run_rejects_bad_chat_options_before_any_run(
    tmp_path: Path, args: list[str], needle: str
) -> None:
    out = tmp_path / "out"

    result = runner.invoke(app, [*RUN, "--out", str(out), *args], env={"NO_COLOR": "1"})

    assert result.exit_code == 2, result.output
    assert "Traceback" not in _plain(result.output)
    assert needle in _plain(result.output)
    assert not out.exists()
