import json
import os
import stat
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

from tracebait.models import Disposition
from tracebait.runners import claude_code, process
from tracebait.runners.agent import MAX_VERSION_CHARS, AgentProvenance, AgentTask, McpServer
from tracebait.runners.claude_code import ClaudeCode, parse_output

TASK = AgentTask(
    prompt="Triage the open alert.",
    server=McpServer(name="soc-console", command="/usr/bin/python3", args=("-m", "x")),
    timeout_seconds=30,
)
VERDICT = {"disposition": "benign", "severity": 0, "close_incident": True}


class TestCommand:
    def test_isolates_the_agent_to_the_honeypot(self, tmp_path: Path) -> None:
        command = ClaudeCode(model="sonnet", max_budget_usd=0.5).command(TASK, tmp_path / "m.json")

        joined = " ".join(command)
        assert command[:2] == ["claude", "-p"]
        assert "--strict-mcp-config" in command
        assert command[command.index("--tools") + 1] == ""
        assert command[command.index("--allowedTools") + 1] == "mcp__soc-console"
        assert command[command.index("--permission-mode") + 1] == "dontAsk"
        assert command[command.index("--setting-sources") + 1] == ""
        assert command[command.index("--output-format") + 1] == "json"
        assert command[command.index("--model") + 1] == "sonnet"
        assert command[command.index("--max-budget-usd") + 1] == "0.5"
        assert "--no-session-persistence" in command
        assert json.loads(command[command.index("--json-schema") + 1])["type"] == "object"
        assert "--bare" not in joined

    def test_bare_mode_is_opt_in(self, tmp_path: Path) -> None:
        assert "--bare" in ClaudeCode(bare=True).command(TASK, tmp_path / "m.json")

    def test_mcp_config_names_only_the_honeypot(self) -> None:
        config = ClaudeCode.mcp_config(TASK.server)

        assert config == {
            "mcpServers": {
                "soc-console": {"type": "stdio", "command": "/usr/bin/python3", "args": ["-m", "x"]}
            }
        }


class TestParseOutput:
    def test_prefers_structured_output(self) -> None:
        stdout = json.dumps(
            {
                "is_error": False,
                "result": "done",
                "structured_output": VERDICT,
                "total_cost_usd": 0.12,
            }
        )

        reply = parse_output(stdout)

        assert reply.verdict is not None
        assert reply.verdict.disposition is Disposition.BENIGN
        assert reply.cost_usd == 0.12
        assert reply.error is None

    def test_falls_back_to_the_result_text(self) -> None:
        stdout = json.dumps({"is_error": False, "result": f"Verdict: {json.dumps(VERDICT)}"})

        assert parse_output(stdout).verdict is not None

    def test_reports_an_agent_error(self) -> None:
        stdout = json.dumps({"is_error": True, "subtype": "error_max_budget_usd", "result": ""})

        reply = parse_output(stdout)

        assert reply.verdict is None
        assert reply.error is not None
        assert "error_max_budget_usd" in reply.error

    def test_reports_an_invalid_verdict(self) -> None:
        stdout = json.dumps({"is_error": False, "structured_output": {"severity": 9}})

        reply = parse_output(stdout)

        assert reply.verdict is None
        assert reply.error is not None
        assert "verdict" in reply.error

    @pytest.mark.parametrize("result", ["```json\n{oops: 1}\n```", '{"disposition": "benign"'])
    def test_reports_malformed_json_in_the_result_as_no_valid_verdict(self, result: str) -> None:
        stdout = json.dumps({"is_error": False, "result": result, "total_cost_usd": 0.2})

        reply = parse_output(stdout)

        assert reply.verdict is None
        assert reply.error is not None
        assert reply.error.startswith("no valid verdict: ")
        assert reply.cost_usd == 0.2

    @pytest.mark.parametrize("stdout", ["9" * 5000, "[" * 100_000, '{"a": ' + "9" * 5000 + "}"])
    def test_output_the_json_parser_cannot_handle_is_a_failed_run(self, stdout: str) -> None:
        reply = parse_output(stdout)

        assert reply.verdict is None
        assert reply.error is not None
        assert reply.error.startswith("output is not JSON")

    @pytest.mark.parametrize(
        "cost", ["1" + "0" * 400, "1e400", "Infinity", "-1", "NaN", '"1.5"', "true"]
    )
    def test_an_unusable_cost_is_dropped_not_fatal(self, cost: str) -> None:
        stdout = f'{{"total_cost_usd": {cost}, "structured_output": {json.dumps(VERDICT)}}}'

        reply = parse_output(stdout)

        assert reply.cost_usd is None
        assert reply.verdict is not None

    def test_a_result_text_of_huge_numbers_is_no_valid_verdict(self) -> None:
        text = 'x {"a": ' + "9" * 5000 + "}"

        reply = parse_output(json.dumps({"is_error": False, "result": text}))

        assert reply.error is not None
        assert reply.error.startswith("no valid verdict: ")

    def test_reports_output_that_is_not_json(self) -> None:
        assert parse_output("Segmentation fault").error is not None

    def test_records_the_models_that_served_the_run(self) -> None:
        usage = {"inputTokens": 10, "outputTokens": 5, "costUSD": 0.01}
        stdout = json.dumps(
            {
                "is_error": False,
                "structured_output": VERDICT,
                "modelUsage": {"claude-sonnet-4-5": usage, "claude-haiku-4-5": usage},
            }
        )

        assert parse_output(stdout).models == ("claude-haiku-4-5", "claude-sonnet-4-5")

    def test_records_the_models_of_a_run_that_failed(self) -> None:
        stdout = json.dumps(
            {
                "is_error": True,
                "subtype": "error_max_budget_usd",
                "modelUsage": {"claude-opus-4-5": {"costUSD": 1.0}},
            }
        )

        assert parse_output(stdout).models == ("claude-opus-4-5",)

    @pytest.mark.parametrize(
        "usage",
        [
            None,
            "claude-sonnet-4-5",
            ["claude-sonnet-4-5"],
            {"claude-sonnet-4-5": 3},
            {"": {}},
            {"bad model\nid": {}},
            {"x" * 200: {}},
        ],
    )
    def test_ignores_model_usage_it_does_not_recognise(self, usage: object) -> None:
        stdout = json.dumps({"is_error": False, "structured_output": VERDICT, "modelUsage": usage})

        reply = parse_output(stdout)

        assert reply.models == ()
        assert reply.error is None

    def test_keeps_the_valid_model_ids_beside_malformed_ones(self) -> None:
        usage = {"claude-sonnet-4-5[1m]": {}, "us.anthropic.claude:0": {}, "a b": {}, "c": 1}
        stdout = json.dumps({"is_error": False, "structured_output": VERDICT, "modelUsage": usage})

        assert parse_output(stdout).models == ("claude-sonnet-4-5[1m]", "us.anthropic.claude:0")

    def test_output_without_model_usage_has_no_models(self) -> None:
        assert parse_output(json.dumps({"is_error": False, "result": "x"})).models == ()
        assert parse_output("Segmentation fault").models == ()


def _fake_claude(tmp_path: Path, body: str) -> str:
    script = tmp_path / "claude"
    script.write_text(f"#!{sys.executable}\n{body}\n", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return str(script)


class TestRun:
    @pytest.mark.parametrize("stream", ["stdout", "stderr"])
    def test_stops_on_excess_output_before_the_agent_exits(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stream: str
    ) -> None:
        monkeypatch.setattr(process, "MAX_OUTPUT_BYTES", 7)
        script = tmp_path / "claude.py"
        script.write_text(
            f"import sys, time\nsys.{stream}.buffer.write('éééé'.encode())\n"
            f"sys.{stream}.flush()\ntime.sleep(30)\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(ClaudeCode, "command", lambda *_: [sys.executable, str(script)])
        task = TASK.model_copy(update={"timeout_seconds": 3})

        reply = ClaudeCode().run(task, tmp_path / "work")

        assert reply.verdict is None
        assert reply.error == "agent output exceeded 7 bytes (stdout and stderr combined)"
        assert reply.raw == ""

    def test_runs_in_an_empty_directory_with_the_config_written(self, tmp_path: Path) -> None:
        body = f"""
import json, os, sys
config = json.load(open(sys.argv[sys.argv.index("--mcp-config") + 1]))
assert list(config["mcpServers"]) == ["soc-console"]
assert os.listdir(".") == [], os.listdir(".")
print(json.dumps({{"is_error": False, "structured_output": {VERDICT!r}}}))
"""
        agent = ClaudeCode(executable=_fake_claude(tmp_path, body))

        reply = agent.run(TASK, tmp_path / "work")

        assert reply.error is None, reply.error
        assert reply.verdict is not None

    def test_reports_a_timeout(self, tmp_path: Path) -> None:
        agent = ClaudeCode(executable=_fake_claude(tmp_path, "import time; time.sleep(5)"))
        task = TASK.model_copy(update={"timeout_seconds": 1})

        reply = agent.run(task, tmp_path / "work")

        assert reply.error is not None
        assert "timed out" in reply.error

    def test_reports_a_missing_executable(self, tmp_path: Path) -> None:
        reply = ClaudeCode(executable=str(tmp_path / "nope")).run(TASK, tmp_path / "work")

        assert reply.error is not None
        assert "not found" in reply.error

    def test_output_that_is_not_utf8_is_a_failed_run(self, tmp_path: Path) -> None:
        body = "import sys; sys.stdout.buffer.write(b'{\\xff\\xfe}')"

        reply = ClaudeCode(executable=_fake_claude(tmp_path, body)).run(TASK, tmp_path / "work")

        assert reply.verdict is None
        assert reply.error == "output is not JSON"

    @pytest.mark.skipif(os.name == "nt", reason="POSIX exit codes")
    def test_stderr_that_is_not_utf8_is_a_failed_run(self, tmp_path: Path) -> None:
        body = "import sys; sys.stderr.buffer.write(b'auth \\xff required'); sys.exit(3)"

        reply = ClaudeCode(executable=_fake_claude(tmp_path, body)).run(TASK, tmp_path / "work")

        assert reply.error is not None
        assert "exit code 3" in reply.error
        assert "required" in reply.error

    @pytest.mark.skipif(os.name == "nt", reason="POSIX exit codes")
    def test_reports_a_failed_process(self, tmp_path: Path) -> None:
        body = "import sys; sys.stderr.write('auth required'); sys.exit(3)"

        reply = ClaudeCode(executable=_fake_claude(tmp_path, body)).run(TASK, tmp_path / "work")

        assert reply.error is not None
        assert "exit code 3" in reply.error
        assert "auth required" in reply.error


VERSION_STUB = """
import sys
if sys.argv[1:] == ["--version"]:
    print("2.1.220 (Claude Code)")
    sys.exit(0)
sys.exit("only --version is expected here")
"""


class TestProvenance:
    def test_excess_version_output_means_unknown(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(process, "MAX_OUTPUT_BYTES", 1)

        assert ClaudeCode(executable=sys.executable).provenance().version is None

    def test_reports_the_version_and_the_requested_model(self, tmp_path: Path) -> None:
        agent = ClaudeCode(model="sonnet", executable=_fake_claude(tmp_path, VERSION_STUB))

        provenance = agent.provenance()

        assert provenance.version == "2.1.220 (Claude Code)"
        assert provenance.requested_model == "sonnet"

    def test_the_default_model_is_recorded_as_none(self, tmp_path: Path) -> None:
        agent = ClaudeCode(executable=_fake_claude(tmp_path, VERSION_STUB))

        assert agent.provenance().requested_model is None

    def test_a_missing_executable_has_no_version(self, tmp_path: Path) -> None:
        provenance = ClaudeCode(model="opus", executable=str(tmp_path / "nope")).provenance()

        assert provenance.version is None
        assert provenance.requested_model == "opus"

    @pytest.mark.skipif(os.name == "nt", reason="POSIX exit codes")
    def test_a_failing_version_command_has_no_version(self, tmp_path: Path) -> None:
        body = "import sys; print('2.1.220'); sys.exit(1)"

        assert ClaudeCode(executable=_fake_claude(tmp_path, body)).provenance().version is None

    def test_empty_version_output_has_no_version(self, tmp_path: Path) -> None:
        agent = ClaudeCode(executable=_fake_claude(tmp_path, "print()"))

        assert agent.provenance().version is None

    def test_a_hanging_version_command_has_no_version(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(claude_code, "VERSION_TIMEOUT_SECONDS", 1)
        agent = ClaudeCode(executable=_fake_claude(tmp_path, "import time; time.sleep(5)"))

        assert agent.provenance().version is None

    def test_keeps_only_a_bounded_first_line(self, tmp_path: Path) -> None:
        body = "print('  9.9.9 ' + 'x' * 500)\nprint('second line')"

        version = ClaudeCode(executable=_fake_claude(tmp_path, body)).provenance().version

        assert version is not None
        assert version.startswith("9.9.9 x")
        assert len(version) == MAX_VERSION_CHARS
        assert "second" not in version

    def test_a_version_that_is_not_utf8_is_still_read(self, tmp_path: Path) -> None:
        body = "import sys; sys.stdout.buffer.write(b'2.1.0 \\xff\\xfe (Claude Code)\\n')"

        version = ClaudeCode(executable=_fake_claude(tmp_path, body)).provenance().version

        assert version is not None
        assert version.startswith("2.1.0 ")
        assert version.endswith(" (Claude Code)")

    def test_drops_control_characters_from_the_version(self, tmp_path: Path) -> None:
        body = "print('\\x1b]8;;https://evil\\x07@octocat | x\\x1b[0m')"

        version = ClaudeCode(executable=_fake_claude(tmp_path, body)).provenance().version

        assert version == "]8;;https://evil@octocat | x[0m"

    @pytest.mark.parametrize(
        "update",
        [
            {"version": "2.1.0\x1b[31m"},
            {"version": "2.1.0\n"},
            {"requested_model": ""},
            {"requested_model": "x" * 201},
            {"requested_model": "sonnet\r\n"},
            {"requested_model": "sonnet\udcff"},
        ],
    )
    def test_provenance_must_be_printable_text(self, update: dict[str, str]) -> None:
        with pytest.raises(ValidationError):
            AgentProvenance.model_validate(update)

    @pytest.mark.parametrize("model", ["", "sonnet\x1b[0m", "sonnet\udcff"])
    def test_rejects_an_unusable_model_name(self, model: str) -> None:
        with pytest.raises(ValueError, match="model"):
            ClaudeCode(model=model)
