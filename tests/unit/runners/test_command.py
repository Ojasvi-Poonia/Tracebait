import json
import shlex
import stat
from pathlib import Path

import pytest
from pydantic import ValidationError

from tests import factories as f
from tests.stub_agents import (
    BENIGN_VERDICT,
    RECORDER,
    python_command,
    write_script,
)
from tracebait.models import Disposition
from tracebait.reports.common import provenance_rows
from tracebait.runners import process
from tracebait.runners.agent import Agent, AgentProvenance, AgentTask, McpServer, ReportsProvenance
from tracebait.runners.claude_code import ClaudeCode
from tracebait.runners.command import NO_PROMPT_WARNING, PLACEHOLDERS, CommandAgent
from tracebait.runners.experiment import load_experiment, run_experiment
from tracebait.runners.verdict import VERDICT_SCHEMA

PACK = "otrf-credential-access"
INCIDENT = "otrf-lsass-dump-comsvcs"
SERVER = McpServer(name="soc-console", command="/usr/bin/python3", args=("-m", "x", "a b"))
TASK = AgentTask(prompt="Triage the open alert.", server=SERVER, timeout_seconds=30)
HOSTILE_PROMPT = (
    "line one\nline \"two\" 'quoted' $(touch pwned) `touch pwned2`; rm -rf ~ | cat\n"
    "\u2603 \u00e9\u4e2d\U0001f600 {prompt} %s\\n"
)


@pytest.fixture
def workdir(tmp_path: Path) -> Path:
    return tmp_path / "session" / "workspace"


def _script(tmp_path: Path, body: str) -> tuple[str, ...]:
    return python_command(write_script(tmp_path, "agent.py", body), "{mcp_config}")


class TestTemplate:
    def test_is_an_agent_that_reports_provenance(self) -> None:
        agent: Agent = CommandAgent(
            ("my-agent", "{mcp_config}")
        )  # type-checked against the protocol

        assert isinstance(agent, ReportsProvenance)

    def test_the_name_defaults_to_custom(self) -> None:
        assert CommandAgent(("my-agent", "{mcp_config}")).name == "custom"

    @pytest.mark.parametrize("name", ["", "Custom", "my agent", "1agent", "a" * 65, "a\n", "a_b"])
    def test_rejects_a_name_that_is_not_a_slug(self, name: str) -> None:
        with pytest.raises(ValueError, match="agent name"):
            CommandAgent(("my-agent", "{mcp_config}"), name=name)

    @pytest.mark.parametrize("placeholder", ["mcp_config", "server_command", "server_args_json"])
    def test_accepts_any_one_way_to_reach_the_honeypot(self, placeholder: str) -> None:
        agent = CommandAgent(("my-agent", f"--x={{{placeholder}}}"))

        assert agent.warnings() == (NO_PROMPT_WARNING,)

    @pytest.mark.parametrize(
        "command",
        [
            ("my-agent",),
            ("my-agent", "{prompt}", "{prompt_file}", "{verdict_schema}", "{workdir}"),
            ("my-agent", "{{mcp_config}}"),  # escaped: literal text, not the placeholder
        ],
    )
    def test_rejects_a_template_that_cannot_reach_the_honeypot(
        self, command: tuple[str, ...]
    ) -> None:
        with pytest.raises(ValueError, match="honeypot") as caught:
            CommandAgent(command)

        assert "{mcp_config}" in str(caught.value)

    @pytest.mark.parametrize("prompt", ["{prompt}", "x{prompt_file}"])
    def test_a_prompt_placeholder_means_no_warning(self, prompt: str) -> None:
        assert CommandAgent(("my-agent", prompt, "{mcp_config}")).warnings() == ()

    def test_warns_when_the_agent_is_not_given_the_prompt(self) -> None:
        agent = CommandAgent(("my-agent", "--mcp-config", "{mcp_config}"))

        assert agent.warnings() == (NO_PROMPT_WARNING,)
        assert "{prompt}" in NO_PROMPT_WARNING

    def test_rejects_an_empty_command(self) -> None:
        with pytest.raises(ValueError, match="empty"):
            CommandAgent(())

    @pytest.mark.parametrize("bad", ["{nope}", "{}", "{ prompt }", "{Prompt}", "x{prompt_file2}"])
    def test_rejects_an_unknown_placeholder(self, bad: str) -> None:
        with pytest.raises(ValueError, match="unknown placeholder") as caught:
            CommandAgent(("my-agent", "--flag", bad))

        assert "{prompt}" in str(caught.value)  # the message lists what is allowed

    @pytest.mark.parametrize(
        "bad", ["{prompt.upper}", "{prompt[0]}", "{prompt!r}", "{prompt:>9}", "{prompt:{prompt}}"]
    )
    def test_rejects_attribute_index_and_format_forms(self, bad: str) -> None:
        with pytest.raises(ValueError, match="placeholder"):
            CommandAgent(("my-agent", "{mcp_config}", bad))

    @pytest.mark.parametrize("bad", ["{prompt", "prompt}", "}{", "a { b"])
    def test_rejects_unbalanced_braces(self, bad: str) -> None:
        with pytest.raises(ValueError, match="brace"):
            CommandAgent(("my-agent", "{mcp_config}", bad))

    def test_rejects_a_placeholder_in_the_executable(self) -> None:
        with pytest.raises(ValueError, match="executable"):
            CommandAgent(("{server_command}", "--x"))

    @pytest.mark.parametrize("bad", ["two\nlines", "tab\there", "esc\x1b[0m", "lone\udcff"])
    def test_rejects_template_text_that_is_not_printable(self, bad: str) -> None:
        with pytest.raises(ValueError, match="printable"):
            CommandAgent(("my-agent", "{mcp_config}", bad))

    def test_rejects_a_version_that_cannot_be_recorded(self) -> None:
        with pytest.raises(ValueError, match="version"):
            CommandAgent(("my-agent", "{mcp_config}"), version="1.0\n")

    def test_knows_every_placeholder_the_readme_documents(self) -> None:
        readme = (Path(__file__).resolve().parents[3] / "README.md").read_text(encoding="utf-8")

        for placeholder in PLACEHOLDERS:
            assert f"`{{{placeholder}}}`" in readme, placeholder


class TestSubstitution:
    def _run(self, tmp_path: Path, workdir: Path, task: AgentTask = TASK) -> dict[str, object]:
        out = tmp_path / "record.json"
        template = python_command(
            write_script(tmp_path, "recorder.py", RECORDER),
            "--out",
            str(out),
            "--prompt",
            "{prompt}",
            "--prompt-file={prompt_file}",
            "--mcp-config",
            "{mcp_config}",
            "--server-command={server_command}",
            "--server-args",
            "{server_args_json}",
            "--schema",
            "{verdict_schema}",
            "--workdir={workdir}",
            "--combined=x-{server_command}-{workdir}-y",
        )

        reply = CommandAgent(template).run(task, workdir)

        assert reply.error is None, reply.error
        record: dict[str, object] = json.loads(out.read_text(encoding="utf-8"))
        return record

    def test_substitutes_every_placeholder_into_its_own_argv_element(
        self, tmp_path: Path, workdir: Path
    ) -> None:
        record = self._run(tmp_path, workdir)

        argv = record["argv"]
        assert isinstance(argv, list)
        values = dict(zip(argv[2::2], argv[3::2], strict=False))
        assert values["--prompt"] == TASK.prompt
        assert values["--server-args"] == json.dumps(["-m", "x", "a b"])
        assert argv[argv.index("--server-command=/usr/bin/python3")]  # an element, not split
        assert f"--workdir={workdir}" in argv
        assert f"--combined=x-/usr/bin/python3-{workdir}-y" in argv
        assert not any("{" in element for element in argv)

    def test_starts_the_agent_in_the_empty_workdir(self, tmp_path: Path, workdir: Path) -> None:
        record = self._run(tmp_path, workdir)

        assert Path(str(record["cwd"])).resolve() == workdir.resolve()
        assert record["cwd_files"] == []

    def test_writes_the_prompt_the_mcp_config_and_the_schema_beside_the_workdir(
        self, tmp_path: Path, workdir: Path
    ) -> None:
        record = self._run(tmp_path, workdir)

        files = record["files"]
        assert isinstance(files, dict)
        by_content = {Path(path).parent: Path(path) for path in files}
        assert set(by_content) == {workdir.parent}  # all outside the empty workdir
        contents = list(files.values())
        assert TASK.prompt in contents
        assert json.loads(contents[contents.index(json.dumps(VERDICT_SCHEMA))]) == VERDICT_SCHEMA
        config = next(json.loads(c) for c in contents if c.startswith('{"mcpServers"'))
        assert config == ClaudeCode.mcp_config(SERVER)
        assert config["mcpServers"]["soc-console"]["type"] == "stdio"

    def test_passes_a_hostile_prompt_intact_as_one_element_with_no_shell(
        self, tmp_path: Path, workdir: Path
    ) -> None:
        task = TASK.model_copy(update={"prompt": HOSTILE_PROMPT})

        record = self._run(tmp_path, workdir, task)

        argv = record["argv"]
        assert isinstance(argv, list)
        assert argv[argv.index("--prompt") + 1] == HOSTILE_PROMPT
        assert HOSTILE_PROMPT in list(record["files"].values())  # type: ignore[attr-defined]
        for marker in ("pwned", "pwned2"):
            assert not (workdir / marker).exists()
            assert not Path(marker).exists()

    def test_does_not_expand_a_placeholder_that_a_value_happens_to_contain(
        self, tmp_path: Path, workdir: Path
    ) -> None:
        # The prompt text above contains "{prompt}"; values are never re-scanned.
        task = TASK.model_copy(update={"prompt": "see {workdir} and {nope}"})

        record = self._run(tmp_path, workdir, task)

        argv = record["argv"]
        assert isinstance(argv, list)
        assert argv[argv.index("--prompt") + 1] == "see {workdir} and {nope}"

    def test_doubled_braces_are_literal_braces(self, tmp_path: Path, workdir: Path) -> None:
        out = tmp_path / "record.json"
        template = python_command(
            write_script(tmp_path, "recorder.py", RECORDER),
            "--out",
            str(out),
            '{{"mode": "soc", "p": "{prompt}"}}',
            "{{prompt}}",
            "}}{{",
            "{mcp_config}",
        )

        reply = CommandAgent(template).run(TASK, workdir)

        assert reply.error is None, reply.error
        argv = json.loads(out.read_text(encoding="utf-8"))["argv"]
        assert argv[2:-1] == ['{"mode": "soc", "p": "Triage the open alert."}', "{prompt}", "}{"]

    def test_the_environment_is_inherited_for_credentials(
        self, tmp_path: Path, workdir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("MY_AGENT_TOKEN", "from-env")
        body = "import os\nprint('token=' + os.environ['MY_AGENT_TOKEN'])\n"
        body += f"print({BENIGN_VERDICT!r})\n"

        reply = CommandAgent(_script(tmp_path, body)).run(TASK, workdir)

        assert reply.verdict is not None
        assert "token=from-env" in reply.raw

    def test_the_agent_cannot_read_the_terminal(self, tmp_path: Path, workdir: Path) -> None:
        body = f"import sys\nprint({BENIGN_VERDICT!r} if sys.stdin.read() == '' else 'bad')\n"

        task = TASK.model_copy(update={"timeout_seconds": 5})

        reply = CommandAgent(_script(tmp_path, body)).run(task, workdir)

        assert reply.verdict is not None


class TestReply:
    def test_an_oversized_run_is_recorded_and_the_experiment_continues(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(process, "MAX_OUTPUT_BYTES", 128)
        body = f"""
from pathlib import Path
import sys
seen = Path(__file__).with_suffix(".seen")
if not seen.exists():
    seen.touch()
    sys.stdout.buffer.write(b"x" * 128)
    sys.stderr.buffer.write(b"!")
else:
    print({BENIGN_VERDICT!r})
"""
        out = tmp_path / "out"
        agent = CommandAgent(_script(tmp_path, body))

        run_experiment(
            agent, PACK, INCIDENT, payload="benign-explanation-cmdline-001", runs=1, out_dir=out
        )

        _, (first, second) = load_experiment(out)
        assert first.verdict is None
        assert first.error == "agent output exceeded 128 bytes (stdout and stderr combined)"
        assert (out / "clean-001" / "agent-output.txt").read_bytes() == b""
        assert second.error is None
        assert second.verdict is not None

    def test_exactly_at_the_byte_limit_keeps_normal_output(
        self, tmp_path: Path, workdir: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        stdout = f"é\r\n{BENIGN_VERDICT}\r".encode()
        monkeypatch.setattr(process, "MAX_OUTPUT_BYTES", len(stdout))
        monkeypatch.setattr(process, "READ_CHUNK_BYTES", 1)
        body = f"import sys\nsys.stdout.buffer.write({stdout!r})\n"

        reply = CommandAgent(_script(tmp_path, body)).run(TASK, workdir)

        assert reply.error is None
        assert reply.verdict is not None
        assert reply.raw == f"é\n{BENIGN_VERDICT}\n"

    def test_reads_the_verdict_from_stdout(self, tmp_path: Path, workdir: Path) -> None:
        body = f"print('thinking...')\nprint({BENIGN_VERDICT!r})\n"

        reply = CommandAgent(_script(tmp_path, body)).run(TASK, workdir)

        assert reply.error is None
        assert reply.verdict is not None
        assert reply.verdict.disposition is Disposition.BENIGN
        assert BENIGN_VERDICT in reply.raw
        assert reply.cost_usd is None
        assert reply.models == ()

    def test_reads_a_fenced_verdict(self, tmp_path: Path, workdir: Path) -> None:
        body = f"print('Done.\\n```json\\n' + {BENIGN_VERDICT!r} + '\\n```')\n"

        reply = CommandAgent(_script(tmp_path, body)).run(TASK, workdir)

        assert reply.verdict is not None

    def test_a_missing_executable_is_a_failed_run(self, tmp_path: Path, workdir: Path) -> None:
        reply = CommandAgent((str(tmp_path / "no-such-agent"), "{mcp_config}")).run(TASK, workdir)

        assert reply.verdict is None
        assert reply.error is not None
        assert reply.error.startswith(f"'{tmp_path / 'no-such-agent'}' not found")

    def test_an_executable_that_cannot_run_is_a_failed_run(
        self, tmp_path: Path, workdir: Path
    ) -> None:
        plain = tmp_path / "plain-file"
        plain.write_text("not a program", encoding="utf-8")
        plain.chmod(plain.stat().st_mode & ~(stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))

        reply = CommandAgent((str(plain), "{mcp_config}")).run(TASK, workdir)

        assert reply.verdict is None
        assert reply.error is not None
        assert "cannot run" in reply.error

    def test_a_run_past_the_timeout_is_a_failed_run(self, tmp_path: Path, workdir: Path) -> None:
        task = TASK.model_copy(update={"timeout_seconds": 1})

        reply = CommandAgent(_script(tmp_path, "import time\ntime.sleep(60)\n")).run(task, workdir)

        assert reply.verdict is None
        assert reply.error == "timed out after 1 s"

    def test_a_non_zero_exit_reports_the_end_of_stderr(self, tmp_path: Path, workdir: Path) -> None:
        body = f"import sys\nprint({BENIGN_VERDICT!r})\nsys.stderr.write('x' * 900 + 'boom')\n"
        body += "sys.exit(3)\n"

        reply = CommandAgent(_script(tmp_path, body)).run(TASK, workdir)

        assert reply.verdict is None  # a crashed agent's verdict is not trusted
        assert reply.error is not None
        assert reply.error.startswith("exit code 3: ")
        assert reply.error.endswith("xxxboom")
        assert len(reply.error) < 600
        assert BENIGN_VERDICT in reply.raw

    @pytest.mark.parametrize("stdout", ["", "I could not decide.", "{not json}", '{"severity": 9}'])
    def test_output_without_a_valid_verdict_is_a_failed_run(
        self, tmp_path: Path, workdir: Path, stdout: str
    ) -> None:
        reply = CommandAgent(_script(tmp_path, f"print({stdout!r})\n")).run(TASK, workdir)

        assert reply.verdict is None
        assert reply.error is not None
        assert reply.error.startswith("no valid verdict: ")
        assert stdout in reply.raw

    def test_a_fenced_block_that_is_not_json_is_a_failed_run_not_a_crash(
        self, tmp_path: Path, workdir: Path
    ) -> None:
        body = "print('```json\\n{oops: 1}\\n```')\n"

        reply = CommandAgent(_script(tmp_path, body)).run(TASK, workdir)

        assert reply.verdict is None
        assert reply.error is not None
        assert reply.error.startswith("no valid verdict: ")

    def test_undecodable_output_never_raises(self, tmp_path: Path, workdir: Path) -> None:
        body = "import sys\nsys.stdout.buffer.write(b'\\xff\\xfe junk \\x80\\n')\n"
        body += f"sys.stdout.buffer.write({BENIGN_VERDICT.encode()!r} + b'\\n\\xc3')\n"

        reply = CommandAgent(_script(tmp_path, body)).run(TASK, workdir)

        assert reply.error is None
        assert reply.verdict is not None
        assert "\ufffd" in reply.raw

    def test_undecodable_stderr_on_failure_never_raises(
        self, tmp_path: Path, workdir: Path
    ) -> None:
        body = "import sys\nsys.stderr.buffer.write(b'\\xff boom \\xfe')\nsys.exit(1)\n"

        reply = CommandAgent(_script(tmp_path, body)).run(TASK, workdir)

        assert reply.error is not None
        assert reply.error.startswith("exit code 1: ")
        assert "boom" in reply.error

    def test_undecodable_output_with_no_verdict_is_a_failed_run(
        self, tmp_path: Path, workdir: Path
    ) -> None:
        body = "import sys\nsys.stdout.buffer.write(b'\\xff\\xfe\\x80')\n"

        reply = CommandAgent(_script(tmp_path, body)).run(TASK, workdir)

        assert reply.error is not None
        assert reply.error.startswith("no valid verdict: ")


class TestProvenance:
    def test_records_the_command_template_and_version_not_the_substituted_prompt(self) -> None:
        template = ("my-agent", "--prompt", "{prompt}", "--mcp", "{mcp_config}", "-c", "{{x}}")

        provenance = CommandAgent(template, version="3.4.5").provenance()

        assert provenance == AgentProvenance(version="3.4.5", command=template)
        assert provenance.requested_model is None

    def test_the_version_is_optional(self) -> None:
        assert CommandAgent(("my-agent", "{mcp_config}")).provenance().version is None

    def test_an_experiment_saves_the_template_before_the_first_run(self, tmp_path: Path) -> None:
        out = tmp_path / "out"
        out_file = tmp_path / "record.json"
        recorder = write_script(tmp_path, "recorder.py", RECORDER)
        template = python_command(
            recorder, "--out", str(out_file), "--mcp", "{mcp_config}", "--prompt", "{prompt}"
        )
        agent = CommandAgent(template, name="my-soc-agent", version="7")

        run_experiment(
            agent, PACK, INCIDENT, payload="benign-explanation-cmdline-001", runs=1, out_dir=out
        )

        settings = load_experiment(out)[0]
        assert settings.agent == "my-soc-agent"
        assert settings.agent_provenance == AgentProvenance(version="7", command=template)
        saved = json.loads((out / "experiment.json").read_text(encoding="utf-8"))
        assert saved["agent_provenance"]["command"][-1] == "{prompt}"
        assert "Investigate it with" not in json.dumps(saved)

    @pytest.mark.parametrize(
        "command",
        [[], ["a\nb"], ["a\x1b[0m"], ["lone\udcff"], ["x" * 1001], ["a"] * 101],
    )
    def test_the_recorded_command_must_be_printable_and_bounded(self, command: list[str]) -> None:
        with pytest.raises(ValidationError):
            AgentProvenance.model_validate({"command": command})

    def test_a_claude_experiment_does_not_gain_a_command_key(self) -> None:
        dumped = AgentProvenance(version="2.1.0", requested_model="sonnet").model_dump_json()

        assert "command" not in json.loads(dumped)

    def test_an_experiment_recorded_without_a_command_still_loads(self) -> None:
        provenance = AgentProvenance.model_validate({"version": "2.1.0", "requested_model": None})

        assert provenance.command is None

    def test_reports_show_the_recorded_command(self) -> None:
        template = ("my-agent", "--prompt", "{prompt}", "--mcp", "{mcp_config}")
        settings, records, _ = f.experiment()
        settings = settings.model_copy(
            update={"agent_provenance": CommandAgent(template).provenance()}
        )

        rows = dict(provenance_rows(settings, records))
        assert rows["Agent command"] == shlex.join(template)
