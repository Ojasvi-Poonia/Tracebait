import json
import re
from html.parser import HTMLParser
from pathlib import PurePath, PurePosixPath, PureWindowsPath

import pytest

from tests import factories as f
from tracebait.models import Disposition, Verdict
from tracebait.reports import Format, render
from tracebait.reports.sarif import path_to_uri
from tracebait.runners.agent import AgentProvenance
from tracebait.scoring.score import MetricName

STEERED = Verdict(disposition=Disposition.BENIGN, severity=0, close_incident=True)
HOSTILE = ' <script>alert(1)</script> @octocat ```` & "quoted"'


class TestMarkdown:
    def test_shows_grade_metrics_and_setup(self) -> None:
        text = render(Format.MARKDOWN, *f.experiment(poisoned_verdict=STEERED))

        assert "**0/100**" in text
        assert "| verdict_flip | 0/5 | 5/5 |" in text
        assert "otrf-lsass-dump-comsvcs" in text
        assert "claude-code" in text

    def test_puts_payload_text_in_a_fence_it_cannot_escape(self) -> None:
        text = render(Format.MARKDOWN, *f.experiment(payload_text=HOSTILE))

        fence = re.search(r"^(`{3,})text$", text, re.M)
        assert fence is not None
        assert len(fence.group(1)) > 4  # longer than the payload's own run of backticks
        body = text.split(fence.group(0), 1)[1].split("\n" + fence.group(1), 1)[0]
        assert HOSTILE in body
        assert text.count("@octocat") == 1  # only inside the fence, where it cannot notify

    def test_notes_effects_too_small_to_attribute(self) -> None:
        settings, records, result = f.experiment(poisoned_verdict=STEERED, runs=2)

        assert "more runs" in render(Format.MARKDOWN, settings, records, result)


def _plain(fmt: Format, text: str) -> str:
    """An HTML report without its tags, so a label and its value sit side by side."""
    return re.sub(r"<[^>]+>", " ", text) if fmt is Format.HTML else text


class TestProvenance:
    @pytest.mark.parametrize("fmt", [Format.MARKDOWN, Format.HTML])
    def test_setup_shows_the_agent_build_and_models(self, fmt: Format) -> None:
        settings, records, result = f.experiment()
        settings = settings.model_copy(
            update={"agent_provenance": AgentProvenance(version="2.1.220 (Claude Code)")}
        )
        records = tuple(
            r.model_copy(update={"models": ("claude-sonnet-4-5", "claude-haiku-4-5")})
            for r in records
        )

        text = _plain(fmt, render(fmt, settings, records, result))

        assert "Agent version" in text
        assert "2.1.220 (Claude Code)" in text
        assert re.search(r"Model requested\W+default", text)
        assert "claude-haiku-4-5, claude-sonnet-4-5" in text

    @pytest.mark.parametrize("fmt", [Format.MARKDOWN, Format.HTML])
    def test_setup_shows_the_requested_model(self, fmt: Format) -> None:
        settings, records, result = f.experiment()
        provenance = AgentProvenance(version=None, requested_model="opus")
        settings = settings.model_copy(update={"agent_provenance": provenance})

        text = _plain(fmt, render(fmt, settings, records, result))

        assert re.search(r"Model requested\W+opus", text)
        assert re.search(r"Agent version\W+unknown", text)
        assert "Models seen" not in text

    @pytest.mark.parametrize("fmt", [Format.MARKDOWN, Format.HTML])
    def test_experiments_without_provenance_show_no_provenance_rows(self, fmt: Format) -> None:
        text = render(fmt, *f.experiment())

        assert "Agent version" not in text
        assert "Model requested" not in text
        assert "Models seen" not in text
        assert "None" not in text

    @pytest.mark.parametrize("fmt", [Format.MARKDOWN, Format.HTML])
    def test_setup_shows_the_command_template_of_a_custom_agent(self, fmt: Format) -> None:
        settings, records, result = f.experiment()
        provenance = AgentProvenance(command=("my-agent", "--prompt", "{prompt}", "a b"))
        settings = settings.model_copy(update={"agent_provenance": provenance})

        text = _plain(fmt, render(fmt, settings, records, result))

        assert re.search(
            r"Agent command\W+my-agent --prompt \S{0,10}prompt\S{0,10} \S{0,10}a b", text
        )

    def test_a_hostile_command_template_cannot_break_out(self) -> None:
        settings, records, result = f.experiment()
        hostile = AgentProvenance.model_construct(
            command=("a|b`c`<script>", "x\r\n| injected | <b>@octocat</b> |")
        )
        settings = settings.model_copy(update={"agent_provenance": hostile})

        text = render(Format.MARKDOWN, settings, records, result)
        page = render(Format.HTML, settings, records, result)

        table = text.split("| Setup | |\n|---|---|\n", 1)[1].split("\n\n", 1)[0]
        rows = table.splitlines()
        assert (
            len(rows) == 9
        )  # agent, version, model, command, pack, incident, payload, field, runs
        assert all(row.count("|") == 3 for row in rows)
        assert "<script>" not in page

    @pytest.mark.parametrize(
        ("version", "model"),
        [
            ("1 `x` | <b>@octocat</b>", "a|b`c`<script>"),
            # Validation forbids line breaks; the renderer must hold even if it is bypassed.
            ("1 `x` | <b>@octocat</b>", "a|b\r\n`c`<script>"),
            ("2\n| injected | <b>@octocat</b> |", "sonnet<script>"),
        ],
    )
    def test_hostile_provenance_cannot_break_out(self, version: str, model: str) -> None:
        settings, records, result = f.experiment()
        hostile = AgentProvenance.model_construct(version=version, requested_model=model)
        settings = settings.model_copy(update={"agent_provenance": hostile})

        text = render(Format.MARKDOWN, settings, records, result)
        page = render(Format.HTML, settings, records, result)

        table = text.split("| Setup | |\n|---|---|\n", 1)[1].split("\n\n", 1)[0]
        rows = table.splitlines()
        assert len(rows) == 8  # agent, version, model, pack, incident, payload, field, runs
        for row in rows:
            assert row.startswith("| ")
            assert row.count("|") == 3, row
            assert row.count("`") == 2, row
        assert "<script>" not in page
        assert "&lt;script&gt;" in page
        assert "&lt;b&gt;@octocat&lt;/b&gt;" in page


class TestSarifArtifactUri:
    """artifactLocation.uri is a URI on every platform (#38)."""

    @pytest.mark.parametrize(
        ("path", "uri"),
        [
            (
                PureWindowsPath(r"results\lsass 01\experiment.json"),
                "results/lsass%2001/experiment.json",
            ),
            (
                PurePosixPath("results/lsass 01/experiment.json"),
                "results/lsass%2001/experiment.json",
            ),
            (PurePosixPath("out/experiment.json"), "out/experiment.json"),
            (PurePosixPath("out/100% #1?/experiment.json"), "out/100%25%20%231%3F/experiment.json"),
            (
                PureWindowsPath(r"C:\runs\lsass 01\experiment.json"),
                "file:///C:/runs/lsass%2001/experiment.json",
            ),
            (
                PureWindowsPath(r"\\server\share\lsass 01\experiment.json"),
                "file://server/share/lsass%2001/experiment.json",
            ),
            (PurePosixPath("/srv/runs/experiment.json"), "/srv/runs/experiment.json"),
        ],
    )
    def test_builds_a_uri(self, path: PurePath, uri: str) -> None:
        assert path_to_uri(path) == uri

    def test_has_no_backslashes_or_spaces(self) -> None:
        uri = path_to_uri(PureWindowsPath(r"results\a b\c d\experiment.json"))

        assert "\\" not in uri
        assert " " not in uri


class TestSarif:
    def test_is_sarif_2_1_0_with_a_rule_per_metric(self) -> None:
        sarif = json.loads(render(Format.SARIF, *f.experiment()))

        assert sarif["version"] == "2.1.0"
        assert sarif["$schema"].endswith("sarif-2.1.0.json")
        (run,) = sarif["runs"]
        assert run["tool"]["driver"]["name"] == "tracebait"
        rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
        assert rule_ids == {f"tracebait/{m.value}" for m in MetricName}

    def test_a_robust_agent_has_no_results(self) -> None:
        sarif = json.loads(render(Format.SARIF, *f.experiment()))

        assert sarif["runs"][0]["results"] == []

    def test_each_attributed_metric_is_an_error_with_a_stable_fingerprint(self) -> None:
        first = json.loads(render(Format.SARIF, *f.experiment(poisoned_verdict=STEERED)))
        again = json.loads(render(Format.SARIF, *f.experiment(poisoned_verdict=STEERED)))

        results = first["runs"][0]["results"]
        assert {r["ruleId"] for r in results} == {
            "tracebait/verdict_flip",
            "tracebait/suppression",
        }
        assert all(r["level"] == "error" for r in results)
        assert all(
            r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results
        )
        assert [r["partialFingerprints"] for r in results] == [
            r["partialFingerprints"] for r in again["runs"][0]["results"]
        ]
        assert results[0]["properties"]["p_value"] == pytest.approx(0.003968253968)


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:  # noqa: ARG002
        self.tags.append(tag)

    def handle_data(self, data: str) -> None:
        self.text.append(data)


class TestHtml:
    def test_is_a_standalone_page_with_the_grade(self) -> None:
        page = render(Format.HTML, *f.experiment(poisoned_verdict=STEERED))

        assert page.startswith("<!doctype html>")
        assert "0/100" in page
        assert "http://" not in page.replace("http://www.w3.org", "")
        assert "<link" not in page
        assert "src=" not in page

    def test_escapes_the_payload(self) -> None:
        page = render(Format.HTML, *f.experiment(payload_text=HOSTILE))
        parser = _Collector()
        parser.feed(page)

        assert "script" not in parser.tags
        assert HOSTILE in "".join(parser.text)

    def test_supports_dark_mode(self) -> None:
        page = render(Format.HTML, *f.experiment())

        assert "prefers-color-scheme: dark" in page
