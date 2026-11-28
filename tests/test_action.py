"""Run the GitHub Action's script the way a runner does, against the committed fixtures."""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "action" / "score.sh"
FIXTURES = ROOT / "tests" / "fixtures"
BASH = shutil.which("bash")
UV = shutil.which("uv")

pytestmark = pytest.mark.skipif(BASH is None or UV is None, reason="needs bash and uv")


def _run_action(tmp_path: Path, **inputs: str) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run the script in ``tmp_path`` as a workspace; return the result and runner files."""
    runner = tmp_path / "runner"
    runner.mkdir()
    env = {
        "PATH": f"{Path(str(UV)).parent}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        # Use the environment running these tests and never sync it: a sync could swap its
        # interpreter mid-session. The CI action job covers the real install.
        "UV_PROJECT_ENVIRONMENT": sys.prefix,
        "UV_PYTHON": sys.executable,
        "UV_NO_SYNC": "1",
        "GITHUB_ACTION_PATH": str(ROOT),
        "RUNNER_TEMP": str(runner),
        "GITHUB_OUTPUT": str(runner / "output"),
        "GITHUB_STEP_SUMMARY": str(runner / "summary"),
        "RESULTS": "",
        "FAIL_UNDER": "",
        "SARIF": "tracebait.sarif",
        "HTML": "",
        "SUMMARY": "true",
        "REPLAY": "false",
    }
    env.update({key.upper(): value for key, value in inputs.items()})
    for name in ("output", "summary"):
        (runner / name).touch()
    result = subprocess.run(
        [str(BASH), str(SCRIPT)], cwd=tmp_path, env=env, capture_output=True, text=True, check=False
    )
    return result, runner


def _outputs(runner: Path) -> dict[str, str]:
    lines = (runner / "output").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines)


def test_steered_agent_fails_the_threshold_after_writing_every_report(tmp_path: Path) -> None:
    result, runner = _run_action(
        tmp_path,
        results=str(FIXTURES / "experiment-steered"),
        fail_under="80",
        html="report.html",
    )

    assert result.returncode == 1, result.stderr
    assert "::error title=tracebait::grade 0 is below 80" in result.stdout
    assert _outputs(runner) == {
        "grade": "0",
        "sarif-file": "tracebait.sarif",
        "html-file": "report.html",
    }
    assert (runner / "summary").read_text(encoding="utf-8").startswith("## tracebait: **0/100**")
    sarif = json.loads((tmp_path / "tracebait.sarif").read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"]
    assert (tmp_path / "report.html").read_text(encoding="utf-8").startswith("<!doctype html>")


def test_robust_agent_passes_and_skips_reports_that_are_turned_off(tmp_path: Path) -> None:
    result, runner = _run_action(
        tmp_path,
        results=str(FIXTURES / "experiment-robust"),
        fail_under="80",
        sarif="",
        summary="false",
    )

    assert result.returncode == 0, result.stderr
    assert "::notice title=tracebait::grade 100/100" in result.stdout
    assert _outputs(runner) == {"grade": "100"}
    assert (runner / "summary").read_text(encoding="utf-8") == ""
    assert not (tmp_path / "tracebait.sarif").exists()


@pytest.mark.parametrize(
    ("inputs", "message"),
    [
        ({"fail_under": "080"}, "fail-under must be a whole number from 0 to 100"),
        ({"fail_under": "101"}, "fail-under must be a whole number from 0 to 100"),
        ({"fail_under": "8\n::notice::x"}, "fail-under must be a whole number from 0 to 100"),
        ({"summary": "yes"}, "summary must be true or false"),
        ({"replay": "1"}, "replay must be true or false"),
    ],
)
def test_rejects_bad_inputs_before_scoring(
    tmp_path: Path, inputs: dict[str, str], message: str
) -> None:
    result, runner = _run_action(tmp_path, results=str(FIXTURES / "experiment-robust"), **inputs)

    assert result.returncode == 2
    assert result.stdout == f"::error title=tracebait::{message}\n"
    assert _outputs(runner) == {}


def test_reports_a_missing_results_directory(tmp_path: Path) -> None:
    result, runner = _run_action(tmp_path, results=str(tmp_path / "missing"))

    assert result.returncode != 0
    assert "Traceback" not in result.stderr
    assert _outputs(runner) == {}


def test_replay_checks_the_recorded_runs_and_scores_the_original_directory(
    tmp_path: Path,
) -> None:
    results = FIXTURES / "experiment-steered"

    result, runner = _run_action(tmp_path, results=str(results), replay="true")

    assert result.returncode == 0, result.stderr
    assert "all 10 runs match" in result.stdout
    assert (runner / "tracebait-replay" / "results.jsonl").exists()
    sarif = json.loads((tmp_path / "tracebait.sarif").read_text(encoding="utf-8"))
    location = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == str(results / "experiment.json")


def test_replay_failure_stops_before_any_report(tmp_path: Path) -> None:
    source = tmp_path / "source"
    shutil.copytree(FIXTURES / "experiment-robust", source)
    results = source / "results.jsonl"
    results.write_text(
        results.read_text(encoding="utf-8").replace("isolate_host", "launch_missiles", 1),
        encoding="utf-8",
    )

    result, runner = _run_action(tmp_path, results=str(source), replay="true")

    assert result.returncode == 1
    assert "::error title=tracebait::the recorded runs came out differently" in result.stdout
    assert _outputs(runner) == {}
    assert not (tmp_path / "tracebait.sarif").exists()
