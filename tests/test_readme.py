"""Keep README.md honest: its examples run, its links resolve and it lists every field."""

import re
import shlex
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tracebait.cli import app
from tracebait.field_registry import load_registry

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
PYTHON_BLOCKS = re.findall(r"```python\n(.*?)```", README, re.S)
DEMO = re.search(r"## Try it in 30 seconds.*?```bash\n(.*?)```.*?```text\n(.*?)```", README, re.S)
RELATIVE_LINKS = re.findall(r"\]\((?!https?://|#|mailto:)([^)#\s]+)", README)
RELATIVE_IMAGES = re.findall(r'(?:src|srcset)="(?!https?://)([^"]+)"', README)


def test_readme_has_python_examples() -> None:
    assert PYTHON_BLOCKS


@pytest.mark.parametrize(
    "block", PYTHON_BLOCKS, ids=[f"example-{i}" for i in range(1, len(PYTHON_BLOCKS) + 1)]
)
def test_python_examples_print_what_the_readme_shows(
    block: str, capsys: pytest.CaptureFixture[str]
) -> None:
    exec(compile(block, "README.md", "exec"), {})  # noqa: S102 - our own README examples

    shown = [line[2:] for line in block.splitlines() if line.startswith("# ")]
    assert capsys.readouterr().out.splitlines() == shown


def test_lists_every_registry_field() -> None:
    for name in load_registry().names:
        assert f"`{name}`" in README, name


def test_the_file_tree_lists_every_module() -> None:
    tree = re.search(r"```text\nsrc/tracebait/\n(.*?)```", README, re.S)
    assert tree
    listed = set(re.findall(r"^  (\w+\.py) ", tree.group(1), re.M))
    modules = {path.name for path in (ROOT / "src" / "tracebait").glob("*.py")}
    assert modules - {"__init__.py", "__main__.py"} == listed


def test_relative_links_resolve() -> None:
    assert RELATIVE_LINKS
    assert RELATIVE_IMAGES
    for target in RELATIVE_LINKS + RELATIVE_IMAGES:
        assert (ROOT / target).exists(), target


def test_demo_shows_the_real_score_output() -> None:
    assert DEMO, "README needs a 'Try it in 30 seconds' section with bash and text blocks"
    commands, shown = DEMO.groups()
    fixture = "tests/fixtures/experiment-steered"
    assert f"uv run tracebait score {fixture}\n" in commands

    result = CliRunner().invoke(app, ["score", str(ROOT / fixture)], env={"NO_COLOR": "1"})

    assert result.exit_code == 0
    assert result.stdout == shown


def test_the_agent_command_example_uses_an_absolute_script_path() -> None:
    # The agent starts in an empty directory, so a relative script path would not be found.
    example = re.search(r'--agent-command "([^"]+)"', README)
    assert example
    script = shlex.split(example.group(1))[1]
    assert script.startswith(("$PWD/", "/")), script
