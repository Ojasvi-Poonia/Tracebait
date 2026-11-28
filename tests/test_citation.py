"""Keep CITATION.cff in step with the package it cites."""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_citation_version_matches_the_package() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    citation = (ROOT / "CITATION.cff").read_text(encoding="utf-8")

    match = re.search(r"^version: (\S+)$", citation, re.M)

    assert match, "CITATION.cff has no version line"
    assert match.group(1) == project["version"]
