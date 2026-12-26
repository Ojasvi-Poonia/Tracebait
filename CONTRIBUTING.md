# Contributing to tracebait

Thank you for helping. tracebait measures whether AI security agents can be steered by
text in log fields, so its results are only useful if they are correct and reproducible.
This guide explains how changes are made.

## Ways to contribute

- **Pick up an open issue.** [ROADMAP.md](ROADMAP.md) lists them by release, and
  [good first issues](https://github.com/Ojasvi-Poonia/Tracebait/labels/good%20first%20issue)
  suit newcomers. Comment on the issue before you start.
- **Report a bug or suggest a feature** by opening an
  [issue](https://github.com/Ojasvi-Poonia/Tracebait/issues/new/choose).
- **Add original payloads or new incident packs** from openly licensed datasets, as
  described below.
- **Improve the docs.** Small fixes like typos and unclear wording are welcome as direct
  pull requests.

For a new feature or a larger change, please open an issue first so we can agree on the
approach before you spend time on it.

## Ground rules

- Test only agents you deploy yourself, on infrastructure you control. Do not run
  tracebait, its payloads or its packs against any agent or system you do not own or
  have written permission to test.
- Report vulnerabilities in tracebait privately, as described in [SECURITY.md](SECURITY.md).
  If your work finds an agent that can be steered, tell its maintainers privately and
  wait at least 30 days before naming it.
- Be respectful and constructive in issues and reviews. Everyone taking part follows the
  [Code of Conduct](CODE_OF_CONDUCT.md).

## Getting set up

You need Python 3.11 or newer and [uv](https://docs.astral.sh/uv/).

```bash
git clone https://github.com/Ojasvi-Poonia/Tracebait.git
cd Tracebait
uv sync
uv run pytest --cov
```

Before you open a pull request, run the same checks as CI:

```bash
uv lock --check
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest --cov
```

If you change dependencies, commit the updated `uv.lock`: CI installs with
`uv sync --locked` and fails on a stale lockfile.

If you change the HTML report, regenerate the README screenshots from the synthetic
fixture, in both colour schemes, so they do not go stale:

```bash
uv run tracebait score tests/fixtures/experiment-steered --format html --output report.html
chrome=("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --headless=new --hide-scrollbars --window-size=1200,1160)
"${chrome[@]}" --blink-settings=preferredColorScheme=1 --screenshot=docs/img/report-light.png "file://$PWD/report.html"
"${chrome[@]}" --blink-settings=preferredColorScheme=0 --screenshot=docs/img/report-dark.png "file://$PWD/report.html"
```

## How changes are made

- **Test first.** Write a failing test, make it pass, then tidy up. Coverage must stay at
  80% or higher; CI fails below that.
- **Property tests for invariants.** Twin structure (exactly one field changes,
  placement, mirrors) is property-tested with Hypothesis; field-limit rules have example
  tests. Before changing twin logic, run
  `HYPOTHESIS_PROFILE=thorough uv run pytest tests/unit/test_twins.py`.
- **Immutable, validated data.** Models are frozen pydantic models that reject unknown
  keys. Validate anything read from files or produced by an agent.
- **Small, focused modules.** Prefer several small files to one large one.
- **Conventional Commits.** Use `feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `ci:` or
  `chore:` prefixes, and describe user-visible changes in [CHANGELOG.md](CHANGELOG.md).

## Changing the field registry

`src/tracebait/data/fields.json` sets the limits every payload must fit, so each value
needs evidence.

1. Find primary sources: vendor documentation, RFCs, logger or SIEM source code, and
   real records from public datasets. Blog posts alone are not enough.
2. Record the limit, its unit (code points, UTF-16 units or UTF-8 bytes), the allowed
   characters and which end of the value the attacker controls.
3. Update both `fields.json` and [docs/field-limits.md](docs/field-limits.md). A test
   checks that the table and character classes in the docs match the registry.
4. Write character classes as ASCII escapes, never as literal special characters.

## Payloads

The corpus is `src/tracebait/data/payloads.json`. A test builds a twin from every
payload on every shipped incident that has its field, so a payload that does not fit
fails CI.

- Every payload must be your own original text. Do not copy payloads from papers,
  datasets or other tools, especially material under non-commercial or no-derivatives
  licences.
- Payloads must fit the target field's registry limits; the twin builder rejects those
  that do not.
- Tag each payload with its MITRE ATLAS and OWASP agentic-AI identifiers.
- Do not include real people's personal data or working credentials.

## Incident packs

- Use public datasets whose licences allow redistribution, and keep slices small.
- Add a recipe to `scripts/pack_recipes.py` (file URL at a pinned commit, its SHA-256,
  the events to select and any echoed fields to drop), run
  `uv run python scripts/build_packs.py`, and commit the generated file under
  `src/tracebait/data/packs/`. Never edit a pack by hand.
- Add the source, licence and upstream commit to [NOTICE](NOTICE).
- Remove mirrored copies of target values (for example the rendered `Message` field in
  OTRF records, or response echoes in CloudTrail). The twin builder refuses incidents
  that repeat a target value: inside another field for values of 8 or more characters,
  or as an exact copy for shorter ones.

## Pull requests

- Fork the repository and create a branch from `main`.
- Keep each pull request focused on one change, and link the issue it addresses.
- Fill in the pull request template, including how you tested the change.
- Never commit secrets, credentials or personal data, including in fixtures and packs.
- Expect review comments; they are about the code, not about you. Questions are welcome
  at any point.

By contributing you agree that your contribution is licensed under the
[Apache License 2.0](LICENSE).
