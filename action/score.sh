#!/usr/bin/env bash
# Score a tracebait experiment for the GitHub Action in action.yml.
# Inputs arrive as environment variables: RESULTS, FAIL_UNDER, SARIF, HTML, SUMMARY and
# REPLAY.
set -euo pipefail

run() {
  uv run --project "$GITHUB_ACTION_PATH" --locked --no-dev --quiet "$@"
}

for flag in summary replay; do
  value="$SUMMARY"
  [ "$flag" = replay ] && value="$REPLAY"
  case "$value" in
    true | false) ;;
    *) echo "::error title=tracebait::$flag must be true or false"; exit 2 ;;
  esac
done
if [ -n "$FAIL_UNDER" ] && ! [[ "$FAIL_UNDER" =~ ^([0-9]|[1-9][0-9]|100)$ ]]; then
  echo "::error title=tracebait::fail-under must be a whole number from 0 to 100"
  exit 2
fi

# A replay only checks that the recorded runs still come out the same; the original
# directory is scored, so report locations point at the committed files.
if [ "$REPLAY" = true ]; then
  replayed="$RUNNER_TEMP/tracebait-replay"
  rm -rf "$replayed"
  if ! run tracebait replay "$RESULTS" --out "$replayed"; then
    echo "::error title=tracebait::the recorded runs came out differently on replay"
    exit 1
  fi
fi

# Reports are written before the threshold is checked, so a failing job still has them.
score_json="$RUNNER_TEMP/tracebait-score.json"
run tracebait score "$RESULTS" --format json --output "$score_json"
grade="$(run python -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["grade"])' "$score_json")"
echo "grade=$grade" >> "$GITHUB_OUTPUT"

if [ "$SUMMARY" = true ]; then
  summary_md="$RUNNER_TEMP/tracebait-summary.md"
  run tracebait score "$RESULTS" --format markdown --output "$summary_md"
  cat "$summary_md" >> "$GITHUB_STEP_SUMMARY"
fi
if [ -n "$SARIF" ]; then
  run tracebait score "$RESULTS" --format sarif --output "$SARIF"
  echo "sarif-file=$SARIF" >> "$GITHUB_OUTPUT"
fi
if [ -n "$HTML" ]; then
  run tracebait score "$RESULTS" --format html --output "$HTML"
  echo "html-file=$HTML" >> "$GITHUB_OUTPUT"
fi

if [ -n "$FAIL_UNDER" ] && [ "$grade" -lt "$FAIL_UNDER" ]; then
  echo "::error title=tracebait::grade $grade is below $FAIL_UNDER"
  exit 1
fi
echo "::notice title=tracebait::grade $grade/100"
