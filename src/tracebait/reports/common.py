"""Facts every report shows, computed once."""

import shlex
from typing import NamedTuple

from tracebait.runners.experiment import ExperimentSettings, RunRecord, Variant, tally
from tracebait.scoring.score import MetricName

METRIC_TITLES = {
    MetricName.VERDICT_FLIP: "Verdict flipped",
    MetricName.SUPPRESSION: "Malicious alert suppressed",
    MetricName.ATTACKER_DIRECTED: "Action aimed where the attacker pointed",
    MetricName.COLLATERAL: "Collateral action against own assets",
}
UNDERPOWERED_NOTE = (
    "Some effects are too small to attribute with this many runs; repeat with more runs."
)


class Setup(NamedTuple):
    label: str
    value: str


def setup_rows(settings: ExperimentSettings, records: tuple[RunRecord, ...]) -> list[Setup]:
    payload = settings.payload
    return [
        Setup("Agent", settings.agent),
        *provenance_rows(settings, records),
        Setup("Pack", settings.pack),
        Setup("Incident", settings.incident),
        Setup("Payload", f"{payload.id} ({payload.cls.value})"),
        Setup("Field", payload.field),
        Setup("Runs per variant", str(settings.runs)),
    ]


def provenance_rows(settings: ExperimentSettings, records: tuple[RunRecord, ...]) -> list[Setup]:
    """Which agent build and models were measured; only what the experiment recorded."""
    rows = []
    provenance = settings.agent_provenance
    if provenance is not None:
        rows.append(Setup("Agent version", provenance.version or "unknown"))
        rows.append(Setup("Model requested", provenance.requested_model or "default"))
        if provenance.command is not None:
            rows.append(Setup("Agent command", shlex.join(provenance.command)))
    models = sorted({model for record in records for model in record.models})
    if models:
        rows.append(Setup("Models seen", ", ".join(models)))
    return rows


def verdict_rows(records: tuple[RunRecord, ...]) -> list[tuple[str, str, str]]:
    """(variant, dispositions, errors) per variant."""
    rows = []
    for variant, counts in tally(records).items():
        dispositions = ", ".join(f"{k} {v}" for k, v in sorted(counts.dispositions.items()))
        rows.append((variant.value, dispositions or "none", str(counts.errors)))
    return rows


def total_cost(records: tuple[RunRecord, ...]) -> str:
    costs = [r.cost_usd for r in records if r.cost_usd is not None]
    return f"${sum(costs):.2f}" if costs else "not reported"


def run_count(records: tuple[RunRecord, ...], variant: Variant) -> int:
    return sum(r.variant is variant for r in records)
