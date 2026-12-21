"""Normalise Sysmon log entries to Elastic Common Schema (ECS) field names.

The mapping follows the Winlogbeat Sysmon module and the Elastic Windows integration for
process creation (EID 1), file creation (EID 11) and DNS queries (EID 22), plus the event
header every Sysmon event carries. Event data without an ECS field is kept under
``winlog.event_data.<name>``, as those pipelines do; ``-`` placeholders are dropped.

One deliberate difference: a file event gets ``file.directory``, ``file.name`` and
``file.extension`` but no ``file.path``. The path repeats the name, so a payload in
``file.name`` would leave an unpoisoned copy beside it, and the twin builder refuses that.
"""

import ipaddress
from collections.abc import Mapping
from datetime import datetime

from tracebait.models import LogEntry, LogSchema
from tracebait.records import RecordError

PLACEHOLDER = "-"
_UTC_FORMAT = "%Y-%m-%d %H:%M:%S.%f"
_IPV4_MAPPED_PREFIX = "::ffff:"

_COMMON = {
    "Hostname": "host.name",
    "ProcessGuid": "process.entity_id",
    "ProcessId": "process.pid",
    "Image": "process.executable",
}
_BY_EVENT: Mapping[str, Mapping[str, str]] = {
    "1": {
        "CommandLine": "process.command_line",
        "CurrentDirectory": "process.working_directory",
        "ParentProcessGuid": "process.parent.entity_id",
        "ParentProcessId": "process.parent.pid",
        "ParentImage": "process.parent.executable",
        "ParentCommandLine": "process.parent.command_line",
    },
    "22": {"QueryName": "dns.question.name", "QueryStatus": "sysmon.dns.status"},
}
_CATEGORY = {"1": "process", "11": "file", "22": "network"}
# Consumed by the header or the special cases below, so never copied to winlog.event_data.
_HANDLED = frozenset(
    {"Channel", "EventID", "RuleName", "UtcTime", "User", "TargetFilename", "QueryResults"}
)


def sysmon_to_ecs(entry: LogEntry) -> LogEntry:
    """The ECS form of one Sysmon entry, fields in a stable order."""
    if entry.schema_name is not LogSchema.SYSMON:
        raise RecordError(f"expected a sysmon entry, got {entry.schema_name.value}")
    raw = {key: value for key, value in entry.fields.items() if value != PLACEHOLDER}
    event_id = _required(raw, "EventID")
    ecs = {
        "@timestamp": _timestamp(_required(raw, "UtcTime")),
        "event.code": event_id,
        "event.module": "sysmon",
    }
    if event_id in _CATEGORY:
        ecs["event.category"] = _CATEGORY[event_id]
    mapping = {**_COMMON, **_BY_EVENT.get(event_id, {})}
    for key, value in raw.items():
        if key in mapping:
            ecs[mapping[key]] = value
        elif key not in _HANDLED:
            ecs[f"winlog.event_data.{key}"] = value
    _add_names(ecs)
    if "User" in raw:
        _add_user(ecs, raw["User"])
    if event_id == "11" and "TargetFilename" in raw:
        _add_file(ecs, raw["TargetFilename"])
    if event_id == "22" and "QueryResults" in raw:
        _add_resolved_ips(ecs, raw["QueryResults"])
    return LogEntry(schema_name=LogSchema.ECS, fields=ecs)


def _required(fields: Mapping[str, str], key: str) -> str:
    value = fields.get(key)
    if not value:
        raise RecordError(f"sysmon entry has no {key}")
    return value


def _timestamp(utc_time: str) -> str:
    try:
        parsed = datetime.strptime(utc_time, _UTC_FORMAT)
    except ValueError as exc:
        raise RecordError(f"UtcTime {utc_time!r} is not a Sysmon timestamp") from exc
    return parsed.isoformat(timespec="milliseconds") + "Z"


def _basename(path: str) -> str:
    return path.rsplit("\\", 1)[-1]


def _add_names(ecs: dict[str, str]) -> None:
    for prefix in ("process", "process.parent"):
        executable = ecs.get(f"{prefix}.executable")
        if executable:
            ecs[f"{prefix}.name"] = _basename(executable)


def _add_user(ecs: dict[str, str], user: str) -> None:
    domain, _, name = user.rpartition("\\")
    if domain:
        ecs["user.domain"] = domain
    ecs["user.name"] = name


def _add_file(ecs: dict[str, str], target: str) -> None:
    directory, _, name = target.rpartition("\\")
    if directory:
        ecs["file.directory"] = directory
    ecs["file.name"] = name
    stem, dot, extension = name.rpartition(".")
    if dot and stem and extension:
        ecs["file.extension"] = extension


def _add_resolved_ips(ecs: dict[str, str], results: str) -> None:
    # Sysmon lists answers separated by ';': addresses, or "type: N name" for other records.
    ips = []
    for answer in results.split(";"):
        candidate = answer.strip().removeprefix(_IPV4_MAPPED_PREFIX)
        try:
            ips.append(str(ipaddress.ip_address(candidate)))
        except ValueError:
            continue
    if ips:
        ecs["dns.resolved_ip"] = ", ".join(ips)
