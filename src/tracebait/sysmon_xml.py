"""Turn Sysmon events rendered as Windows event XML into log entries.

splunk/attack_data Windows datasets store one ``<Event>`` element per line, as Windows
Event Log renders it. Each entry keeps the channel, the event id and the computer name
(as ``Hostname``, the key OTRF exports use) and every ``<Data Name=...>`` value verbatim
and in order. Nothing else in ``<System>`` is kept: those values describe the logging
pipeline, not the activity.
"""

import xml.etree.ElementTree as ET
from collections.abc import Iterable

from tracebait.models import LogEntry, LogSchema
from tracebait.otrf import SYSMON_CHANNEL
from tracebait.records import RecordError

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def sysmon_xml_entry(line: str) -> LogEntry:
    """A Sysmon log entry for one rendered ``<Event>`` element."""
    channel, fields = _parse(line)
    if channel != SYSMON_CHANNEL:
        raise RecordError(f"event is from channel {channel!r}, not {SYSMON_CHANNEL!r}")
    return LogEntry(schema_name=LogSchema.SYSMON, fields=fields)


def read_sysmon_xml(lines: Iterable[str]) -> tuple[LogEntry, ...]:
    """The Sysmon events in one-event-per-line XML, skipping blank lines and other channels."""
    entries: list[LogEntry] = []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            channel, fields = _parse(line)
        except RecordError as exc:
            raise RecordError(f"line {number}: {exc}") from exc
        if channel == SYSMON_CHANNEL:
            entries.append(LogEntry(schema_name=LogSchema.SYSMON, fields=fields))
    return tuple(entries)


def _parse(line: str) -> tuple[str, dict[str, str]]:
    # Rendered events never carry a DTD; refusing one rules out entity expansion attacks.
    if "<!DOCTYPE" in line.upper():
        raise RecordError("event XML must not contain a DOCTYPE")
    try:
        event = ET.fromstring(line)  # noqa: S314 - DOCTYPE refused above
    except ET.ParseError as exc:
        raise RecordError(f"not a well-formed XML event: {exc}") from exc
    if event.tag != f"{_NS}Event":
        raise RecordError(f"root element is {event.tag!r}, not a Windows <Event>")
    channel = _system_text(event, "Channel")
    fields = {
        "Channel": channel,
        "EventID": _system_text(event, "EventID"),
        "Hostname": _system_text(event, "Computer"),
    }
    for data in event.iterfind(f"{_NS}EventData/{_NS}Data"):
        name = data.get("Name")
        if not name:
            raise RecordError("an EventData <Data> element has no Name")
        if name in fields:
            raise RecordError(f"field {name!r} appears twice in one event")
        fields[name] = data.text or ""
    return channel, fields


def _system_text(event: ET.Element, tag: str) -> str:
    element = event.find(f"{_NS}System/{_NS}{tag}")
    if element is None or not element.text:
        raise RecordError(f"event has no <System><{tag}>")
    return element.text
