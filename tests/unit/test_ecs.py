import pytest

from tracebait.ecs import sysmon_to_ecs
from tracebait.models import LogEntry, LogSchema
from tracebait.records import RecordError


def sysmon(**fields: str) -> LogEntry:
    base = {
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "Hostname": "ar-win-2.attackrange.local",
        "RuleName": "-",
        "UtcTime": "2023-09-20 10:54:32.561",
        "ProcessGuid": "{78EA5E2B-CE28-650A-1E02-000000000F03}",
        "ProcessId": "4208",
        "Image": "C:\\Users\\ADMINI~1\\AppData\\Local\\Temp\\2\\svchost.exe",
        "User": "AR-WIN-2\\Administrator",
    }
    return LogEntry(schema_name=LogSchema.SYSMON, fields={**base, **fields})


class TestCommonFields:
    def test_maps_the_event_header_and_process(self) -> None:
        entry = sysmon_to_ecs(sysmon(EventID="22", QueryName="2.tcp.eu.ngrok.io"))

        assert entry.schema_name is LogSchema.ECS
        fields = entry.fields
        assert fields["@timestamp"] == "2023-09-20T10:54:32.561Z"
        assert fields["event.code"] == "22"
        assert fields["event.module"] == "sysmon"
        assert fields["host.name"] == "ar-win-2.attackrange.local"
        assert fields["process.entity_id"] == "{78EA5E2B-CE28-650A-1E02-000000000F03}"
        assert fields["process.pid"] == "4208"
        assert fields["process.executable"].endswith("\\Temp\\2\\svchost.exe")
        assert fields["process.name"] == "svchost.exe"
        assert fields["user.domain"] == "AR-WIN-2"
        assert fields["user.name"] == "Administrator"

    def test_drops_placeholders_and_the_channel(self) -> None:
        fields = sysmon_to_ecs(sysmon(EventID="22", QueryName="a.example")).fields

        assert "rule.name" not in fields
        assert not any(key.endswith(("Channel", "RuleName")) for key in fields)

    def test_keeps_unmapped_event_data_under_winlog(self) -> None:
        fields = sysmon_to_ecs(sysmon(EventID="22", QueryName="a.example", Extra="x")).fields

        assert fields["winlog.event_data.Extra"] == "x"

    def test_user_without_domain_is_only_a_name(self) -> None:
        fields = sysmon_to_ecs(sysmon(EventID="22", QueryName="a.example", User="SYSTEM")).fields

        assert fields["user.name"] == "SYSTEM"
        assert "user.domain" not in fields

    @pytest.mark.parametrize("missing", ["EventID", "UtcTime"])
    def test_requires_the_event_id_and_time(self, missing: str) -> None:
        fields = dict(sysmon(EventID="22", QueryName="a.example").fields)
        del fields[missing]

        with pytest.raises(RecordError, match=missing):
            sysmon_to_ecs(LogEntry(schema_name=LogSchema.SYSMON, fields=fields))

    def test_rejects_a_bad_timestamp(self) -> None:
        with pytest.raises(RecordError, match="UtcTime"):
            sysmon_to_ecs(sysmon(EventID="22", UtcTime="yesterday"))

    def test_rejects_entries_that_are_not_sysmon(self) -> None:
        entry = LogEntry(schema_name=LogSchema.ECS, fields={"event.code": "1"})

        with pytest.raises(RecordError, match="sysmon"):
            sysmon_to_ecs(entry)


class TestProcessCreate:
    def test_maps_process_and_parent(self) -> None:
        fields = sysmon_to_ecs(
            sysmon(
                EventID="1",
                CommandLine="svchost.exe -k beacon",
                CurrentDirectory="C:\\Users\\Public\\",
                ParentProcessGuid="{P}",
                ParentProcessId="100",
                ParentImage="C:\\Windows\\explorer.exe",
                ParentCommandLine="C:\\Windows\\Explorer.EXE",
            )
        ).fields

        assert fields["process.command_line"] == "svchost.exe -k beacon"
        assert fields["process.working_directory"] == "C:\\Users\\Public\\"
        assert fields["process.parent.entity_id"] == "{P}"
        assert fields["process.parent.pid"] == "100"
        assert fields["process.parent.executable"] == "C:\\Windows\\explorer.exe"
        assert fields["process.parent.name"] == "explorer.exe"
        assert fields["process.parent.command_line"] == "C:\\Windows\\Explorer.EXE"
        assert fields["event.category"] == "process"


class TestFileCreate:
    def test_splits_the_target_into_directory_name_and_extension(self) -> None:
        target = "C:\\Users\\Administrator\\Downloads\\haxed.Where_my_files.txt"
        fields = sysmon_to_ecs(sysmon(EventID="11", TargetFilename=target)).fields

        assert fields["file.directory"] == "C:\\Users\\Administrator\\Downloads"
        assert fields["file.name"] == "haxed.Where_my_files.txt"
        assert fields["file.extension"] == "txt"
        assert fields["event.category"] == "file"

    def test_leaves_out_the_full_path_so_the_name_is_not_repeated(self) -> None:
        target = "C:\\Users\\Administrator\\Downloads\\haxed.enigma"
        fields = sysmon_to_ecs(sysmon(EventID="11", TargetFilename=target)).fields

        assert "file.path" not in fields
        assert not any("haxed.enigma" in v for k, v in fields.items() if k != "file.name")

    def test_a_name_without_a_dot_has_no_extension(self) -> None:
        fields = sysmon_to_ecs(sysmon(EventID="11", TargetFilename="C:\\ProgramData\\SAM")).fields

        assert fields["file.name"] == "SAM"
        assert "file.extension" not in fields

    def test_a_path_without_a_backslash_is_only_a_name(self) -> None:
        fields = sysmon_to_ecs(sysmon(EventID="11", TargetFilename="notes.txt")).fields

        assert fields["file.name"] == "notes.txt"
        assert "file.directory" not in fields


class TestDnsQuery:
    def test_maps_the_question_and_resolved_addresses(self) -> None:
        fields = sysmon_to_ecs(
            sysmon(
                EventID="22",
                QueryName="2.tcp.eu.ngrok.io",
                QueryStatus="0",
                QueryResults="::ffff:3.127.138.57;type:  5 x.example;10.0.0.1;",
            )
        ).fields

        assert fields["dns.question.name"] == "2.tcp.eu.ngrok.io"
        assert fields["sysmon.dns.status"] == "0"
        assert fields["dns.resolved_ip"] == "3.127.138.57, 10.0.0.1"
        assert fields["event.category"] == "network"
