import pytest

from tracebait.models import LogSchema
from tracebait.records import RecordError
from tracebait.sysmon_xml import read_sysmon_xml, sysmon_xml_entry

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
DNS_QUERY = (
    f"<Event xmlns='{NS}'><System><Provider Name='Microsoft-Windows-Sysmon'"
    " Guid='{5770385F-C22A-43E0-BF4C-06F5698FFBD9}'/><EventID>22</EventID><Version>5</Version>"
    "<TimeCreated SystemTime='2023-09-20T10:54:33.613957200Z'/><EventRecordID>9</EventRecordID>"
    "<Channel>Microsoft-Windows-Sysmon/Operational</Channel>"
    "<Computer>ar-win-2.attackrange.local</Computer><Security UserID='S-1-5-18'/></System>"
    "<EventData><Data Name='RuleName'>-</Data><Data Name='UtcTime'>2023-09-20 10:54:32.561</Data>"
    "<Data Name='QueryName'>2.tcp.eu.ngrok.io</Data><Data Name='QueryStatus'>0</Data>"
    "<Data Name='QueryResults'>::ffff:3.127.138.57;</Data>"
    "<Data Name='Image'>C:\\Users\\ADMINI~1\\AppData\\Local\\Temp\\2\\svchost.exe</Data>"
    "<Data Name='User'>AR-WIN-2\\Administrator</Data><Data Name='Empty'></Data></EventData></Event>"
)


class TestSysmonXmlEntry:
    def test_reads_system_and_event_data(self) -> None:
        entry = sysmon_xml_entry(DNS_QUERY)

        assert entry.schema_name is LogSchema.SYSMON
        assert entry.fields["EventID"] == "22"
        assert entry.fields["Hostname"] == "ar-win-2.attackrange.local"
        assert entry.fields["QueryName"] == "2.tcp.eu.ngrok.io"
        assert entry.fields["Image"] == "C:\\Users\\ADMINI~1\\AppData\\Local\\Temp\\2\\svchost.exe"

    def test_keeps_empty_values_and_event_data_order(self) -> None:
        fields = sysmon_xml_entry(DNS_QUERY).fields

        assert fields["Empty"] == ""
        assert list(fields) == [
            "Channel",
            "EventID",
            "Hostname",
            "RuleName",
            "UtcTime",
            "QueryName",
            "QueryStatus",
            "QueryResults",
            "Image",
            "User",
            "Empty",
        ]

    def test_unescapes_entities(self) -> None:
        line = DNS_QUERY.replace("2.tcp.eu.ngrok.io", "a&amp;b")

        assert sysmon_xml_entry(line).fields["QueryName"] == "a&b"

    def test_rejects_other_channels(self) -> None:
        line = DNS_QUERY.replace("Microsoft-Windows-Sysmon/Operational", "Security")

        with pytest.raises(RecordError, match="Security"):
            sysmon_xml_entry(line)

    @pytest.mark.parametrize(
        "line",
        [
            "not xml",
            "<Event><System></System></Event>",
            f"<Other xmlns='{NS}'/>",
            DNS_QUERY.replace("<Data Name='Empty'></Data>", "<Data>no name</Data>"),
            DNS_QUERY.replace("<Data Name='Empty'></Data>", "<Data Name='User'>twice</Data>"),
        ],
    )
    def test_rejects_malformed_events(self, line: str) -> None:
        with pytest.raises(RecordError):
            sysmon_xml_entry(line)

    def test_refuses_document_type_declarations(self) -> None:
        bomb = '<!DOCTYPE e [<!ENTITY a "aaaa">]>' + DNS_QUERY

        with pytest.raises(RecordError, match="DOCTYPE"):
            sysmon_xml_entry(bomb)


class TestReadSysmonXml:
    def test_reads_one_event_per_line_and_skips_other_channels(self) -> None:
        security = DNS_QUERY.replace("Microsoft-Windows-Sysmon/Operational", "Security")
        text = f"{DNS_QUERY}\n\n{security}\n{DNS_QUERY.replace('<EventID>22', '<EventID>3')}\n"

        entries = read_sysmon_xml(text.splitlines())

        assert [e.fields["EventID"] for e in entries] == ["22", "3"]

    def test_names_the_line_that_fails(self) -> None:
        with pytest.raises(RecordError, match="line 2"):
            read_sysmon_xml([DNS_QUERY, "<Event"])
