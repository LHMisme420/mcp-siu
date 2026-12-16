import pytest

from mcp_siu.pcpa_iis import (
    indicator, REVIEW_PROCESSES,
    SECURITY, SYSMON, DEFENDER,
)
from mcp_siu.pcpa_windows import analyze, SCHEMA
from mcp_siu.pcpa_xml import analyze_xml


def process(child, parent="w3wp.exe", sysmon=False):
    return {
        "channel": SYSMON if sysmon else SECURITY,
        "event_id": 1 if sysmon else 4688,
        "record_id": 100,
        "computer": "IIS-LAB",
        "timestamp": "2026-12-16T12:30:00Z",
        "data": (
            {"ParentImage": parent, "Image": child}
            if sysmon else
            {
                "ParentProcessName": parent,
                "NewProcessName": child,
            }
        ),
    }


@pytest.mark.parametrize("child", sorted(REVIEW_PROCESSES))
@pytest.mark.parametrize("sysmon", [False, True])
def test_suspicious_child(child, sysmon):
    row = process(child, sysmon=sysmon)

    assert indicator(row) == (
        "web_shells",
        "IIS_WORKER_SUSPICIOUS_CHILD_PROCESS",
    )


def test_windows_path_case():
    row = process(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.EXE",
        r"C:\Windows\System32\inetsrv\W3WP.EXE",
    )

    assert indicator(row) is not None


def test_unrelated_parent():
    assert indicator(
        process("powershell.exe", "explorer.exe")
    ) is None


def test_unlisted_child():
    assert indicator(process("normal-app.exe")) is None


def test_wrong_channel():
    row = process("powershell.exe")
    row["channel"] = "Application"
    assert indicator(row) is None


def test_missing_process_fields():
    row = process("powershell.exe")
    row["data"] = {}
    assert indicator(row) is None


def test_invalid_process_fields():
    row = process(None, parent={})
    assert indicator(row) is None


def test_defender_exclusion_change():
    row = {
        "channel": DEFENDER,
        "event_id": 5007,
        "data": {
            "New Value": (
                r"HKLM\SOFTWARE\Microsoft\Windows Defender"
                r"\Exclusions\Paths\SyntheticPath = 0x0"
            )
        },
    }

    assert indicator(row) == (
        "defender_configuration",
        "DEFENDER_EXCLUSION_CONFIGURATION_CHANGED",
    )


def test_unrelated_defender_change():
    row = {
        "channel": DEFENDER,
        "event_id": 5007,
        "data": {
            "New Value": "Synthetic configuration change"
        },
    }

    assert indicator(row) is None


def test_integrated_analysis():
    row = process("powershell.exe")

    result = analyze({
        "schema": SCHEMA,
        "asset": "IIS-LAB",
        "window_start": "2026-12-16T12:00:00Z",
        "window_end": "2026-12-16T13:00:00Z",
        "events": [row],
    })

    assert result["indicator_count"] == 1
    assert result["persistence_verdict"] == "INDETERMINATE"
    assert result["intent"] == "UNDETERMINED"
    assert result["indicators"][0]["disposition"] == (
        "REQUIRES_INVESTIGATION"
    )


def test_sysmon_xml_integration():
    raw = b'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Microsoft-Windows-Sysmon"/>
<EventID>1</EventID>
<EventRecordID>100</EventRecordID>
<TimeCreated SystemTime="2026-12-16T12:30:00Z"/>
<Channel>Microsoft-Windows-Sysmon/Operational</Channel>
<Computer>IIS-LAB</Computer>
</System>
<EventData>
<Data Name="ParentImage">w3wp.exe</Data>
<Data Name="Image">powershell.exe</Data>
</EventData>
</Event>'''

    result = analyze_xml(
        raw,
        "IIS-LAB",
        "2026-12-16T12:00:00Z",
        "2026-12-16T13:00:00Z",
    )

    assert result["indicator_count"] == 1
    assert result["indicators"][0]["indicator"] == (
        "IIS_WORKER_SUSPICIOUS_CHILD_PROCESS"
    )
    assert result["persistence_verdict"] == "INDETERMINATE"
