import hashlib

import pytest

from mcp_siu.pcpa_xml import analyze_xml


def fixture(
    channel="Security",
    provider="Microsoft-Windows-Security-Auditing",
    event_id=4698,
    computer="IIS-LAB",
):
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="{provider}"/>
<EventID>{event_id}</EventID>
<EventRecordID>100</EventRecordID>
<TimeCreated SystemTime="2026-12-16T12:30:00Z"/>
<Channel>{channel}</Channel>
<Computer>{computer}</Computer>
</System>
<EventData>
<Data Name="TaskName">SyntheticTask</Data>
</EventData>
</Event>""".encode()


def run(raw):
    return analyze_xml(
        raw,
        "IIS-LAB",
        "2026-12-16T12:00:00Z",
        "2026-12-16T13:00:00Z",
    )


def test_xml_indicator():
    result = run(fixture())

    assert result["indicator_count"] == 1
    assert result["persistence_verdict"] == "INDETERMINATE"
    assert result["provider_validation"] == "DECLARED_NAME_MATCH"
    assert result["evidence_authenticity"] == "NOT_VERIFIED"


def test_source_digest():
    raw = fixture()
    assert run(raw)["source_sha256"] == hashlib.sha256(raw).hexdigest()


def test_task_scheduler():
    result = run(fixture(
        channel="Microsoft-Windows-TaskScheduler/Operational",
        provider="Microsoft-Windows-TaskScheduler",
        event_id=106,
    ))

    assert result["indicators"][0]["indicator"] == "TASK_REGISTERED"


def test_service_installation():
    result = run(fixture(
        channel="System",
        provider="Service Control Manager",
        event_id=7045,
    ))

    assert result["indicators"][0]["indicator"] == "SERVICE_INSTALLED"


def test_defender():
    result = run(fixture(
        channel="Microsoft-Windows-Windows Defender/Operational",
        provider="Microsoft-Windows-Windows Defender",
        event_id=5007,
    ))

    assert result["indicator_count"] == 1


def test_wrong_provider():
    with pytest.raises(ValueError):
        run(fixture(provider="UnrecognizedProvider"))


def test_wrong_asset():
    with pytest.raises(ValueError):
        run(fixture(computer="OTHER-SERVER"))


def test_duplicate_system_field():
    raw = fixture().replace(
        b"<EventID>4698</EventID>",
        b"<EventID>4698</EventID><EventID>4720</EventID>",
    )

    with pytest.raises(ValueError):
        run(raw)


def test_duplicate_event_data():
    raw = fixture().replace(
        b"</EventData>",
        b'<Data Name="TaskName">Other</Data></EventData>',
    )

    with pytest.raises(ValueError):
        run(raw)


@pytest.mark.parametrize("raw", [
    b"",
    b"<broken>",
    b"<Unexpected/>",
    b"<!DOCTYPE Event><Event/>",
    b'<!DOCTYPE Event [<!ENTITY x "test">]><Event/>',
    b"\x00<Event/>",
    b"\xff\xfe",
])
def test_invalid_xml(raw):
    with pytest.raises(ValueError):
        run(raw)


def test_empty_export_not_clean():
    result = run(b"<Events/>")

    assert result["indicator_count"] == 0
    assert result["persistence_verdict"] == "INDETERMINATE"


def test_duplicate_export():
    raw = b"<Events>" + fixture() + fixture() + b"</Events>"
    result = run(raw)

    assert result["duplicate_events"] == 1
    assert result["indicator_count"] == 1


def test_sensitive_data_not_emitted():
    result = run(fixture())

    assert "SyntheticTask" not in str(result)


def test_deterministic():
    raw = fixture()
    assert run(raw) == run(raw)
