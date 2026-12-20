from datetime import UTC, datetime

from sentinel.models import STATE_ERROR, STATE_NO_DATA, STATE_OBSERVED, HostResult, ServiceBanner
from sentinel.scan import run_scan
from sentinel.shodan_client import NotIndexedError, ShodanClientError

LAST = datetime(2026, 12, 1, tzinfo=UTC)


def _lookup(ip: str) -> HostResult:
    if ip == "203.0.113.2":
        raise NotIndexedError("no information available (not indexed by Shodan)")
    if ip == "203.0.113.3":
        raise ShodanClientError("lookup failed after 3 attempt(s): HTTP 503")
    return HostResult(
        ip="returned-by-provider",
        hostnames=[],
        org=None,
        last_update=LAST,
        services=[
            ServiceBanner(port=443, transport="tcp", cve_ids=["CVE-0000-1"], cvss={}),
            ServiceBanner(port=22, transport="tcp", cve_ids=["CVE-0000-2"], cvss={"CVE-0000-2": 7}),
        ],
    )


def test_every_target_gets_exactly_one_state():
    result = run_scan(
        ["203.0.113.1", "203.0.113.2", "203.0.113.3", "example.com", "::ffff:203.0.113.1"],
        _lookup,
    )

    assert [(s.asset, s.state) for s in result.statuses] == [
        ("203.0.113.1", STATE_OBSERVED),
        ("203.0.113.2", STATE_NO_DATA),
        ("203.0.113.3", STATE_ERROR),
        ("example.com", STATE_ERROR),
        ("203.0.113.1", STATE_OBSERVED),  # mapped IPv6 canonicalised
    ]
    assert len(result.assets) == 5  # fixes "Assets scanned: 0"
    assert result.statuses[0].provider_last_update == LAST
    assert result.hosts[0].ip == "203.0.113.1"  # canonical address, not provider's string
    assert "hostnames are not supported" in (result.statuses[3].error or "")
    assert not result.synthetic


def test_cve_severity_uses_cvss_or_unknown():
    result = run_scan(["203.0.113.1"], _lookup)
    severities = {f.detail.split(":")[0]: f.severity for f in result.findings}
    assert severities == {"Port 443/tcp": "unknown", "Port 22/tcp": "high"}


def test_missing_data_is_never_silently_dropped():
    result = run_scan(["203.0.113.2", "203.0.113.3"], _lookup)
    assert result.hosts == []
    assert {f.kind for f in result.findings} == {"not_indexed", "scan_error"}


def test_overall_deadline_stops_further_lookups():
    ticks = iter([0.0, 0.0, 5.0, 99.0, 99.0])
    calls = []

    def lookup(ip):
        calls.append(ip)
        return _lookup("203.0.113.1")

    result = run_scan(
        ["203.0.113.1", "203.0.113.4", "203.0.113.5"],
        lookup,
        deadline_s=10,
        clock=lambda: next(ticks),
    )

    assert calls == ["203.0.113.1", "203.0.113.4"]
    assert result.statuses[2].state == STATE_ERROR
    assert "deadline" in (result.statuses[2].error or "")


def test_cvss_bands():

    from sentinel.findings import cvss_severity

    for score, band in [
        (10, "critical"),
        (9.0, "critical"),
        (8.9, "high"),
        (7.0, "high"),
        (6.9, "medium"),
        (4.0, "medium"),
        (3.9, "low"),
        (0.1, "low"),
        (0, "info"),
    ]:
        assert cvss_severity(score) == band, score
