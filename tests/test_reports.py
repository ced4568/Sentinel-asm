import json
from datetime import UTC, datetime

from sentinel.models import Finding, HostResult, ScanResult, ServiceBanner
from sentinel.reports import generate_json_report, generate_markdown_report


def _sample_scan_result() -> ScanResult:
    return ScanResult(
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        finished_at=datetime(2026, 1, 1, 0, 0, 5, tzinfo=UTC),
        assets=[],
        hosts=[
            HostResult(
                ip="203.0.113.10",
                hostnames=["example.com"],
                org="Example Org",
                services=[
                    ServiceBanner(
                        port=443, transport="tcp", product="nginx", cve_ids=["CVE-2024-1234"]
                    ),
                    ServiceBanner(port=22, transport="tcp", product="OpenSSH"),
                ],
            )
        ],
        findings=[
            Finding(
                kind="new_cve",
                asset="203.0.113.10",
                detail="Port 443: CVE-2024-1234",
                severity="critical",
            ),
        ],
    )


def test_generate_markdown_report(tmp_path):
    result = _sample_scan_result()
    output_path = tmp_path / "report.md"

    written = generate_markdown_report(result, output_path)

    assert written == output_path
    content = output_path.read_text()
    assert "203.0.113.10" in content
    assert "CVE-2024-1234" in content
    assert "CRITICAL" in content
    assert "nginx" in content


def test_generate_json_report(tmp_path):
    result = _sample_scan_result()
    output_path = tmp_path / "report.json"

    written = generate_json_report(result, output_path)

    assert written == output_path
    data = json.loads(output_path.read_text())
    assert data["hosts"][0]["ip"] == "203.0.113.10"
    assert data["findings"][0]["kind"] == "new_cve"


def test_generate_markdown_report_creates_parent_dirs(tmp_path):
    result = _sample_scan_result()
    output_path = tmp_path / "nested" / "dir" / "report.md"

    generate_markdown_report(result, output_path)

    assert output_path.exists()


def test_reports_are_private_and_count_assets(tmp_path):
    import stat

    from sentinel.models import Asset, AssetStatus

    result = _sample_scan_result()
    result.assets = [Asset("203.0.113.10"), Asset("203.0.113.11")]
    result.statuses = [
        AssetStatus("203.0.113.10", "observed"),
        AssetStatus("203.0.113.11", "no_data"),
    ]
    result.hosts[0].services[0].banner = "raw banner must not be exported"
    md = generate_markdown_report(result, tmp_path / "r" / "report.md")
    js = generate_json_report(result, tmp_path / "r" / "report.json")

    assert stat.S_IMODE(md.stat().st_mode) == 0o600
    assert stat.S_IMODE(js.stat().st_mode) == 0o600
    assert stat.S_IMODE(md.parent.stat().st_mode) == 0o700
    text = md.read_text()
    assert "- Assets scanned: 2" in text
    assert "UNKNOWN (not indexed)" in text
    assert "not a live reachability test" in text
    assert "raw banner" not in js.read_text()


def test_existing_report_file_permissions_are_tightened(tmp_path):
    import stat

    target = tmp_path / "report.md"
    target.write_text("old")
    target.chmod(0o644)
    generate_markdown_report(_sample_scan_result(), target)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
