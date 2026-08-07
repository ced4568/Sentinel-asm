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
