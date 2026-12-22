import responses
from click.testing import CliRunner

from sentinel.cli import main


def _run(args, monkeypatch, tmp_path, env=None):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    monkeypatch.delenv("SENTINEL_MODE", raising=False)
    return CliRunner().invoke(main, args, env=env or {})


def test_demo_flag_writes_labelled_report_without_api_key(monkeypatch, tmp_path):
    result = _run(["scan", "--demo"], monkeypatch, tmp_path)

    assert result.exit_code == 0, result.output
    assert "DEMO — synthetic data" in result.output
    reports = list((tmp_path / "reports").glob("demo-scan-*.md"))
    assert len(reports) == 1
    content = reports[0].read_text()
    assert "DEMO — synthetic data" in content
    assert "192.0.2.10" in content


def test_sentinel_mode_env_demo_selects_demo(monkeypatch, tmp_path):
    result = _run(["scan", "--dry-run"], monkeypatch, tmp_path, env={"SENTINEL_MODE": "demo"})

    assert result.exit_code == 0, result.output
    assert "Demo: 4 host(s)" in result.output
    assert not (tmp_path / "reports").exists()


def test_demo_rejects_explicit_targets(monkeypatch, tmp_path):
    result = _run(["scan", "--demo", "--target", "example.com"], monkeypatch, tmp_path)

    assert result.exit_code != 0
    assert "cannot be used in demo mode" in result.output


def test_invalid_sentinel_mode_is_an_error(monkeypatch, tmp_path):
    result = _run(["scan"], monkeypatch, tmp_path, env={"SENTINEL_MODE": "bogus"})

    assert result.exit_code != 0
    assert "SENTINEL_MODE" in result.output


def test_unset_mode_keeps_live_behaviour_and_requires_config(monkeypatch, tmp_path):
    result = _run(["scan"], monkeypatch, tmp_path)

    assert result.exit_code != 0
    assert "not found" in result.output


def test_live_mode_without_api_key_still_errors(monkeypatch, tmp_path):
    (tmp_path / "config.yaml").write_text("targets:\n  - 203.0.113.10\n")
    (tmp_path / ".env").write_text("")

    result = _run(
        ["scan", "--config", "config.yaml"], monkeypatch, tmp_path, env={"SENTINEL_MODE": "live"}
    )

    assert result.exit_code != 0
    assert "SHODAN_API_KEY" in result.output


@responses.activate
def test_live_scan_uses_shodan_and_writes_report(monkeypatch, tmp_path):
    responses.add(
        responses.GET,
        "https://api.shodan.io/shodan/host/203.0.113.10",
        json={
            "ip_str": "203.0.113.10",
            "hostnames": ["example.com"],
            "data": [{"port": 443, "transport": "tcp", "vulns": {"CVE-0000-0009": {}}}],
        },
    )
    (tmp_path / "config.yaml").write_text(
        "targets:\n  - 203.0.113.10\nreports:\n  output_dir: ./out\n  format: both\n"
    )
    (tmp_path / ".env").write_text("")

    result = _run(
        ["scan", "--config", "config.yaml"],
        monkeypatch,
        tmp_path,
        # v0.3.0: live targets must be public; 203.0.113.10 is a documentation
        # address, so this test opts in the same way local trials do.
        env={"SHODAN_API_KEY": "fake-key", "SENTINEL_ALLOW_DOC_ADDRESSES": "1"},
    )

    assert result.exit_code == 0, result.output
    assert "Scanned 1 host(s), 1 finding(s)." in result.output
    assert len(list((tmp_path / "out").glob("scan-*.md"))) == 1
    assert len(list((tmp_path / "out").glob("scan-*.json"))) == 1
