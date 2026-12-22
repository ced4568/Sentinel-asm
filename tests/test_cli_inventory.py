"""End-to-end CLI tests for inventory, persistence, history and db commands.

The provider is mocked with `responses`. Documentation addresses are admitted via
SENTINEL_ALLOW_DOC_ADDRESSES=1, which exists only for tests and local trials.
"""

import json
import stat

import pytest
import responses
from click.testing import CliRunner

from sentinel.cli import main
from tests.conftest import CANARY_KEY, load_fixture


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text(
        "reports:\n  output_dir: ./out\n  format: both\nhistory:\n  stale_after_days: 30\n"
    )
    (tmp_path / ".env").write_text("")
    return {
        "SENTINEL_DB": str(tmp_path / "data" / "sentinel.db"),
        "SENTINEL_ALLOW_DOC_ADDRESSES": "1",
        "SHODAN_API_KEY": CANARY_KEY,
    }


def run(args, env):
    return CliRunner().invoke(main, args, env=env, catch_exceptions=False)


def _setup_inventory(env):
    assert run(["db", "init"], env).exit_code == 0
    for ip in ("203.0.113.10", "203.0.113.11", "203.0.113.12"):
        result = run(["asset", "add", ip, "--authorized-by", "Owner A", "--label", "t"], env)
        assert result.exit_code == 0, result.output


def _mock_provider():
    base = "https://api.shodan.io/shodan/host/"
    responses.add(responses.GET, base + "203.0.113.10", json=load_fixture("host_ipv4.json"))
    responses.add(responses.GET, base + "203.0.113.11", json={"error": "No info"}, status=404)
    responses.add(responses.GET, base + "203.0.113.12", json={"error": "denied"}, status=401)


def test_asset_lifecycle(env):
    assert run(["db", "init"], env).exit_code == 0
    added = run(["asset", "add", "203.0.113.10", "--authorized-by", "Owner A"], env)
    assert "Added 203.0.113.10" in added.output

    assert run(["asset", "add", "203.0.113.10", "--authorized-by", "B"], env).exit_code == 1
    assert "203.0.113.10" in run(["asset", "list"], env).output
    assert run(["asset", "update", "203.0.113.10", "--disable"], env).exit_code == 0
    assert "disabled" in run(["asset", "list"], env).output
    assert run(["asset", "remove", "203.0.113.10"], env).exit_code == 0
    assert run(["asset", "list"], env).output.strip() == "Inventory is empty."
    assert "removed" in run(["asset", "list", "--all"], env).output
    purged = run(["asset", "remove", "203.0.113.10", "--purge", "--yes"], env)
    assert "Purged" in purged.output
    assert run(["asset", "list", "--all"], env).output.strip() == "Inventory is empty."


@pytest.mark.parametrize(
    "address, message",
    [
        ("10.0.0.5", "not a public"),
        ("example.com", "hostnames are not supported"),
        ("203.0.113.0/24", "CIDR"),
    ],
)
def test_asset_add_refuses_out_of_scope_targets(env, address, message):
    run(["db", "init"], env)
    result = run(["asset", "add", address, "--authorized-by", "Owner A"], env)
    assert result.exit_code == 1
    assert message in result.output


def test_documentation_addresses_refused_without_opt_in(env):
    run(["db", "init"], env)
    del env["SENTINEL_ALLOW_DOC_ADDRESSES"]
    result = run(["asset", "add", "203.0.113.10", "--authorized-by", "A"], env)
    assert result.exit_code == 1 and "documentation" in result.output


def test_authorization_attestation_is_required(env):
    run(["db", "init"], env)
    result = run(["asset", "add", "203.0.113.10"], env)
    assert result.exit_code == 2 and "--authorized-by" in result.output


def test_commands_need_a_database(env):
    del env["SENTINEL_DB"]
    assert run(["asset", "list"], env).exit_code == 2
    env["SENTINEL_DB"] = "missing.db"
    result = run(["asset", "list"], env)
    assert result.exit_code == 1 and "db init" in result.output


@responses.activate
def test_inventory_scan_persists_history_and_private_reports(env, tmp_path):
    _setup_inventory(env)
    _mock_provider()

    result = run(["scan", "--config", "config.yaml"], env)

    assert result.exit_code == 0, result.output
    assert "Saved scan #1 (partial)" in result.output
    assert "2 asset(s) UNKNOWN" in result.output
    md = next((tmp_path / "out").glob("scan-*.md"))
    js = next((tmp_path / "out").glob("scan-*.json"))
    assert stat.S_IMODE(md.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "out").stat().st_mode) == 0o700
    text = md.read_text()
    assert "- Assets scanned: 3" in text
    assert "UNKNOWN (not indexed)" in text and "UNKNOWN (lookup failed)" in text
    assert "should-never-be-stored" not in text + js.read_text()  # raw banner
    data = json.loads(js.read_text())
    assert data["report_schema"] == "sentinel.scan-report/2"
    assert "banner" not in data["hosts"][0]["services"][0]
    assert data["hosts"][0]["services"][0]["evidence_sha256"]

    history = run(["history"], env).output
    assert "53/udp, 443/tcp, 8080/tcp" in history
    assert "UNKNOWN (not indexed)" in history and "UNKNOWN (error)" in history

    for path in (tmp_path / "out").iterdir():
        assert CANARY_KEY not in path.read_text()
    assert CANARY_KEY.encode() not in (tmp_path / "data" / "sentinel.db").read_bytes()
    assert CANARY_KEY not in result.output


@responses.activate
def test_adhoc_target_with_db_is_report_only(env):
    _setup_inventory(env)
    _mock_provider()

    result = run(["scan", "--config", "config.yaml", "--target", "203.0.113.10", "--dry-run"], env)

    assert result.exit_code == 0, result.output
    assert "not saved to the DB" in result.output
    assert run(["history"], env).output.strip() == "No history."


def test_scan_with_empty_inventory_errors(env):
    run(["db", "init"], env)
    result = run(["scan", "--config", "config.yaml"], env)
    assert result.exit_code == 1 and "No enabled assets" in result.output


@responses.activate
def test_db_backup_restore_status_and_prune(env, tmp_path):
    _setup_inventory(env)
    _mock_provider()
    run(["scan", "--config", "config.yaml", "--dry-run"], env)

    assert run(["db", "backup", "b.db"], env).exit_code == 0
    assert stat.S_IMODE((tmp_path / "b.db").stat().st_mode) == 0o600
    assert run(["db", "backup", "b.db"], env).exit_code == 1  # no overwrite
    run(["asset", "remove", "203.0.113.10", "--purge", "--yes"], env)

    restored = run(["db", "restore", "b.db", "--yes"], env)
    assert restored.exit_code == 0 and "Previous database kept" in restored.output
    assert "203.0.113.10" in run(["asset", "list"], env).output
    assert "Schema v1; 3 asset(s)" in run(["db", "status"], env).output
    assert "Pruned 0 scan(s)" in run(["db", "prune", "--days", "30"], env).output


def test_aborted_scan_is_recorded_as_failed(env, monkeypatch):
    _setup_inventory(env)

    def boom(*_a, **_k):
        raise KeyboardInterrupt

    monkeypatch.setattr("sentinel.scan.run_scan", boom)
    result = CliRunner().invoke(main, ["scan", "--config", "config.yaml"], env=env)
    assert result.exit_code != 0
    assert "failed" in run(["db", "status"], env).output


@responses.activate
def test_inventory_scan_refuses_out_of_scope_rows(env):
    """Scope is re-checked at scan time: rows that bypassed `asset add` (manual
    edit, restored DB, opt-in since revoked) stop the scan before any lookup."""
    import sqlite3
    from contextlib import closing

    _setup_inventory(env)
    with closing(sqlite3.connect(env["SENTINEL_DB"], isolation_level=None)) as conn:
        conn.execute("UPDATE assets SET address = '10.0.0.5' WHERE address = '203.0.113.11'")

    result = run(["scan", "--config", "config.yaml"], env)
    assert result.exit_code == 1
    assert "10.0.0.5" in result.output and "out of scope" in result.output
    assert len(responses.calls) == 0

    del env["SENTINEL_ALLOW_DOC_ADDRESSES"]  # opt-in revoked: doc addresses now out of scope
    with closing(sqlite3.connect(env["SENTINEL_DB"], isolation_level=None)) as conn:
        conn.execute("DELETE FROM assets WHERE address = '10.0.0.5'")
    result = run(["scan", "--config", "config.yaml"], env)
    assert result.exit_code == 1 and "203.0.113.10" in result.output
    assert len(responses.calls) == 0


@responses.activate
@pytest.mark.parametrize(
    "args, config_targets, opt_in",
    [
        (["--target", "10.0.0.1"], None, True),  # private
        (["--target", "127.0.0.1", "--target", "203.0.113.10"], None, True),  # one bad = none
        (["--target", "203.0.113.10"], None, False),  # documentation, no opt-in
        ([], "  - example.com\n", True),  # hostname from config
        ([], "  - 203.0.113.0/24\n", True),  # CIDR from config
        (["--target", "::1"], None, True),
    ],
)
def test_adhoc_and_config_targets_are_scope_checked(env, tmp_path, args, config_targets, opt_in):
    if config_targets:
        cfg = tmp_path / "config.yaml"
        cfg.write_text(cfg.read_text() + "targets:\n" + config_targets)
    if not opt_in:
        del env["SENTINEL_ALLOW_DOC_ADDRESSES"]
    del env["SENTINEL_DB"]

    result = run(["scan", "--config", "config.yaml", *args], env)

    assert result.exit_code == 1
    assert "out of scope" in result.output and "Nothing was looked up" in result.output
    assert len(responses.calls) == 0
    assert not (tmp_path / "out").exists()
