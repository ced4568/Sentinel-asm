"""v0.4.2 regressions found by the P0 pilot run (read-only container, unattended use).

F1: a report directory that can't be written gives a clean error, not a traceback.
F2: a logging config that can't be applied falls back to the console.
F3: a scan in which every lookup failed exits 3, so schedulers can alert on it.
"""

import errno
import logging

import pytest
import responses
from click.testing import CliRunner

from sentinel.cli import EXIT_SCAN_FAILED, main
from tests.conftest import CANARY_KEY, load_fixture

BASE = "https://api.shodan.io/shodan/host/"
IPS = ("203.0.113.10", "203.0.113.11")


@pytest.fixture
def env(tmp_path, monkeypatch, fast_provider):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text("reports:\n  output_dir: ./out\n  format: both\n")
    (tmp_path / ".env").write_text("")
    return {
        "SENTINEL_DB": str(tmp_path / "sentinel.db"),
        "SENTINEL_ALLOW_DOC_ADDRESSES": "1",
        "SHODAN_API_KEY": CANARY_KEY,
    }


@pytest.fixture(autouse=True)
def _restore_logging():
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    yield
    root.handlers[:] = handlers
    root.setLevel(level)


def run(args, env):
    return CliRunner().invoke(main, args, env=env)


def _inventory(env):
    assert run(["db", "init"], env).exit_code == 0
    for ip in IPS:
        assert run(["asset", "add", ip, "--authorized-by", "Owner A"], env).exit_code == 0


def _all_lookups_fail():
    for ip in IPS:
        responses.add(responses.GET, BASE + ip, json={"error": "denied"}, status=401)


@responses.activate
def test_failed_inventory_scan_exits_3_and_is_still_saved_and_reported(env, tmp_path):
    _inventory(env)
    _all_lookups_fail()
    result = run(["scan", "--config", "config.yaml"], env)
    assert result.exit_code == EXIT_SCAN_FAILED == 3
    assert "Saved scan #1 (failed)" in result.output
    assert "every lookup errored" in result.stderr
    assert list((tmp_path / "out").glob("scan-*.md")), "report must still be written"
    assert "failed" in run(["db", "status"], env).output


@responses.activate
def test_partial_scan_still_exits_0(env):
    _inventory(env)
    responses.add(responses.GET, BASE + IPS[0], json=load_fixture("host_ipv4.json"))
    responses.add(responses.GET, BASE + IPS[1], json={"error": "denied"}, status=401)
    result = run(["scan", "--config", "config.yaml"], env)
    assert result.exit_code == 0, result.output
    assert "(partial)" in result.output and "UNKNOWN" in result.output


@responses.activate
def test_failed_report_only_and_dry_run_scans_exit_3(env):
    _all_lookups_fail()
    target_args = ["scan", "--config", "config.yaml", "--target", IPS[0], "--target", IPS[1]]
    no_db = {k: v for k, v in env.items() if k != "SENTINEL_DB"}
    assert run(target_args, no_db).exit_code == EXIT_SCAN_FAILED
    assert run([*target_args, "--dry-run"], no_db).exit_code == EXIT_SCAN_FAILED


def _read_only(monkeypatch):
    def refuse(path, _text):
        raise OSError(errno.EROFS, "Read-only file system", str(path))

    monkeypatch.setattr("sentinel.reports.write_private", refuse)


def test_demo_report_on_read_only_fs_is_a_clean_error(env, monkeypatch):
    _read_only(monkeypatch)
    result = run(["scan", "--demo"], env)
    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "Cannot write the report" in result.output and "Read-only file system" in result.output
    assert "Traceback" not in result.output


@responses.activate
def test_live_report_on_read_only_fs_keeps_saved_history(env, monkeypatch):
    _inventory(env)
    responses.add(responses.GET, BASE + IPS[0], json=load_fixture("host_ipv4.json"))
    responses.add(responses.GET, BASE + IPS[1], json=load_fixture("host_ipv4.json"))
    _read_only(monkeypatch)
    result = run(["scan", "--config", "config.yaml"], env)
    assert result.exit_code == 1
    assert "Saved scan #1" in result.output and "Cannot write the report" in result.output
    assert "scan #1" in run(["db", "status"], env).output


@responses.activate
def test_unusable_logging_config_falls_back_to_console(env, tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "logging.yaml").write_text(
        "version: 1\n"
        "handlers:\n"
        "  file:\n"
        "    class: logging.FileHandler\n"
        f"    filename: {tmp_path / 'missing-dir' / 'sentinel.log'}\n"
        "root:\n  level: INFO\n  handlers: [file]\n"
    )
    _inventory(env)
    for ip in IPS:
        responses.add(responses.GET, BASE + ip, json=load_fixture("host_ipv4.json"))
    result = run(["scan", "--config", "config.yaml"], env)
    assert result.exit_code == 0, result.output
    assert "logging to the console" in result.stderr
    assert "Saved scan #1 (ok)" in result.output
    assert CANARY_KEY not in result.output
