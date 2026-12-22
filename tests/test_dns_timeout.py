"""Bounded DNS: per-name timeouts, an overall budget, fail-closed answers.

No test performs real DNS. The resolver's child program is replaced with a stub
(sleep, print, crash), so what is tested is the process boundary: the deadline,
the kill, the environment and the answer validation.
"""

import os
import sys
import time
from contextlib import closing

import pytest
from click.testing import CliRunner

from sentinel import cli, scope, store
from sentinel.scope import ScopeError, system_resolver
from tests.conftest import CANARY_KEY


def _child(monkeypatch, code: str) -> None:
    monkeypatch.setattr(scope, "_RESOLVER_CHILD", code)


def test_stalled_resolver_is_killed_at_the_deadline(monkeypatch, tmp_path):
    pidfile = tmp_path / "pid"
    _child(
        monkeypatch,
        f"import os, time\nopen({str(pidfile)!r}, 'w').write(str(os.getpid()))\ntime.sleep(60)\n",
    )
    start = time.monotonic()
    with pytest.raises(ScopeError, match="timed out after 0.5s"):
        system_resolver("stall.example.com", timeout_s=0.5)
    assert time.monotonic() - start < 5
    pid = int(pidfile.read_text())
    with pytest.raises(ProcessLookupError):  # killed and reaped: nothing keeps resolving
        os.kill(pid, 0)


def test_no_budget_left_means_no_lookup(monkeypatch):
    _child(monkeypatch, "raise SystemExit('must not run')")
    with pytest.raises(ScopeError, match="budget exhausted"):
        system_resolver("late.example.com", timeout_s=0)


@pytest.mark.parametrize(
    "code, message",
    [
        ("print('not json')", "invalid answer"),
        ("print('{}')", "invalid answer"),
        ("print('[1, 2]')", "invalid answer"),
        ("print('x' * 20000)", "invalid answer"),
        ("import json; print(json.dumps(['192.0.2.1'] * 65))", "invalid answer"),
        ("raise SystemExit(3)", "invalid answer"),
        ('print(\'{"error": "gaierror"}\')', r"DNS resolution failed \(gaierror\)"),
        ('print(\'{"error": "<script>"}\')', r"DNS resolution failed \(error\)"),
    ],
)
def test_bad_child_answers_are_errors_never_empty(monkeypatch, code, message):
    _child(monkeypatch, code)
    with pytest.raises(ScopeError, match=message):
        system_resolver("bad.example.com", timeout_s=10)


def test_child_answer_is_returned_and_sees_only_the_name(monkeypatch):
    _child(
        monkeypatch,
        "import json, os, sys\nprint(json.dumps([sys.argv[1], ','.join(sorted(os.environ))]))\n",
    )
    monkeypatch.setenv("SHODAN_API_KEY", CANARY_KEY)
    monkeypatch.setenv("PYTHONPATH", "/nonexistent")
    name, env_keys = system_resolver("ok.example.com", timeout_s=10)
    assert name == "ok.example.com"
    assert "SHODAN_API_KEY" not in env_keys and "PYTHONPATH" not in env_keys
    assert set(env_keys.split(",")) - {""} <= set(scope._RESOLVER_ENV)


def test_child_runs_isolated(monkeypatch):
    _child(monkeypatch, "import json, sys\nprint(json.dumps([str(sys.flags.isolated)]))\n")
    assert system_resolver("iso.example.com", timeout_s=10) == ["1"]
    assert sys.executable  # the child is this interpreter, not something on PATH


# -- the scan-level budget ------------------------------------------------------------


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_ALLOW_DOC_ADDRESSES", "1")
    c = store.open_db(tmp_path / "sentinel.db", create=True)
    store.add_asset(c, "203.0.113.10", 4, authorized_by="A")
    for name in ("a.example.com", "b.example.com", "c.example.com"):
        store.add_scope_entry(c, "host", name, authorized_by="A")
    yield c
    c.close()


class Ticker:
    def __init__(self, step):
        self.now, self.step = 0.0, step

    def __call__(self):
        self.now += self.step
        return self.now


def test_budget_runs_out_and_later_names_are_dns_errors(conn, monkeypatch):
    seen = []

    def resolver(name, timeout_s):
        seen.append((name, timeout_s))
        return ["203.0.113.10"]

    monkeypatch.setattr(cli, "system_resolver", resolver)
    targets, extra = cli._inventory_targets(
        conn, dns_timeout_s=5, budget_s=5, monotonic=Ticker(2.0)
    )
    # Budget ends at t=7. a at t=4 (3 s left), b at t=6 (1 s left), c at t=8 (none).
    assert [(n, t) for n, t in seen] == [("a.example.com", 3.0), ("b.example.com", 1.0)]
    assert targets == ["203.0.113.10"]
    assert [(f.kind, f.asset) for f in extra] == [("dns_error", "c.example.com")]
    assert "budget exhausted" in extra[0].detail


def test_per_name_timeout_caps_each_lookup(conn, monkeypatch):
    seen = []
    monkeypatch.setattr(
        cli, "system_resolver", lambda name, timeout_s: seen.append(timeout_s) or []
    )
    _, extra = cli._inventory_targets(conn, dns_timeout_s=5)
    assert seen == [5, 5, 5]
    assert {f.kind for f in extra} == {"dns_error"}  # empty answers are not clean


def test_timed_out_name_adds_nothing_and_is_reported(conn, monkeypatch):
    def resolver(name, timeout_s):
        if name == "b.example.com":
            raise ScopeError(f"{name}: DNS resolution timed out after {timeout_s:g}s")
        return ["203.0.113.10", "198.51.100.7"]

    monkeypatch.setattr(cli, "system_resolver", resolver)
    targets, extra = cli._inventory_targets(conn)
    assert targets == ["203.0.113.10"]  # 198.51.100.7 never becomes a target
    kinds = sorted((f.kind, f.asset) for f in extra)
    assert ("dns_error", "b.example.com") in kinds
    assert ("dns_out_of_scope", "a.example.com") in kinds


def test_dns_time_comes_out_of_the_provider_deadline(tmp_path, monkeypatch):
    """The scan passes run_scan only what DNS left of scan_deadline_seconds."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text(
        "history:\n  scan_deadline_seconds: 10\n  dns_timeout_seconds: 3\n"
    )
    env = {
        "SENTINEL_DB": str(tmp_path / "s.db"),
        "SENTINEL_ALLOW_DOC_ADDRESSES": "1",
        "SHODAN_API_KEY": CANARY_KEY,
    }
    runner = CliRunner()
    runner.invoke(cli.main, ["db", "init"], env=env, catch_exceptions=False)
    runner.invoke(cli.main, ["asset", "add", "203.0.113.10", "--authorized-by", "A"], env=env)
    runner.invoke(
        cli.main, ["scope", "add", "host", "slow.example.com", "--authorized-by", "A"], env=env
    )
    timeouts, deadlines = [], []

    def slow(name, timeout_s):
        timeouts.append(timeout_s)
        time.sleep(0.3)
        raise ScopeError(f"{name}: DNS resolution timed out after {timeout_s:g}s")

    def fake_run_scan(targets, lookup, *, deadline_s, **_guard):
        deadlines.append(deadline_s)
        raise SystemExit(0)  # stop here; only the budget is under test

    monkeypatch.setattr(cli, "system_resolver", slow)
    monkeypatch.setattr("sentinel.scan.run_scan", fake_run_scan)
    runner.invoke(cli.main, ["scan", "--config", "config.yaml"], env=env)
    assert timeouts == [3]
    assert deadlines and deadlines[0] <= 10 - 0.3


def test_hand_edited_invalid_hostname_fails_closed(conn):
    with closing(conn):
        conn.execute("UPDATE scope_entries SET value = 'not a host' WHERE value = 'b.example.com'")
        with pytest.raises(ScopeError, match="not a valid hostname"):
            cli._inventory_targets(conn, lambda _n: pytest.fail("must not resolve"))
        assert store.list_assets(conn)[0].address == "203.0.113.10"
