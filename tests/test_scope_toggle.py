"""Scope enable/disable: pause without losing history; removals always win.

Provider mocked with a spy; DNS is a fake resolver. Documentation addresses only.
"""

import json
import re
import sqlite3
from contextlib import closing

import pytest
import responses
from click.testing import CliRunner

from sentinel import cli, store
from tests.conftest import CANARY_KEY, load_fixture


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text("reports:\n  output_dir: ./out\n  format: json\n")
    (tmp_path / ".env").write_text("")
    return {
        "SENTINEL_DB": str(tmp_path / "data" / "sentinel.db"),
        "SENTINEL_ALLOW_DOC_ADDRESSES": "1",
        "SHODAN_API_KEY": CANARY_KEY,
    }


def run(args, env):
    return CliRunner().invoke(cli.main, args, env=env, catch_exceptions=False)


def _ok(args, env):
    result = run(args, env)
    assert result.exit_code == 0, result.output
    return result.output


@pytest.fixture
def spy(fast_provider):
    seen: list[str] = []

    def answer(request):
        seen.append(request.path_url.split("?")[0].rsplit("/", 1)[-1])
        return 200, {}, json.dumps(load_fixture("host_ipv4.json"))

    with responses.RequestsMock(assert_all_requests_are_fired=False) as mock:
        mock.add_callback(
            responses.GET, re.compile(r"https://api\.shodan\.io/shodan/host/[^/?]+"), answer
        )
        yield seen


@pytest.fixture
def dns(monkeypatch):
    calls: list[str] = []

    def resolver(name, **_kw):
        calls.append(name)
        return ["198.51.100.1"]

    monkeypatch.setattr(cli, "system_resolver", resolver)
    return calls


def _scan(env, seen):
    seen.clear()
    _ok(["scan", "--config", "config.yaml"], env)
    return sorted(seen)


def _setup(env):
    _ok(["db", "init"], env)
    _ok(["asset", "add", "203.0.113.10", "--authorized-by", "A"], env)
    _ok(["scope", "add", "cidr", "198.51.100.0/30", "--authorized-by", "A"], env)  # #1
    _ok(["scope", "add", "host", "www.example.com", "--authorized-by", "A"], env)  # #2


def test_disable_stops_lookups_and_resolution_and_keeps_history(env, spy, dns):
    _setup(env)
    assert _scan(env, spy) == ["198.51.100.1", "198.51.100.2", "203.0.113.10"]
    assert dns == ["www.example.com"]

    assert "Disabled scope entry #1" in _ok(["scope", "disable", "1"], env)
    assert "Disabled scope entry #2" in _ok(["scope", "disable", "2"], env)
    listing = _ok(["scope", "list"], env)
    assert listing.count("DISABLED") == 2 and "2 asset(s)" in listing

    dns.clear()
    assert _scan(env, spy) == ["203.0.113.10"]
    assert dns == []  # a disabled hostname is not even resolved
    # History for the paused addresses is still there.
    assert "198.51.100.1" in _ok(["history", "198.51.100.1"], env)
    with closing(sqlite3.connect(env["SENTINEL_DB"])) as conn:
        rows = conn.execute(
            "SELECT count(*) FROM assets WHERE scope_entry_id = 1 AND deleted_at IS NULL"
        ).fetchone()
        assert rows[0] == 2


def test_enable_resumes_but_never_restores_removed_or_disabled_assets(env, spy, dns):
    _setup(env)
    _scan(env, spy)
    _ok(["scope", "disable", "1"], env)
    _ok(["asset", "remove", "198.51.100.1"], env)  # the operator removes one on purpose
    _ok(["asset", "update", "198.51.100.2", "--disable"], env)  # and pauses another

    assert "Enabled scope entry #1" in _ok(["scope", "enable", "1"], env)
    assert _scan(env, spy) == ["203.0.113.10"]  # neither comes back

    _ok(["scope", "remove", "1"], env)
    _ok(["scope", "add", "cidr", "198.51.100.0/30", "--authorized-by", "A"], env)
    assert _scan(env, spy) == ["203.0.113.10"]  # nor after remove and re-add


def test_explicit_asset_inside_a_cidr_is_independent_of_the_entry(env, spy, dns):
    _ok(["db", "init"], env)
    _ok(["asset", "add", "198.51.100.1", "--authorized-by", "Owner B"], env)  # explicit first
    _ok(["scope", "add", "cidr", "198.51.100.0/30", "--authorized-by", "A"], env)
    assert _scan(env, spy) == ["198.51.100.1", "198.51.100.2"]

    _ok(["scope", "disable", "1"], env)
    assert _scan(env, spy) == ["198.51.100.1"]
    _ok(["scope", "remove", "1"], env)
    assert _scan(env, spy) == ["198.51.100.1"]
    with closing(store.open_db(env["SENTINEL_DB"])) as conn:
        explicit = store.get_asset(conn, "198.51.100.1")
        assert explicit.scope_entry_id is None and explicit.authorized_by == "Owner B"


def test_overlapping_entries_disabling_one_keeps_the_other(env, spy, dns):
    _ok(["db", "init"], env)
    _ok(["scope", "add", "cidr", "198.51.100.0/30", "--authorized-by", "A"], env)  # #1
    _ok(["scope", "add", "cidr", "198.51.100.0/29", "--authorized-by", "B"], env)  # #2
    first = _scan(env, spy)
    assert first == [f"198.51.100.{i}" for i in range(1, 7)]

    _ok(["scope", "disable", "2"], env)
    assert _scan(env, spy) == ["198.51.100.1", "198.51.100.2"]
    _ok(["scope", "disable", "1"], env)
    _ok(["scope", "enable", "2"], env)
    # .1/.2 belong to #1 (disabled) but #2 also authorizes them, so they are scanned.
    assert _scan(env, spy) == first


def test_dangling_entry_reference_is_not_scanned(env, spy, dns):
    _setup(env)
    with closing(sqlite3.connect(env["SENTINEL_DB"], isolation_level=None)) as conn:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute("UPDATE assets SET scope_entry_id = 99 WHERE address = '203.0.113.10'")
    assert "203.0.113.10" not in _scan(env, spy)


@pytest.mark.parametrize("command", ["enable", "disable"])
def test_unknown_entry_is_an_error(env, command):
    _ok(["db", "init"], env)
    result = run(["scope", command, "42"], env)
    assert result.exit_code == 1 and "#42 not found" in result.output


def test_enable_revalidates_the_entry(env, spy, dns):
    _setup(env)
    _ok(["scope", "disable", "1"], env)
    env_no_doc = {**env, "SENTINEL_ALLOW_DOC_ADDRESSES": ""}
    result = run(["scope", "enable", "1"], env_no_doc)
    assert result.exit_code == 1 and "documentation" in result.output.lower()
    assert "DISABLED" in _ok(["scope", "list"], env)
