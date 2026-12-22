"""v0.4.0 authorized scope: CIDR bounds, hostname rules, cert parsing and the CLI end to end.

Provider mocked with `responses`; DNS is always an injected fake resolver. Documentation
addresses only (RFC 5737/3849), admitted via SENTINEL_ALLOW_DOC_ADDRESSES=1.
"""

import json
from datetime import UTC, datetime

import pytest
import responses
from click.testing import CliRunner

from sentinel import cli, scope
from sentinel.cli import main
from sentinel.scope import ScopeError, expand_cidr, parse_hostname, resolve_hostname
from sentinel.shodan_client import _parse_cert
from tests.conftest import CANARY_KEY, load_fixture

BASE = "https://api.shodan.io/shodan/host/"

# -- CIDR -------------------------------------------------------------------------------


def test_ipv4_slash24_expands_to_254_hosts():
    ips = expand_cidr("203.0.113.0/24", allow_documentation=True)
    assert len(ips) == 254 and str(ips[0]) == "203.0.113.1" and str(ips[-1]) == "203.0.113.254"


@pytest.mark.parametrize("block, count", [("203.0.113.8/31", 2), ("203.0.113.9/32", 1)])
def test_small_ipv4_blocks_keep_every_address(block, count):
    assert len(expand_cidr(block, allow_documentation=True)) == count


def test_ipv6_slash120_expands_to_256():
    assert len(expand_cidr("2001:db8::/120", allow_documentation=True)) == 256


@pytest.mark.parametrize(
    "block", ["203.0.112.0/23", "198.51.0.0/16", "2001:db8::/119", "0.0.0.0/0"]
)
def test_blocks_larger_than_256_addresses_are_refused_not_truncated(block):
    with pytest.raises(ScopeError, match="limited to 256"):
        expand_cidr(block, allow_documentation=True)


@pytest.mark.parametrize(
    "block, match",
    [
        ("10.0.0.0/24", "not a public"),
        ("203.0.113.0/24", "documentation"),  # without opt-in
        ("203.0.113.5/24", "host bits"),
        ("example.com", "not a CIDR"),
    ],
)
def test_bad_blocks_are_refused(block, match):
    with pytest.raises(ScopeError, match=match):
        expand_cidr(block)


# -- hostnames --------------------------------------------------------------------------


@pytest.mark.parametrize("raw", ["WWW.Example.COM.", "a-b.example.org"])
def test_hostnames_normalise(raw):
    assert parse_hostname(raw) == raw.lower().rstrip(".")


@pytest.mark.parametrize(
    "raw",
    [
        "203.0.113.1",
        "2001:db8::1",
        "localhost",
        "*.example.com",
        "-a.example.com",
        "a..example.com",
        "x" * 64 + ".com",
        "",
    ],
)
def test_bad_hostnames_are_refused(raw):
    with pytest.raises(ScopeError):
        parse_hostname(raw)


def test_resolver_answers_are_canonicalised_and_garbage_dropped():
    answers = ["203.0.113.10", "::ffff:203.0.113.10", "fe80::1%eth0", "nonsense", "2001:db8::10"]
    got = resolve_hostname("www.example.com", lambda _name: answers)
    assert [str(ip) for ip in got] == ["203.0.113.10", "2001:db8::10"]


def test_system_resolver_errors_are_scope_errors(monkeypatch):
    def fail(*_a, **_k):
        raise OSError("boom")

    monkeypatch.setattr(scope.socket, "getaddrinfo", fail)
    with pytest.raises(ScopeError, match="DNS resolution failed"):
        scope.system_resolver("www.example.com")


# -- certificates -------------------------------------------------------------------------


def test_provider_cert_block_is_parsed_defensively():
    item = {
        "ssl": {
            "cert": {
                "expires": "20270115120000Z",
                "fingerprint": {"sha256": "AB" * 32},
                "subject": {"CN": "www.example.com"},
            }
        }
    }
    sha, not_after, cn = _parse_cert(item)
    assert sha == "ab" * 32 and cn == "www.example.com"
    assert not_after == datetime(2027, 1, 15, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    "item",
    [
        {},
        {"ssl": "x"},
        {"ssl": {"cert": {"expires": "soon", "fingerprint": {"sha256": "zz"}, "subject": "x"}}},
        {"ssl": {"cert": {"subject": {"CN": "bad\x1b[2J"}}}},
    ],
)
def test_malformed_cert_blocks_yield_nothing(item):
    assert _parse_cert(item) == (None, None, None)


# -- CLI end to end -----------------------------------------------------------------------


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # Fixture data is dated 2026-12-01: a wide freshness window keeps these tests date-proof.
    (tmp_path / "config.yaml").write_text(
        "reports:\n  output_dir: ./out\n  format: both\nhistory:\n  stale_after_days: 36500\n"
    )
    (tmp_path / ".env").write_text("")
    e = {
        "SENTINEL_DB": str(tmp_path / "data" / "sentinel.db"),
        "SENTINEL_ALLOW_DOC_ADDRESSES": "1",
        "SHODAN_API_KEY": CANARY_KEY,
        "SENTINEL_STALE_AFTER_DAYS": "36500",
    }
    assert run(["db", "init"], e).exit_code == 0
    return e


def run(args, env):
    return CliRunner().invoke(main, args, env=env, catch_exceptions=False)


def _ok(args, env):
    result = run(args, env)
    assert result.exit_code == 0, result.output
    return result.output


def _fake_dns(monkeypatch, answers):
    monkeypatch.setattr(cli, "system_resolver", lambda name: answers[name])


@responses.activate
def test_cidr_entry_scans_derived_assets_and_hostname_cannot_widen_scope(
    env, monkeypatch, tmp_path
):
    _ok(["scope", "add", "cidr", "198.51.100.8/30", "--authorized-by", "Owner A"], env)
    _ok(["scope", "add", "host", "WWW.Example.com", "--authorized-by", "Owner A"], env)
    _fake_dns(monkeypatch, {"www.example.com": ["198.51.100.9", "192.0.2.77"]})
    for ip in ("198.51.100.9", "198.51.100.10"):
        responses.add(responses.GET, BASE + ip, json=load_fixture("host_ipv4.json"))

    out = _ok(["scan", "--config", "config.yaml"], env)

    looked_up = sorted(c.request.url.split("/host/")[1].split("?")[0] for c in responses.calls)
    assert looked_up == ["198.51.100.10", "198.51.100.9"]  # 192.0.2.77 never looked up
    assert "Saved scan #1" in out
    md = next((tmp_path / "out").glob("scan-*.md")).read_text()
    assert "192.0.2.77, outside the authorized inventory; not looked up" in md
    assert "## Exposure findings" in md and "## Changes since the previous observation" in md
    listing = _ok(["asset", "list"], env)
    assert "198.51.100.9" in listing and "198.51.100.10" in listing
    data = json.loads(next((tmp_path / "out").glob("scan-*.json")).read_text())
    assert data["report_schema"] == "sentinel.scan-report/3" and data["exposure"]["findings"]


def test_lookup_cap_refuses_whole_scan(env, monkeypatch):
    monkeypatch.setattr(cli, "MAX_LOOKUPS_PER_SCAN", 3)
    _ok(["scope", "add", "cidr", "198.51.100.8/30", "--authorized-by", "Owner A"], env)
    _ok(["asset", "add", "203.0.113.10", "--authorized-by", "Owner A"], env)
    _ok(["asset", "add", "203.0.113.11", "--authorized-by", "Owner A"], env)
    result = run(["scan", "--config", "config.yaml"], env)
    assert result.exit_code == 1 and "exceed the limit of 3" in result.output
    assert "Nothing was looked up" in result.output
    assert "198.51.100.9" not in _ok(["asset", "list"], env)  # nothing written either


def test_cidr_entry_fails_closed_when_doc_opt_in_is_revoked(env):
    _ok(["scope", "add", "cidr", "198.51.100.8/30", "--authorized-by", "Owner A"], env)
    del env["SENTINEL_ALLOW_DOC_ADDRESSES"]
    result = run(["scan", "--config", "config.yaml"], env)
    assert result.exit_code == 1 and "documentation" in result.output


def test_scope_cli_validation_and_removal(env):
    assert (
        "limited to 256"
        in run(["scope", "add", "cidr", "198.51.100.0/23", "--authorized-by", "A"], env).output
    )
    assert (
        "valid hostname"
        in run(["scope", "add", "host", "*.example.com", "--authorized-by", "A"], env).output
    )
    _ok(["scope", "add", "host", "www.example.com", "--authorized-by", "A"], env)
    assert (
        "already a scope entry"
        in run(["scope", "add", "host", "www.example.com", "--authorized-by", "A"], env).output
    )
    assert "www.example.com" in _ok(["scope", "list"], env)
    assert "Removed scope entry #1 and 0 derived" in _ok(["scope", "remove", "1"], env)
    assert "not found" in run(["scope", "remove", "1"], env).output
    assert "No scope entries" in _ok(["scope", "list"], env)


def test_removed_derived_asset_is_not_rescanned(env, monkeypatch):
    monkeypatch.setenv("SENTINEL_ALLOW_DOC_ADDRESSES", "1")
    from contextlib import closing

    from sentinel import store

    _ok(["scope", "add", "cidr", "198.51.100.8/31", "--authorized-by", "Owner A"], env)
    with closing(store.open_db(env["SENTINEL_DB"])) as conn:
        targets, _ = cli._inventory_targets(conn)
        assert targets == ["198.51.100.8", "198.51.100.9"]
        store.remove_asset(conn, "198.51.100.8")
        targets, _ = cli._inventory_targets(conn)
        assert targets == ["198.51.100.9"]  # a person's removal wins over expansion
        assert store.remove_scope_entry(conn, 1) == 1


@responses.activate
def test_policy_baseline_finding_and_exception_commands(env):
    _ok(["asset", "add", "203.0.113.10", "--authorized-by", "Owner A"], env)
    responses.add(responses.GET, BASE + "203.0.113.10", json=load_fixture("host_ipv4.json"))
    assert (
        "nothing to accept" in run(["baseline", "accept", "203.0.113.10", "--by", "A"], env).output
    )
    assert "No policy applies" in _ok(["policy", "show", "203.0.113.10"], env)
    _ok(["policy", "set", "--default", "--allow", "443/tcp", "--by", "Owner A"], env)
    assert "default v1 policy: 443/tcp" in _ok(["policy", "show", "203.0.113.10"], env)
    assert run(["policy", "set", "--by", "A"], env).exit_code == 2
    assert (
        "expected PORT"
        in run(["policy", "set", "--default", "--allow", "http", "--by", "A"], env).output
    )

    _ok(["scan", "--config", "config.yaml"], env)
    out = _ok(["finding", "list"], env)
    assert "unexpected_service" in out and "8080/tcp" in out

    baseline = _ok(["baseline", "accept", "203.0.113.10", "--by", "Owner A"], env)
    assert "from scan #1: 53/udp, 443/tcp, 8080/tcp" in baseline
    assert "accepted by Owner A" in _ok(["baseline", "show", "203.0.113.10"], env)

    fid = next(line.split()[0][1:] for line in out.splitlines() if "8080/tcp" in line)
    _ok(["finding", "ack", fid, "--by", "Owner A", "--reason", "OPS-1"], env)
    assert "open         -> acknowledged" in _ok(["finding", "events", fid], env)

    added = _ok(
        [
            "exception",
            "add",
            "203.0.113.10",
            "--kind",
            "unexpected_service",
            "--key",
            "53/udp",
            "--reason",
            "resolver",
            "--days",
            "30",
            "--by",
            "Owner A",
        ],
        env,
    )
    assert "expires in 30 day(s)" in added
    assert (
        run(
            [
                "exception",
                "add",
                "203.0.113.10",
                "--kind",
                "cve",
                "--key",
                "k",
                "--reason",
                "r",
                "--days",
                "400",
                "--by",
                "A",
            ],
            env,
        ).exit_code
        == 2
    )
    _ok(["scan", "--config", "config.yaml"], env)
    assert "suppressed" in _ok(["finding", "list", "203.0.113.10"], env)
    assert "expires" in _ok(["exception", "list"], env)
    _ok(["exception", "revoke", "1"], env)
    assert "revoked" in _ok(["exception", "list"], env)
    assert "not in the inventory" in run(["policy", "show", "203.0.113.99"], env).output


def test_dns_failures_and_empty_answers_are_reported_not_scanned(env, monkeypatch):
    from contextlib import closing

    from sentinel import store

    _ok(["asset", "add", "203.0.113.10", "--authorized-by", "Owner A"], env)
    _ok(["scope", "add", "host", "a.example.com", "--authorized-by", "A"], env)
    _ok(["scope", "add", "host", "b.example.com", "--authorized-by", "A"], env)
    _ok(["scope", "add", "host", "c.example.com", "--authorized-by", "A"], env)

    def resolver(name):
        if name == "a.example.com":
            raise ScopeError("a.example.com: DNS resolution failed (gaierror)")
        return {"b.example.com": [], "c.example.com": ["203.0.113.10"]}[name]

    with closing(store.open_db(env["SENTINEL_DB"])) as conn:
        targets, extra = cli._inventory_targets(conn, resolver)
    assert targets == ["203.0.113.10"]
    assert [(f.kind, f.asset) for f in extra] == [
        ("dns_error", "a.example.com"),
        ("dns_error", "b.example.com"),
    ]  # c.example.com resolves inside scope: nothing to report


def test_disabled_scope_entry_stops_scanning_its_derived_assets(env, monkeypatch):
    from contextlib import closing

    from sentinel import store

    monkeypatch.setenv("SENTINEL_ALLOW_DOC_ADDRESSES", "1")
    _ok(["scope", "add", "cidr", "198.51.100.8/31", "--authorized-by", "Owner A"], env)
    with closing(store.open_db(env["SENTINEL_DB"])) as conn:
        assert cli._inventory_targets(conn)[0] == ["198.51.100.8", "198.51.100.9"]
        conn.execute("UPDATE scope_entries SET enabled = 0")
        assert cli._inventory_targets(conn)[0] == []


def test_non_cve_vuln_keys_are_dropped():
    from sentinel.shodan_client import _parse_service

    svc = _parse_service(
        {"port": 443, "vulns": {"CVE-2024-12345": {"cvss": 7.5}, "x\n\n## fake": {"cvss": 9}}}
    )
    assert svc is not None
    assert svc.cve_ids == ["CVE-2024-12345"] and svc.cvss == {"CVE-2024-12345": 7.5}
