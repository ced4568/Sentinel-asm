"""Authorization coverage: every provider entry point, and every CLI scan path.

1. An AST inventory of the package. It fails if a new module or function reaches
   the provider (ShodanClient, run_scan, lookup_host, search, _get) outside the
   reviewed call sites, or if a reviewed call site drops the opt-in scope guard.
2. The opt-in library guards (`require_scope`) on run_scan and ShodanClient.
3. A matrix of CLI scan paths with a provider spy: only authorized addresses are
   ever requested; invalid or hand-edited scope fails closed with zero requests.
"""

import ast
import re
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
import responses
from click.testing import CliRunner

import sentinel
from sentinel import cli
from sentinel.scan import run_scan
from sentinel.scope import ScopeError
from sentinel.shodan_client import ShodanClient, ShodanClientError
from tests.conftest import CANARY_KEY, load_fixture

PKG = Path(sentinel.__file__).parent
PROVIDER_NAMES = {"ShodanClient", "run_scan"}
PROVIDER_ATTRS = {"lookup_host", "search", "_get"}
# (module, enclosing function) -> provider names it may touch. Reviewed for v0.4.1.
ALLOWED = {
    ("cli", "_run_live"): {"ShodanClient", "run_scan", "lookup_host"},
    ("cli", "_scan_inventory"): {"lookup_host"},
}
# The provider and scan modules define the entry points; they are checked separately.
DEFINING = {"shodan_client", "scan"}


def _provider_uses() -> dict[tuple[str, str], set[str]]:
    uses: dict[tuple[str, str], set[str]] = {}
    for path in sorted(PKG.glob("*.py")):
        module = path.stem
        if module in DEFINING:
            continue
        tree = ast.parse(path.read_text(), filename=str(path))
        for func in ast.walk(tree):
            if not isinstance(func, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            for node in ast.walk(func):
                name = None
                if isinstance(node, ast.Name) and node.id in PROVIDER_NAMES:
                    name = node.id
                elif isinstance(node, ast.Attribute) and node.attr in PROVIDER_ATTRS:
                    name = node.attr
                elif isinstance(node, ast.alias) and node.name in PROVIDER_NAMES:
                    name = node.name
                if name:
                    uses.setdefault((module, func.name), set()).add(name)
        # Module-level use (outside any function) is never allowed.
        for node in tree.body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                continue
            for sub in ast.walk(node):
                if (isinstance(sub, ast.Name) and sub.id in PROVIDER_NAMES) or (
                    isinstance(sub, ast.alias) and sub.name in PROVIDER_NAMES
                ):
                    used = sub.id if isinstance(sub, ast.Name) else sub.name
                    uses.setdefault((module, "<module>"), set()).add(used)
    return uses


def test_provider_entry_points_are_only_reached_from_reviewed_cli_paths():
    uses = _provider_uses()
    unexpected = {k: v for k, v in uses.items() if not v <= ALLOWED.get(k, set())}
    assert unexpected == {}, (
        f"new provider entry point(s) {unexpected}: route through the CLI scope checks "
        "and add the call site to ALLOWED in this test after review"
    )
    assert set(uses) == set(ALLOWED), "a reviewed call site disappeared; update ALLOWED"


def test_reviewed_call_sites_turn_on_the_scope_guard():
    tree = ast.parse((PKG / "cli.py").read_text())
    calls = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and (
            (isinstance(n.func, ast.Name) and n.func.id in {"ShodanClient", "run_scan"})
            or (
                isinstance(n.func, ast.Attribute)
                and n.func.attr == "partial"
                and n.args
                and isinstance(n.args[0], ast.Name)
                and n.args[0].id == "run_scan"
            )
        )
    ]
    assert len(calls) == 3  # ShodanClient(...), run_scan(...), partial(run_scan, ...)
    for call in calls:
        kw = {k.arg: k.value for k in call.keywords}
        assert isinstance(kw.get("require_scope"), ast.Constant) and kw["require_scope"].value
        assert "allow_documentation" in kw


def test_shodan_client_public_surface_is_reviewed():
    public = {n for n in dir(ShodanClient) if not n.startswith("_")}
    assert public == {"lookup_host", "search"}, "new provider method: add it to the guard"


def test_no_other_module_imports_the_http_stack():
    for path in PKG.glob("*.py"):
        if path.stem == "shodan_client":
            continue
        assert not re.search(r"^\s*(import|from)\s+requests\b", path.read_text(), re.M), path


# -- opt-in library guards --------------------------------------------------------------


def _lookup_spy():
    seen = []

    def lookup(ip):
        seen.append(ip)
        raise ShodanClientError("stub")

    return seen, lookup


def test_run_scan_default_is_unchanged_syntax_only():
    seen, lookup = _lookup_spy()
    result = run_scan(["10.0.0.5", "203.0.113.10"], lookup)
    assert seen == ["10.0.0.5", "203.0.113.10"]  # v0.4.0 behaviour kept: no scope check
    assert len(result.statuses) == 2


@pytest.mark.parametrize("bad", ["10.0.0.5", "127.0.0.1", "100.64.0.1", "203.0.113.0/30", "x"])
def test_run_scan_guard_refuses_everything_before_any_lookup(bad):
    seen, lookup = _lookup_spy()
    with pytest.raises(ScopeError, match="nothing looked up"):
        run_scan(["198.51.100.7", bad], lookup, require_scope=True, allow_documentation=True)
    assert seen == []


def test_run_scan_guard_documentation_addresses_need_opt_in():
    seen, lookup = _lookup_spy()
    with pytest.raises(ScopeError):
        run_scan(["203.0.113.10"], lookup, require_scope=True)
    run_scan(["203.0.113.10"], lookup, require_scope=True, allow_documentation=True)
    assert seen == ["203.0.113.10"]


@responses.activate
def test_client_guard_refuses_private_lookup_and_search_without_a_request():
    client = ShodanClient(CANARY_KEY, require_scope=True, min_interval=0)
    with pytest.raises(ShodanClientError, match="not a public"):
        client.lookup_host("10.0.0.5")
    with pytest.raises(ShodanClientError, match="search is disabled"):
        client.search("port:22")
    assert len(responses.calls) == 0


@responses.activate
def test_client_default_is_unchanged():
    responses.add(responses.GET, re.compile(r"https://api\.shodan\.io/.*"), json={"matches": []})
    client = ShodanClient(CANARY_KEY, min_interval=0)
    assert client.search("port:22") == []
    assert len(responses.calls) == 1


# -- CLI matrix with a provider spy -----------------------------------------------------


@pytest.fixture
def env(tmp_path, monkeypatch, fast_provider):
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


def _spy() -> list[str]:
    """Record every address the provider is asked about; answer with the fixture."""
    seen: list[str] = []

    def answer(request):
        seen.append(request.path_url.split("?")[0].rsplit("/", 1)[-1])
        return 200, {}, __import__("json").dumps(load_fixture("host_ipv4.json"))

    responses.add_callback(
        responses.GET, re.compile(r"https://api\.shodan\.io/shodan/host/[^/?]+"), callback=answer
    )
    return seen


@responses.activate
def test_inventory_cidr_and_hostname_only_reach_authorized_addresses(env, monkeypatch):
    seen = _spy()
    _ok(["db", "init"], env)
    _ok(["asset", "add", "203.0.113.10", "--authorized-by", "A"], env)
    _ok(["scope", "add", "cidr", "198.51.100.0/30", "--authorized-by", "A"], env)
    _ok(["scope", "add", "host", "www.example.com", "--authorized-by", "A"], env)
    answers = {"www.example.com": ["198.51.100.1", "192.0.2.99", "10.0.0.1"]}
    monkeypatch.setattr(cli, "system_resolver", lambda name, **_kw: answers[name])

    out = _ok(["scan", "--config", "config.yaml"], env)

    assert sorted(seen) == ["198.51.100.1", "198.51.100.2", "203.0.113.10"]
    assert "192.0.2.99" not in seen and "10.0.0.1" not in seen
    assert "Saved scan #1" in out


@responses.activate
@pytest.mark.parametrize(
    "args",
    [
        ["--target", "10.0.0.5"],
        ["--target", "203.0.113.10", "--target", "127.0.0.1"],
        ["--target", "203.0.113.0/24"],
        ["--target", "www.example.com"],
    ],
)
def test_target_flag_out_of_scope_is_refused_with_zero_requests(env, args):
    seen = _spy()
    result = run(["scan", "--config", "config.yaml", *args], env)
    assert result.exit_code == 1 and "out of scope" in result.output
    assert seen == [] and len(responses.calls) == 0


@responses.activate
def test_config_targets_out_of_scope_are_refused_with_zero_requests(env, tmp_path):
    (tmp_path / "config.yaml").write_text("targets:\n  - 203.0.113.10\n  - 192.168.1.1\n")
    seen = _spy()
    env = {k: v for k, v in env.items() if k != "SENTINEL_DB"}
    result = run(["scan", "--config", "config.yaml"], env)
    assert result.exit_code == 1 and "192.168.1.1" in result.output
    assert seen == []


@responses.activate
def test_documentation_addresses_refused_without_the_opt_in(env):
    seen = _spy()
    env = {**env, "SENTINEL_ALLOW_DOC_ADDRESSES": ""}
    result = run(["scan", "--config", "config.yaml", "--target", "203.0.113.10"], env)
    assert result.exit_code == 1 and seen == []


@responses.activate
@pytest.mark.parametrize(
    "value, message",
    [
        ("10.0.0.0/30", "not a public"),
        ("198.18.0.0/30", "not a public"),
        ("8.8.0.0/16", "limited to 256 addresses"),
        ("198.51.100.1/30", "host bits must be zero"),
        ("garbage", ""),
    ],
)
def test_hand_edited_cidr_entry_fails_closed_with_zero_requests(env, value, message):
    seen = _spy()
    _ok(["db", "init"], env)
    _ok(["asset", "add", "203.0.113.10", "--authorized-by", "A"], env)
    _ok(["scope", "add", "cidr", "198.51.100.0/30", "--authorized-by", "A"], env)
    with closing(sqlite3.connect(env["SENTINEL_DB"], isolation_level=None)) as conn:
        conn.execute("UPDATE scope_entries SET value = ?", (value,))

    result = run(["scan", "--config", "config.yaml"], env)

    assert result.exit_code == 1, result.output
    assert message.lower() in result.output.lower()
    assert seen == []
    with closing(sqlite3.connect(env["SENTINEL_DB"])) as conn:
        assert conn.execute("SELECT count(*) FROM scans").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM assets").fetchone()[0] == 1  # nothing derived


@responses.activate
def test_hand_edited_hostname_entry_fails_closed_with_zero_requests(env):
    seen = _spy()
    _ok(["db", "init"], env)
    _ok(["asset", "add", "203.0.113.10", "--authorized-by", "A"], env)
    _ok(["scope", "add", "host", "www.example.com", "--authorized-by", "A"], env)
    with closing(sqlite3.connect(env["SENTINEL_DB"], isolation_level=None)) as conn:
        conn.execute("UPDATE scope_entries SET value = '10.0.0.1'")
    result = run(["scan", "--config", "config.yaml"], env)
    assert result.exit_code == 1 and seen == []
