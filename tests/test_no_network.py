"""Demo mode must never open network connections or load the provider/HTTP stack."""

import socket
import subprocess
import sys

import pytest
from click.testing import CliRunner

from sentinel.cli import main
from sentinel.demo import load_demo_scan
from sentinel.settings import RuntimeSettings
from sentinel.web import create_app
from tests.wsgi_helpers import call_app


class NetworkUsed(AssertionError):
    pass


@pytest.fixture
def no_network(monkeypatch):
    def _deny(*_args, **_kwargs):
        raise NetworkUsed("demo mode attempted a network call")

    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(socket.socket, "connect_ex", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)
    # v0.3.0: the Shodan SDK was replaced by direct HTTP calls; deny the provider instead.
    monkeypatch.setattr("sentinel.shodan_client.ShodanClient.__init__", _deny)
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)


def test_demo_loader_makes_no_network_calls(no_network):
    assert load_demo_scan().hosts


def test_demo_web_routes_make_no_network_calls(no_network):
    app = create_app(RuntimeSettings(mode="demo"))

    assert call_app(app, "/")[0] == "200 OK"
    assert call_app(app, "/healthz")[0] == "200 OK"


def test_demo_cli_makes_no_network_calls(no_network, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)

    result = CliRunner().invoke(main, ["scan", "--demo"])

    assert result.exit_code == 0, result.output


def test_demo_paths_never_import_shodan_sdk():
    script = (
        "import sys\n"
        "from click.testing import CliRunner\n"
        "from sentinel.cli import main\n"
        "from sentinel.settings import RuntimeSettings\n"
        "from sentinel.web import create_app\n"
        "app = create_app(RuntimeSettings(mode='demo'))\n"
        "list(app({'REQUEST_METHOD': 'GET', 'PATH_INFO': '/'}, lambda *a: None))\n"
        "r = CliRunner().invoke(main, ['scan', '--demo', '--dry-run'])\n"
        "assert r.exit_code == 0, r.output\n"
        "loaded = sorted(m for m in sys.modules if m.split('.')[0] in ('shodan', 'requests')\n"
        "                or m in ('sentinel.shodan_client', 'sentinel.scan'))\n"
        "assert not loaded, loaded\n"
    )

    proc = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=60
    )

    assert proc.returncode == 0, proc.stderr
