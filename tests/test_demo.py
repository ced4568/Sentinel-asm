import ipaddress
import json
from importlib import resources

import pytest

import sentinel.demo as demo
from sentinel.demo import DEMO_BANNER, DemoDataError, load_demo_scan

_DOC_NETS = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]
_EXAMPLE_SUFFIXES = (".example.com", ".example.net", ".example.org")


def _is_example_domain(name: str) -> bool:
    return name in ("example.com", "example.net", "example.org") or name.endswith(_EXAMPLE_SUFFIXES)


def test_demo_works_without_shodan_api_key(monkeypatch):
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)

    result = load_demo_scan()

    assert len(result.hosts) == 4
    assert result.findings
    assert any(f.kind == "new_cve" and f.severity == "critical" for f in result.findings)


def test_bundled_data_is_marked_synthetic():
    raw = json.loads(resources.files("sentinel.data").joinpath("demo_scan.json").read_text())

    assert raw["synthetic"] is True
    assert "SYNTHETIC" in raw["notice"]
    assert "synthetic" in DEMO_BANNER


def test_demo_data_uses_only_documentation_addresses_and_example_domains():
    result = load_demo_scan()

    for host in result.hosts:
        ip = ipaddress.ip_address(host.ip)
        assert any(ip in net for net in _DOC_NETS), host.ip
        assert all(_is_example_domain(h) for h in host.hostnames), host.hostnames
        for svc in host.services:
            assert all(c.startswith("CVE-0000-") for c in svc.cve_ids)


class _FakeFiles:
    def __init__(self, text: str):
        self._text = text

    def joinpath(self, _name: str) -> "_FakeFiles":
        return self

    def read_text(self, _encoding: str = "utf-8") -> str:
        return self._text


def _use_fake_data(monkeypatch, text: str) -> None:
    monkeypatch.setattr(demo.resources, "files", lambda _pkg: _FakeFiles(text))


def test_unmarked_data_is_rejected(monkeypatch):
    _use_fake_data(monkeypatch, json.dumps({"synthetic": False, "hosts": []}))

    with pytest.raises(DemoDataError, match="not marked synthetic"):
        load_demo_scan()


def test_invalid_json_is_rejected(monkeypatch):
    _use_fake_data(monkeypatch, "{not json")

    with pytest.raises(DemoDataError, match="Could not load"):
        load_demo_scan()


def test_malformed_structure_is_rejected(monkeypatch):
    _use_fake_data(monkeypatch, json.dumps({"synthetic": True, "hosts": [{"no_ip": 1}]}))

    with pytest.raises(DemoDataError, match="malformed"):
        load_demo_scan()
