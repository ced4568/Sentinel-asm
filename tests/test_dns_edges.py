"""Hostname answers on shared provider edges are info, private answers are low.

Fake resolver only: no real DNS and no provider lookups. The edge and private
addresses below are DNS answers, never targets; only 203.0.113.10 is authorized.
"""

import pytest

from sentinel import cli, store

CLOUDFLARE = ["104.21.14.221", "172.67.160.158", "2606:4700:3035::6815:edd"]
VERCEL = ["216.198.79.1", "64.29.17.1", "76.76.21.21", "216.150.1.1", "216.150.16.1"]
GITHUB_PAGES = ["185.199.108.153", "2606:50c0:8000::153"]
OVERLAY = ["100.118.4.244"]
PRIVATE = ["10.10.30.226", "192.168.1.5", "fd00::1"]
UNKNOWN_ORIGIN = ["198.51.100.7"]


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_ALLOW_DOC_ADDRESSES", "1")
    c = store.open_db(tmp_path / "sentinel.db", create=True)
    store.add_asset(c, "203.0.113.10", 4, authorized_by="A")
    store.add_scope_entry(c, "host", "a.example.com", authorized_by="A")
    yield c
    c.close()


def _findings(conn, monkeypatch, answers):
    monkeypatch.setattr(cli, "system_resolver", lambda name, timeout_s: answers)
    targets, extra = cli._inventory_targets(conn)
    assert targets == ["203.0.113.10"]  # answers never become targets
    return sorted((f.kind, f.severity) for f in extra), extra


@pytest.mark.parametrize("answers", [CLOUDFLARE, VERCEL, GITHUB_PAGES])
def test_shared_edge_answers_are_info(conn, monkeypatch, answers):
    kinds, extra = _findings(conn, monkeypatch, answers)
    assert kinds == [("dns_out_of_scope", "info")]
    assert "shared provider edge" in extra[0].detail


@pytest.mark.parametrize("answers", [OVERLAY, PRIVATE])
def test_private_answers_are_low(conn, monkeypatch, answers):
    kinds, extra = _findings(conn, monkeypatch, answers)
    assert kinds == [("dns_out_of_scope", "low")]
    assert "non-public" in extra[0].detail


def test_unknown_origin_stays_high(conn, monkeypatch):
    kinds, _ = _findings(conn, monkeypatch, UNKNOWN_ORIGIN)
    assert kinds == [("dns_out_of_scope", "high")]


def test_mixed_answers_keep_the_high_one(conn, monkeypatch):
    kinds, extra = _findings(conn, monkeypatch, CLOUDFLARE[:1] + OVERLAY + UNKNOWN_ORIGIN)
    assert kinds == [
        ("dns_out_of_scope", "high"),
        ("dns_out_of_scope", "info"),
        ("dns_out_of_scope", "low"),
    ]
    high = next(f for f in extra if f.severity == "high")
    assert high.detail.startswith("resolves to 198.51.100.7,")


def test_authorized_answer_alongside_edge_adds_only_the_edge_note(conn, monkeypatch):
    kinds, _ = _findings(conn, monkeypatch, ["203.0.113.10", *CLOUDFLARE[:1]])
    assert kinds == [("dns_out_of_scope", "info")]
