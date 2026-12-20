"""Shodan provider: parsing, timeouts, retries, rate limiting and secret hygiene.

All HTTP is mocked (`responses`) or served by a loopback stub server. No test
contacts Shodan or any real host.
"""

import hashlib
import http.server
import json
import logging
import threading
from datetime import UTC, datetime

import pytest
import requests
import responses

from sentinel.shodan_client import (
    CONNECT_TIMEOUT_S,
    MAX_RESPONSE_BYTES,
    READ_TIMEOUT_S,
    NotIndexedError,
    ShodanClient,
    ShodanClientError,
)
from tests.conftest import CANARY_KEY, load_fixture

HOST_URL = "https://api.shodan.io/shodan/host/203.0.113.10"


class FakeClock:
    def __init__(self):
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _client(**kwargs) -> tuple[ShodanClient, FakeClock]:
    clock = FakeClock()
    return ShodanClient(CANARY_KEY, sleep=clock.sleep, clock=clock, **kwargs), clock


@responses.activate
def test_observed_host_parses_services_freshness_and_cvss():
    responses.add(responses.GET, HOST_URL, json=load_fixture("host_ipv4.json"))
    client, _ = _client()

    host = client.lookup_host("203.0.113.10")

    assert host.ip == "203.0.113.10"
    assert host.last_update == datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    assert [s.port for s in host.services] == [443, 8080, 53]  # invalid ports dropped
    https = host.services[0]
    assert https.cve_ids == ["CVE-0000-1001", "CVE-0000-1002"]
    assert https.cvss == {"CVE-0000-1001": 9.8, "CVE-0000-1002": 5.0}
    assert https.seen_at == datetime(2026, 12, 1, 9, 59, tzinfo=UTC)
    raw = load_fixture("host_ipv4.json")["data"][0]["data"]
    assert https.evidence_sha256 == hashlib.sha256(raw.encode()).hexdigest()
    assert https.banner is None  # raw banners are never kept
    assert host.services[1].cvss == {}  # CVE without a score
    assert host.services[1].evidence_sha256  # non-UTF-8 banner hashed, not crashed
    assert host.services[2].transport == "udp"


@responses.activate
def test_request_uses_explicit_timeouts_and_no_redirects():
    responses.add(responses.GET, HOST_URL, json=load_fixture("host_ipv4.json"))
    seen = {}
    session = requests.Session()
    original = session.get

    def spy(url, **kwargs):
        seen.update(kwargs)
        return original(url, **kwargs)

    session.get = spy  # type: ignore[method-assign]
    client, _ = _client(session=session)
    client.lookup_host("203.0.113.10")

    assert seen["timeout"] == (CONNECT_TIMEOUT_S, READ_TIMEOUT_S)
    assert seen["allow_redirects"] is False


@responses.activate
def test_404_is_not_indexed_and_not_retried():
    responses.add(responses.GET, HOST_URL, json={"error": "No information available"}, status=404)
    client, clock = _client()

    with pytest.raises(NotIndexedError):
        client.lookup_host("203.0.113.10")
    assert len(responses.calls) == 1
    assert clock.sleeps == []


@pytest.mark.parametrize("status", [401, 403])
@responses.activate
def test_auth_failures_are_not_retried(status):
    responses.add(responses.GET, HOST_URL, json={"error": "denied"}, status=status)
    client, _ = _client()

    with pytest.raises(ShodanClientError, match=f"authentication failed \\(HTTP {status}\\)"):
        client.lookup_host("203.0.113.10")
    assert len(responses.calls) == 1


@responses.activate
def test_429_is_retried_honouring_retry_after():
    responses.add(responses.GET, HOST_URL, status=429, headers={"Retry-After": "7"})
    responses.add(responses.GET, HOST_URL, json=load_fixture("host_ipv4.json"))
    client, clock = _client()

    assert client.lookup_host("203.0.113.10").services
    assert len(responses.calls) == 2
    assert clock.sleeps and clock.sleeps[0] >= 7


@responses.activate
def test_5xx_retries_are_bounded_with_backoff():
    for _ in range(5):
        responses.add(responses.GET, HOST_URL, status=503)
    client, clock = _client(max_retries=2, min_interval=0)

    with pytest.raises(ShodanClientError, match="after 3 attempt"):
        client.lookup_host("203.0.113.10")
    assert len(responses.calls) == 3
    backoffs = [s for s in clock.sleeps if s > 0]
    assert len(backoffs) == 2
    assert all(0 < s <= 30 for s in backoffs)


@responses.activate
def test_timeouts_are_retried_then_reported_without_details():
    for _ in range(3):
        responses.add(responses.GET, HOST_URL, body=requests.ConnectTimeout(f"{HOST_URL}?key=x"))
    client, _ = _client(max_retries=2)

    with pytest.raises(ShodanClientError) as excinfo:
        client.lookup_host("203.0.113.10")
    assert "ConnectTimeout" in str(excinfo.value)
    assert "api.shodan.io" not in str(excinfo.value)


@pytest.mark.parametrize(
    "kwargs, match",
    [
        ({"body": "not json"}, "malformed"),
        ({"json": ["a", "list"]}, "expected an object"),
        ({"body": b"\xff\xfe\x00"}, "malformed"),
        ({"status": 302, "headers": {"Location": "https://elsewhere.example/"}}, "HTTP 302"),
        ({"status": 418}, "HTTP 418"),
    ],
)
@responses.activate
def test_bad_responses_are_errors(kwargs, match):
    responses.add(responses.GET, HOST_URL, **kwargs)
    client, _ = _client()

    with pytest.raises(ShodanClientError, match=match):
        client.lookup_host("203.0.113.10")
    assert len(responses.calls) == 1  # redirect not followed, nothing retried


@responses.activate
def test_oversized_response_is_rejected():
    responses.add(responses.GET, HOST_URL, body=b"x" * (MAX_RESPONSE_BYTES + 1))
    client, _ = _client()

    with pytest.raises(ShodanClientError, match="too large"):
        client.lookup_host("203.0.113.10")


@responses.activate
def test_requests_are_rate_limited():
    responses.add(responses.GET, HOST_URL, json=load_fixture("host_ipv4.json"))
    responses.add(responses.GET, HOST_URL, json=load_fixture("host_ipv4.json"))
    client, clock = _client(min_interval=1.0)

    client.lookup_host("203.0.113.10")
    client.lookup_host("203.0.113.10")

    assert clock.sleeps == [1.0]


@pytest.mark.parametrize("target", ["example.com", "203.0.113.0/24", "1.2.3.4/../x"])
def test_non_ip_targets_never_reach_the_network(target):
    with responses.RequestsMock() as rsps:  # any request would raise
        client, _ = _client()
        with pytest.raises(ShodanClientError):
            client.lookup_host(target)
        assert len(rsps.calls) == 0


def test_empty_key_is_refused_and_repr_hides_key():
    with pytest.raises(ShodanClientError):
        ShodanClient("")
    assert CANARY_KEY not in repr(ShodanClient(CANARY_KEY))


@responses.activate
def test_search_keeps_compatible_shape():
    responses.add(
        responses.GET,
        "https://api.shodan.io/shodan/host/search",
        json={
            "matches": [
                {"ip_str": "203.0.113.10", "port": 443, "transport": "tcp"},
                {"ip_str": "203.0.113.10", "port": 80, "transport": "tcp"},
                {"ip_str": "203.0.113.11", "port": 22, "transport": "tcp"},
            ]
        },
    )
    client, _ = _client()

    hosts = client.search("org:example", limit=2)

    assert len(hosts) == 1
    assert {s.port for s in hosts[0].services} == {443, 80}


# -- secret hygiene against a real local HTTP server ---------------------------


class _Stub(http.server.BaseHTTPRequestHandler):
    status = 500

    def do_GET(self):  # noqa: N802
        body = json.dumps({"error": f"echo {self.path}"}).encode()
        self.send_response(self.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def stub_server():
    server = http.server.HTTPServer(("127.0.0.1", 0), _Stub)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.mark.parametrize("status", [500, 401, 404, 200])
def test_key_never_appears_in_logs_or_errors(stub_server, caplog, status):
    """Run with DEBUG logging over a real socket so urllib3 actually logs request lines."""
    _Stub.status = status
    caplog.set_level(logging.DEBUG)
    client = ShodanClient(CANARY_KEY, base_url=stub_server, sleep=lambda _s: None, max_retries=1)

    try:
        client.lookup_host("203.0.113.10")
    except ShodanClientError as exc:
        message = str(exc) + repr(exc)
    else:
        message = ""

    assert CANARY_KEY not in caplog.text
    assert CANARY_KEY not in message
    assert "key=" not in message


def test_connection_refused_error_hides_url_and_key(caplog):
    caplog.set_level(logging.DEBUG)
    client = ShodanClient(
        CANARY_KEY, base_url="http://127.0.0.1:9", sleep=lambda _s: None, max_retries=0
    )

    with pytest.raises(ShodanClientError) as excinfo:
        client.lookup_host("203.0.113.10")

    assert "ConnectionError" in str(excinfo.value)
    assert CANARY_KEY not in str(excinfo.value) + caplog.text
    # Error trackers walk __cause__/__context__: no chained exception may carry the URL.
    exc: BaseException | None = excinfo.value
    while exc is not None:
        assert CANARY_KEY not in repr(exc) and "127.0.0.1:9" not in repr(exc)
        exc = exc.__cause__ or exc.__context__
