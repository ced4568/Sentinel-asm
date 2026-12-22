"""Scan-budget enforcement inside the provider: every wait and every socket
timeout is bounded by the time left in the scan. Fake clock, no real network."""

import io

import pytest
import requests
import responses

from sentinel.shodan_client import CONNECT_TIMEOUT_S, READ_TIMEOUT_S, ShodanClient
from sentinel.shodan_client import ShodanClientError as Err
from tests.conftest import CANARY_KEY
from tests.test_provider import HOST_URL, FakeClock


def _client(deadline_s, **kwargs):
    clock = FakeClock()
    client = ShodanClient(
        CANARY_KEY, sleep=clock.sleep, clock=clock, deadline_s=deadline_s, **kwargs
    )
    return client, clock


@responses.activate
def test_exhausted_budget_makes_no_request():
    client, clock = _client(10)
    clock.now += 10

    with pytest.raises(Err, match="scan deadline exceeded"):
        client.lookup_host("203.0.113.10")
    assert len(responses.calls) == 0


class _Recorder:
    """Session stand-in that records the timeout each request was given."""

    def __init__(self, clock=None, read_delay=0.0, chunks=1):
        self.timeouts = []
        self.clock, self.read_delay, self.chunks = clock, read_delay, chunks

    def get(self, url, **kwargs):
        self.timeouts.append(kwargs["timeout"])
        resp = requests.Response()
        resp.status_code = 200
        resp.raw = io.BytesIO()
        recorder = self

        def iter_content(_size):
            for _ in range(recorder.chunks):
                if recorder.clock is not None:
                    recorder.clock.now += recorder.read_delay  # a slow, trickling server
                yield b" "
            yield b"{}"

        resp.iter_content = iter_content  # type: ignore[method-assign]
        return resp


def test_socket_timeouts_shrink_to_the_remaining_budget():
    session = _Recorder()
    client, _ = _client(3.0, session=session)

    client.lookup_host("203.0.113.10")

    assert session.timeouts == [(3.0, 3.0)]
    roomy, _ = _client(1000.0, session=(s := _Recorder()))
    roomy.lookup_host("203.0.113.10")
    assert s.timeouts == [(CONNECT_TIMEOUT_S, READ_TIMEOUT_S)]


def test_slow_trickling_response_is_cut_off_at_the_deadline():
    clock = FakeClock()
    session = _Recorder(clock=clock, read_delay=4.0, chunks=10)
    client = ShodanClient(
        CANARY_KEY, sleep=clock.sleep, clock=clock, session=session, deadline_s=10
    )

    with pytest.raises(Err, match="scan deadline exceeded"):
        client.lookup_host("203.0.113.10")
    assert clock.now <= 1000.0 + 10 + 4.0  # overshoot bounded by one read


@responses.activate
def test_retry_delay_that_would_pass_the_deadline_is_not_slept():
    responses.add(responses.GET, HOST_URL, status=429, headers={"Retry-After": "25"})
    client, clock = _client(20)

    with pytest.raises(Err, match="HTTP 429.*deadline"):
        client.lookup_host("203.0.113.10")
    assert clock.sleeps == []  # gave up instead of sleeping 25s into a 20s budget
    assert len(responses.calls) == 1


@responses.activate
def test_throttle_wait_that_would_pass_the_deadline_is_not_slept():
    responses.add(responses.GET, HOST_URL, json={"ip_str": "203.0.113.10"})
    client, clock = _client(1.5, min_interval=5.0)
    client.lookup_host("203.0.113.10")

    with pytest.raises(Err, match="scan deadline exceeded"):
        client.lookup_host("203.0.113.10")
    assert clock.sleeps == []
    assert len(responses.calls) == 1


@responses.activate
def test_no_deadline_keeps_previous_behaviour():
    responses.add(responses.GET, HOST_URL, status=503)
    responses.add(responses.GET, HOST_URL, json={"ip_str": "203.0.113.10"})
    client, clock = _client(None, min_interval=0)

    assert client.lookup_host("203.0.113.10").ip == "203.0.113.10"
    assert len(clock.sleeps) == 1
