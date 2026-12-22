import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"

# Canary used to prove the API key never leaks. Not a real key.
CANARY_KEY = "CANARY-shodan-key-0123456789abcdef"  # gitleaks:allow (fake canary, never a real key)


# Fixtures are dated 2026-12-01. Every test runs on a clock pinned a few days
# later, so freshness never depends on the day the suite is run.
FIXTURE_NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


class FakeClock:
    """Wall clock for tests. Ticks one second per read so timestamps stay ordered."""

    def __init__(self, start: datetime) -> None:
        self.current = start
        self.tick = timedelta(seconds=1)

    def __call__(self) -> datetime:
        value = self.current
        self.current += self.tick
        return value

    def set(self, when: datetime) -> None:
        self.current = when

    def advance(self, **delta: float) -> None:
        self.current += timedelta(**delta)


@pytest.fixture(autouse=True)
def fake_clock(monkeypatch) -> FakeClock:
    fake = FakeClock(FIXTURE_NOW)
    monkeypatch.setattr("sentinel.clock.now", fake)
    return fake


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / "shodan" / name).read_text())


@pytest.fixture(autouse=True)
def _no_real_dns(monkeypatch):
    """Hostname scope entries must be tested with a fake resolver, never real DNS."""

    def _deny(name, *_args, **_kwargs):
        raise AssertionError(f"test attempted real DNS resolution of {name!r}")

    monkeypatch.setattr("sentinel.cli.system_resolver", _deny)


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch):
    """No test may inherit a real key, database or mode from the developer's shell."""
    for var in ("SHODAN_API_KEY", "SENTINEL_DB", "SENTINEL_MODE", "SENTINEL_ALLOW_DOC_ADDRESSES"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def fast_provider(monkeypatch):
    """CLI scans in these tests skip the real 1 req/s throttle (the provider is mocked)."""
    from sentinel import shodan_client

    class Fast(shodan_client.ShodanClient):
        def __init__(self, *args, **kwargs):
            kwargs.setdefault("min_interval", 0)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(shodan_client, "ShodanClient", Fast)
