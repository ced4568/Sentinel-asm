import json
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"

# Canary used to prove the API key never leaks. Not a real key.
CANARY_KEY = "CANARY-shodan-key-0123456789abcdef"  # gitleaks:allow (fake canary, never a real key)


def load_fixture(name: str) -> dict:
    return json.loads((FIXTURES / "shodan" / name).read_text())


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch):
    """No test may inherit a real key, database or mode from the developer's shell."""
    for var in ("SHODAN_API_KEY", "SENTINEL_DB", "SENTINEL_MODE", "SENTINEL_ALLOW_DOC_ADDRESSES"):
        monkeypatch.delenv(var, raising=False)
