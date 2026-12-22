"""Runtime settings read from environment variables.

These are deliberately separate from `config.yaml` (see `sentinel.config`):
they control *how* Sentinel runs (demo vs live, where the web front end
binds), not *what* it scans. Nothing here requires a Shodan API key.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

from sentinel.config import ConfigError

MODE_DEMO = "demo"
MODE_LIVE = "live"
VALID_MODES = (MODE_DEMO, MODE_LIVE)

DEFAULT_MODE = MODE_DEMO
DEFAULT_HTTP_HOST = "127.0.0.1"
DEFAULT_HTTP_PORT = 8080

MIN_PORT = 1
MAX_PORT = 65535


@dataclass(frozen=True)
class RuntimeSettings:
    mode: str = DEFAULT_MODE
    http_host: str = DEFAULT_HTTP_HOST
    http_port: int = DEFAULT_HTTP_PORT
    db_path: str | None = None  # SENTINEL_DB; live mode only, never opened in demo
    stale_after_days: int = 30

    @property
    def is_demo(self) -> bool:
        return self.mode == MODE_DEMO


def parse_mode(raw: str | None, default: str = DEFAULT_MODE) -> str:
    """Normalise a SENTINEL_MODE value, raising ConfigError if it is invalid."""
    if raw is None or not raw.strip():
        return default
    mode = raw.strip().lower()
    if mode not in VALID_MODES:
        raise ConfigError(f"SENTINEL_MODE must be one of {', '.join(VALID_MODES)}; got {raw!r}.")
    return mode


def parse_port(raw: str | None) -> int:
    """Parse SENTINEL_HTTP_PORT, raising ConfigError if it is not a valid TCP port."""
    if raw is None or not raw.strip():
        return DEFAULT_HTTP_PORT
    try:
        port = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"SENTINEL_HTTP_PORT must be an integer; got {raw!r}.") from exc
    if not MIN_PORT <= port <= MAX_PORT:
        raise ConfigError(
            f"SENTINEL_HTTP_PORT must be between {MIN_PORT} and {MAX_PORT}; got {port}."
        )
    return port


def load_runtime_settings(env: Mapping[str, str] | None = None) -> RuntimeSettings:
    """Build RuntimeSettings from `env` (defaults to the process environment)."""
    source = os.environ if env is None else env
    host = (source.get("SENTINEL_HTTP_HOST") or "").strip() or DEFAULT_HTTP_HOST
    return RuntimeSettings(
        mode=parse_mode(source.get("SENTINEL_MODE")),
        http_host=host,
        http_port=parse_port(source.get("SENTINEL_HTTP_PORT")),
        db_path=(source.get("SENTINEL_DB") or "").strip() or None,
        stale_after_days=parse_positive_int(
            source.get("SENTINEL_STALE_AFTER_DAYS"), "SENTINEL_STALE_AFTER_DAYS", 30
        ),
    )


def parse_positive_int(raw: str | None, name: str, default: int) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        raise ConfigError(f"{name} must be a positive integer; got {raw!r}.") from None
    if value < 1:
        raise ConfigError(f"{name} must be a positive integer; got {raw!r}.")
    return value


def allow_documentation_addresses(env: Mapping[str, str] | None = None) -> bool:
    """SENTINEL_ALLOW_DOC_ADDRESSES=1 admits RFC 5737/3849 addresses (tests and trials only)."""
    source = os.environ if env is None else env
    return (source.get("SENTINEL_ALLOW_DOC_ADDRESSES") or "").strip() == "1"
