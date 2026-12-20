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
    )
