"""Load and validate config.yaml, merging in secrets from the environment."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from dotenv import load_dotenv


class ConfigError(Exception):
    """Raised when config.yaml is missing or invalid."""


@dataclass
class NetBoxConfig:
    enabled: bool = False
    url: str | None = None
    token: str | None = None


@dataclass
class ReportsConfig:
    output_dir: str = "./reports"
    format: str = "markdown"


@dataclass
class DiscordConfig:
    enabled: bool = False
    webhook: str | None = None
    notify_on: list[str] = field(default_factory=list)


@dataclass
class HistoryConfig:
    retention_days: int = 365
    stale_after_days: int = 30
    scan_deadline_seconds: int = 900
    dns_timeout_seconds: int = 5


@dataclass
class Config:
    targets: list[str]
    shodan_api_key: str = field(repr=False)  # never printed
    netbox: NetBoxConfig
    reports: ReportsConfig
    discord: DiscordConfig
    cve_lookup_enabled: bool = True
    ssl_monitor_enabled: bool = True
    ssl_warn_days: int = 21
    history: HistoryConfig = field(default_factory=HistoryConfig)


def _positive_int(raw: dict, key: str, default: int, section: str = "history") -> int:
    value = raw.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ConfigError(f"{section}.{key} must be a positive integer; got {value!r}")
    return value


def load_config(path: Path, env_path: Path | None = None) -> Config:
    """Load config.yaml at `path`, merging secrets from `.env` (or the
    process environment if no .env file is present).
    """
    load_dotenv(dotenv_path=env_path or Path(".env"), override=False)

    if not path.exists():
        raise ConfigError(
            f"{path} not found. Copy config/config.example.yaml to config/config.yaml first."
        )

    with path.open() as f:
        raw = yaml.safe_load(f) or {}

    shodan_api_key = os.environ.get("SHODAN_API_KEY", "")
    if not shodan_api_key:
        raise ConfigError("SHODAN_API_KEY is not set. Copy .env.example to .env and fill it in.")

    netbox_raw = raw.get("netbox", {}) or {}
    netbox = NetBoxConfig(
        enabled=netbox_raw.get("enabled", False),
        url=netbox_raw.get("url"),
        token=os.environ.get("NETBOX_TOKEN"),
    )

    reports_raw = raw.get("reports", {}) or {}
    reports = ReportsConfig(
        output_dir=reports_raw.get("output_dir", "./reports"),
        format=reports_raw.get("format", "markdown"),
    )

    discord_raw = raw.get("discord", {}) or {}
    discord = DiscordConfig(
        enabled=discord_raw.get("enabled", False),
        webhook=os.environ.get("DISCORD_WEBHOOK"),
        notify_on=discord_raw.get("notify_on", []),
    )

    history_raw = raw.get("history", {}) or {}
    history = HistoryConfig(
        retention_days=_positive_int(history_raw, "retention_days", 365),
        stale_after_days=_positive_int(history_raw, "stale_after_days", 30),
        scan_deadline_seconds=_positive_int(history_raw, "scan_deadline_seconds", 900),
        dns_timeout_seconds=_positive_int(history_raw, "dns_timeout_seconds", 5),
    )

    return Config(
        targets=raw.get("targets", []),
        shodan_api_key=shodan_api_key,
        netbox=netbox,
        reports=reports,
        discord=discord,
        cve_lookup_enabled=(raw.get("cve_lookup", {}) or {}).get("enabled", True),
        ssl_monitor_enabled=(raw.get("ssl_monitor", {}) or {}).get("enabled", True),
        ssl_warn_days=_positive_int(
            raw.get("ssl_monitor", {}) or {}, "warn_days_before_expiry", 21, "ssl_monitor"
        ),
        history=history,
    )
