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
class Config:
    targets: list[str]
    shodan_api_key: str
    netbox: NetBoxConfig
    reports: ReportsConfig
    discord: DiscordConfig
    cve_lookup_enabled: bool = True
    ssl_monitor_enabled: bool = True
    ssl_warn_days: int = 21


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

    return Config(
        targets=raw.get("targets", []),
        shodan_api_key=shodan_api_key,
        netbox=netbox,
        reports=reports,
        discord=discord,
        cve_lookup_enabled=(raw.get("cve_lookup", {}) or {}).get("enabled", True),
        ssl_monitor_enabled=(raw.get("ssl_monitor", {}) or {}).get("enabled", True),
        ssl_warn_days=(raw.get("ssl_monitor", {}) or {}).get("warn_days_before_expiry", 21),
    )
