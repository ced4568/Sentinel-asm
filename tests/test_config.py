import pytest

from sentinel.config import ConfigError, load_config


def test_load_config_missing_file_raises(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "does-not-exist.yaml")


def test_load_config_missing_api_key_raises(tmp_path, monkeypatch):
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    config_path = tmp_path / "config.yaml"
    config_path.write_text("targets:\n  - example.com\n")
    empty_env = tmp_path / ".env"
    empty_env.write_text("")

    with pytest.raises(ConfigError, match="SHODAN_API_KEY"):
        load_config(config_path, env_path=empty_env)


def test_load_config_parses_targets_and_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "test-key")
    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        """
targets:
  - example.com
  - 203.0.113.0/24
reports:
  output_dir: ./out
  format: json
netbox:
  enabled: true
  url: https://netbox.example.com
"""
    )
    empty_env = tmp_path / ".env"
    empty_env.write_text("")

    cfg = load_config(config_path, env_path=empty_env)

    assert cfg.targets == ["example.com", "203.0.113.0/24"]
    assert cfg.shodan_api_key == "test-key"
    assert cfg.reports.output_dir == "./out"
    assert cfg.reports.format == "json"
    assert cfg.netbox.enabled is True
    assert cfg.netbox.url == "https://netbox.example.com"


def test_history_settings_default_and_validate(tmp_path, monkeypatch):
    import pytest as _pytest

    from sentinel.config import ConfigError as _ConfigError
    from sentinel.config import load_config as _load

    monkeypatch.setenv("SHODAN_API_KEY", "fake-key")
    cfg_path = tmp_path / "c.yaml"
    cfg_path.write_text("targets: []\n")
    cfg = _load(cfg_path, env_path=tmp_path / "none.env")
    assert (cfg.history.retention_days, cfg.history.stale_after_days) == (365, 30)
    assert "fake-key" not in repr(cfg)

    cfg_path.write_text("history:\n  retention_days: 0\n")
    with _pytest.raises(_ConfigError, match="retention_days"):
        _load(cfg_path, env_path=tmp_path / "none.env")
