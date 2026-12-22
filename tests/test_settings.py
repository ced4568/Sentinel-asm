import pytest

from sentinel.config import ConfigError
from sentinel.settings import (
    DEFAULT_HTTP_HOST,
    DEFAULT_HTTP_PORT,
    MODE_DEMO,
    MODE_LIVE,
    load_runtime_settings,
)


def test_defaults_are_demo_on_localhost_8080():
    settings = load_runtime_settings({})

    assert settings.mode == MODE_DEMO
    assert settings.is_demo
    assert settings.http_host == DEFAULT_HTTP_HOST == "127.0.0.1"
    assert settings.http_port == DEFAULT_HTTP_PORT == 8080


def test_reads_all_values_from_env():
    settings = load_runtime_settings(
        {"SENTINEL_MODE": " LIVE ", "SENTINEL_HTTP_HOST": "0.0.0.0", "SENTINEL_HTTP_PORT": "9000"}
    )

    assert settings.mode == MODE_LIVE
    assert not settings.is_demo
    assert settings.http_host == "0.0.0.0"
    assert settings.http_port == 9000


def test_blank_values_fall_back_to_defaults():
    settings = load_runtime_settings(
        {"SENTINEL_MODE": "", "SENTINEL_HTTP_HOST": "  ", "SENTINEL_HTTP_PORT": ""}
    )

    assert settings == load_runtime_settings({})


def test_reads_process_environment_when_env_not_given(monkeypatch):
    monkeypatch.setenv("SENTINEL_HTTP_PORT", "8181")

    assert load_runtime_settings().http_port == 8181


@pytest.mark.parametrize("port", ["abc", "80.5", "0", "65536", "-1"])
def test_invalid_port_raises(port):
    with pytest.raises(ConfigError, match="SENTINEL_HTTP_PORT"):
        load_runtime_settings({"SENTINEL_HTTP_PORT": port})


def test_invalid_mode_raises():
    with pytest.raises(ConfigError, match="SENTINEL_MODE"):
        load_runtime_settings({"SENTINEL_MODE": "scan-everything"})


def test_db_path_stale_days_and_doc_address_opt_in():
    import pytest as _pytest

    from sentinel.config import ConfigError as _ConfigError
    from sentinel.settings import allow_documentation_addresses, load_runtime_settings

    s = load_runtime_settings({"SENTINEL_DB": " /tmp/x.db ", "SENTINEL_STALE_AFTER_DAYS": "7"})
    assert (s.db_path, s.stale_after_days) == ("/tmp/x.db", 7)
    assert load_runtime_settings({}).db_path is None
    for bad in ("0", "abc"):
        with _pytest.raises(_ConfigError):
            load_runtime_settings({"SENTINEL_STALE_AFTER_DAYS": bad})
    assert allow_documentation_addresses({"SENTINEL_ALLOW_DOC_ADDRESSES": "1"})
    assert not allow_documentation_addresses({"SENTINEL_ALLOW_DOC_ADDRESSES": "yes"})
