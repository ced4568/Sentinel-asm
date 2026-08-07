import responses

from sentinel.shodan_client import ShodanClient


@responses.activate
def test_lookup_host_parses_services_and_cves():
    responses.add(
        responses.GET,
        "https://api.shodan.io/shodan/host/203.0.113.10",
        json={
            "ip_str": "203.0.113.10",
            "hostnames": ["example.com"],
            "org": "Example Org",
            "last_update": "2026-01-01T00:00:00.000000",
            "data": [
                {
                    "port": 443,
                    "transport": "tcp",
                    "product": "nginx",
                    "version": "1.24.0",
                    "data": "HTTP/1.1 200 OK\n",
                    "vulns": {"CVE-2024-1234": {}},
                },
                {
                    "port": 22,
                    "transport": "tcp",
                    "product": "OpenSSH",
                    "version": "9.6",
                    "data": "SSH-2.0-OpenSSH_9.6",
                },
            ],
        },
        status=200,
    )

    client = ShodanClient(api_key="fake-key")
    result = client.lookup_host("203.0.113.10")

    assert result.ip == "203.0.113.10"
    assert result.hostnames == ["example.com"]
    assert result.org == "Example Org"
    assert len(result.services) == 2

    https_service = next(s for s in result.services if s.port == 443)
    assert https_service.product == "nginx"
    assert https_service.cve_ids == ["CVE-2024-1234"]

    ssh_service = next(s for s in result.services if s.port == 22)
    assert ssh_service.cve_ids == []


@responses.activate
def test_search_groups_matches_by_ip():
    responses.add(
        responses.GET,
        "https://api.shodan.io/shodan/host/search",
        json={
            "matches": [
                {
                    "ip_str": "203.0.113.10",
                    "hostnames": ["example.com"],
                    "org": "Example Org",
                    "port": 443,
                    "transport": "tcp",
                },
                {
                    "ip_str": "203.0.113.10",
                    "hostnames": ["example.com"],
                    "org": "Example Org",
                    "port": 80,
                    "transport": "tcp",
                },
            ],
            "total": 2,
        },
        status=200,
    )

    client = ShodanClient(api_key="fake-key")
    hosts = client.search("hostname:example.com")

    assert len(hosts) == 1
    assert {s.port for s in hosts[0].services} == {443, 80}
