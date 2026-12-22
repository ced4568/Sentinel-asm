"""Shodan provider: read-only lookups against Shodan's existing index.

Sentinel never actively scans targets. This module talks to the Shodan REST
API directly with `requests` (no SDK) so that every request has:

- explicit connect/read timeouts and a response size cap;
- bounded retries with exponential backoff and jitter (only for timeouts,
  connection errors, HTTP 429 and 5xx; never for 4xx);
- a minimum interval between requests (Shodan allows about 1 request/second),
  honouring `Retry-After` up to a cap;
- no redirects (a redirect would carry the API key elsewhere);
- sanitized errors: exception messages contain the HTTP status or exception
  class name only, never a URL, response body or the key;
- an optional scan budget (`deadline_s`): throttle waits, retry delays and
  socket timeouts are all capped by the time left, and the response read is
  abandoned once the budget is spent. Residual: DNS resolution is not bounded
  by `requests`, and one blocked socket read can overrun by at most its own
  timeout, which is itself capped by the budget left when the request began.

Shodan only accepts the key as a `key` query parameter, so urllib3's DEBUG
request log line would contain it. This module raises that logger to WARNING.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import random
import re
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import requests

from sentinel.models import HostResult, ServiceBanner
from sentinel.scope import parse_ip, parse_scope_target

logger = logging.getLogger("sentinel.shodan_client")
# urllib3 logs full request lines (including the ?key= query) at DEBUG.
logging.getLogger("urllib3").setLevel(logging.WARNING)

API_BASE = "https://api.shodan.io"
CONNECT_TIMEOUT_S = 5.0
READ_TIMEOUT_S = 20.0
MAX_RETRIES = 2  # retries after the first attempt
BACKOFF_BASE_S = 1.0
MAX_BACKOFF_S = 30.0  # also caps Retry-After
MIN_INTERVAL_S = 1.0
MAX_RESPONSE_BYTES = 10 * 1024 * 1024
SEARCH_PAGE_SIZE = 100

_RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
DEADLINE_EXCEEDED = "scan deadline exceeded"


class ShodanClientError(Exception):
    """A Shodan lookup failed. The message is safe to log and display."""


class NotIndexedError(ShodanClientError):
    """Shodan has no record for this address. This is unknown, not "no exposure"."""


class _Retryable(Exception):
    def __init__(self, reason: str, retry_after: float | None = None):
        super().__init__(reason)
        self.reason = reason
        self.retry_after = retry_after


def _parse_time(raw: Any) -> datetime | None:
    """Shodan timestamps are ISO-8601 without an offset, in UTC."""
    if not isinstance(raw, str) or not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _cvss_scores(vulns: Any) -> dict[str, float]:
    scores: dict[str, float] = {}
    if not isinstance(vulns, dict):
        return scores
    for cve, info in vulns.items():
        if not _CVE_ID.match(str(cve)):
            continue
        score = info.get("cvss") if isinstance(info, dict) else None
        if isinstance(score, int | float) and 0 <= score <= 10:
            scores[str(cve)] = float(score)
    return scores


_CERT_TIME = "%Y%m%d%H%M%SZ"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def _parse_cert(item: dict[str, Any]) -> tuple[str | None, datetime | None, str | None]:
    """(sha256, not_after, subject CN) from the provider's `ssl.cert` block, if well-formed."""
    ssl = item.get("ssl")
    cert = ssl.get("cert") if isinstance(ssl, dict) else None
    if not isinstance(cert, dict):
        return None, None, None
    fp = cert.get("fingerprint")
    sha = fp.get("sha256") if isinstance(fp, dict) else None
    sha = sha.lower() if isinstance(sha, str) and _SHA256.match(sha.lower()) else None
    not_after = None
    if isinstance(cert.get("expires"), str):
        try:
            not_after = datetime.strptime(cert["expires"], _CERT_TIME).replace(tzinfo=UTC)
        except ValueError:
            not_after = None
    subject = cert.get("subject")
    cn = subject.get("CN") if isinstance(subject, dict) else None
    cn = cn[:253] if isinstance(cn, str) and cn.isprintable() else None
    return sha, not_after, cn


def _parse_service(item: dict[str, Any]) -> ServiceBanner | None:
    port = item.get("port")
    if not isinstance(port, int) or not 0 <= port <= 65535:
        return None
    transport = "udp" if item.get("transport") == "udp" else "tcp"
    vulns = item.get("vulns")
    raw_banner = item.get("data")
    evidence = None
    if isinstance(raw_banner, str) and raw_banner:
        evidence = hashlib.sha256(raw_banner.encode("utf-8", "replace")).hexdigest()
    cert_sha256, cert_not_after, cert_subject = _parse_cert(item)
    return ServiceBanner(
        port=port,
        transport=transport,
        product=item.get("product") if isinstance(item.get("product"), str) else None,
        version=item.get("version") if isinstance(item.get("version"), str) else None,
        cve_ids=sorted(str(c) for c in vulns if _CVE_ID.match(str(c)))
        if isinstance(vulns, dict)
        else [],
        cvss=_cvss_scores(vulns),
        seen_at=_parse_time(item.get("timestamp")),
        evidence_sha256=evidence,
        cert_sha256=cert_sha256,
        cert_not_after=cert_not_after,
        cert_subject=cert_subject,
    )


def _str_list(value: Any) -> list[str]:
    return [str(v) for v in value] if isinstance(value, list) else []


class ShodanClient:
    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = API_BASE,
        session: requests.Session | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        max_retries: int = MAX_RETRIES,
        min_interval: float = MIN_INTERVAL_S,
        deadline_s: float | None = None,
        require_scope: bool = False,
        allow_documentation: bool = False,
    ):
        """`require_scope=True` (opt-in) makes `lookup_host` refuse any address that is
        not public and globally routable, and disables `search`, whose results are
        third-party hosts. It is a class check, not an authorization check: it cannot
        know which public addresses you may monitor.
        """
        if not api_key:
            raise ShodanClientError("Shodan API key is empty")
        self._key = api_key
        self._base = base_url.rstrip("/")
        self._session = session or requests.Session()
        self._sleep = sleep
        self._clock = clock
        self._max_retries = max_retries
        self._min_interval = min_interval
        self._last_request: float | None = None
        self._deadline = None if deadline_s is None else clock() + deadline_s
        self._require_scope = require_scope
        self._allow_documentation = allow_documentation

    def __repr__(self) -> str:  # never show the key
        return f"ShodanClient(base_url={self._base!r})"

    # -- HTTP --------------------------------------------------------------

    def _left(self) -> float:
        """Seconds left in the scan budget (infinite without one)."""
        return math.inf if self._deadline is None else self._deadline - self._clock()

    def _require_time(self) -> float:
        left = self._left()
        if left <= 0:
            raise ShodanClientError(DEADLINE_EXCEEDED)
        return left

    def _throttle(self) -> None:
        if self._last_request is not None:
            wait = self._min_interval - (self._clock() - self._last_request)
            if wait > 0:
                if wait >= self._left():
                    raise ShodanClientError(DEADLINE_EXCEEDED)
                self._sleep(wait)
        self._last_request = self._clock()

    def _attempt(self, path: str, params: dict[str, Any]) -> Any:
        self._require_time()
        self._throttle()
        left = self._require_time()
        failure = None
        try:
            resp = self._session.get(
                self._base + path,
                params={**params, "key": self._key},
                timeout=(min(CONNECT_TIMEOUT_S, left), min(READ_TIMEOUT_S, left)),
                allow_redirects=False,
                stream=True,
            )
        except requests.RequestException as exc:
            # Only the class name: requests' messages embed the URL (and the key).
            failure = type(exc).__name__
        if failure is not None:
            # Raised outside the except block so no exception holding the URL is chained.
            raise _Retryable(f"network error ({failure})")
        with resp:
            status = resp.status_code
            if status in _RETRY_STATUSES:
                raise _Retryable(f"HTTP {status}", _retry_after(resp.headers.get("Retry-After")))
            if status == 404:
                raise NotIndexedError("no information available (not indexed by Shodan)")
            if status in (401, 403):
                raise ShodanClientError(f"authentication failed (HTTP {status})")
            if status != 200:
                raise ShodanClientError(f"unexpected HTTP {status}")
            body = _read_capped(resp, self._require_time)
        try:
            return json.loads(body)
        except ValueError:
            raise ShodanClientError("malformed response (invalid JSON)") from None

    def _get(self, path: str, params: dict[str, Any]) -> Any:
        attempt = 0
        while True:
            try:
                return self._attempt(path, params)
            except _Retryable as exc:
                if attempt >= self._max_retries:
                    final = exc.reason
                    break
                delay = min(MAX_BACKOFF_S, BACKOFF_BASE_S * 2**attempt) * random.uniform(0.5, 1.5)
                if exc.retry_after is not None:
                    delay = max(delay, exc.retry_after)
                delay = min(delay, MAX_BACKOFF_S)
                if delay >= self._left():
                    final = f"{exc.reason}; no retry, {DEADLINE_EXCEEDED} before it"
                    break
                logger.info("Shodan %s; retrying in %.1fs", exc.reason, delay)
                self._sleep(delay)
                attempt += 1
        raise ShodanClientError(f"lookup failed after {attempt + 1} attempt(s): {final}")

    # -- API ---------------------------------------------------------------

    def lookup_host(self, ip: str) -> HostResult:
        """Return what Shodan has indexed for one IP address.

        Raises NotIndexedError if Shodan has no record, ShodanClientError on
        any other failure. Only bare IPs reach the URL (validated here).
        """
        try:
            if self._require_scope:
                addr = str(parse_scope_target(ip, allow_documentation=self._allow_documentation))
            else:
                addr = str(parse_ip(ip))
        except ValueError as exc:
            raise ShodanClientError(str(exc)) from None
        raw = self._get(f"/shodan/host/{addr}", {})
        if not isinstance(raw, dict):
            raise ShodanClientError("malformed response (expected an object)")
        data = raw.get("data")
        items: list[Any] = data if isinstance(data, list) else []
        services = [s for s in (_parse_service(i) for i in items if isinstance(i, dict)) if s]
        return HostResult(
            ip=str(raw.get("ip_str") or addr),
            hostnames=_str_list(raw.get("hostnames")),
            org=raw.get("org") if isinstance(raw.get("org"), str) else None,
            services=services,
            last_update=_parse_time(raw.get("last_update")),
        )

    def search(self, query: str, limit: int = 100) -> list[HostResult]:
        """Run a Shodan search query (first page only, at most 100 matches).

        Consumes query credits. Use sparingly. Refused when the client was built
        with `require_scope=True`.
        """
        if self._require_scope:
            raise ShodanClientError(
                "search is disabled with require_scope: its results are third-party hosts"
            )
        raw = self._get("/shodan/host/search", {"query": query})
        matches = raw.get("matches") if isinstance(raw, dict) else None
        if not isinstance(matches, list):
            raise ShodanClientError("malformed response (expected matches)")
        hosts: dict[str, HostResult] = {}
        for match in matches[: min(limit, SEARCH_PAGE_SIZE)]:
            if not isinstance(match, dict) or not isinstance(match.get("ip_str"), str):
                continue
            ip = match["ip_str"]
            host = hosts.setdefault(
                ip,
                HostResult(
                    ip=ip,
                    hostnames=_str_list(match.get("hostnames")),
                    org=match.get("org") if isinstance(match.get("org"), str) else None,
                    services=[],
                ),
            )
            service = _parse_service(match)
            if service:
                host.services.append(service)
        return list(hosts.values())


def _retry_after(raw: str | None) -> float | None:
    try:
        return min(MAX_BACKOFF_S, max(0.0, float(raw))) if raw else None
    except ValueError:
        return None


def _read_capped(resp: requests.Response, check_time: Callable[[], float]) -> bytes:
    chunks: list[bytes] = []
    total = 0
    failure = None
    try:
        for chunk in resp.iter_content(64 * 1024):
            total += len(chunk)
            if total > MAX_RESPONSE_BYTES:
                break
            chunks.append(chunk)
            check_time()  # a slow, trickling server cannot hold the scan past its budget
    except requests.RequestException as exc:
        failure = type(exc).__name__
    if failure is not None:  # raised outside the except block: no chained URL
        raise ShodanClientError(f"network error while reading ({failure})")
    if total > MAX_RESPONSE_BYTES:
        raise ShodanClientError("response too large")
    return b"".join(chunks)
