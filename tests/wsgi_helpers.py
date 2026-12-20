from typing import Any


def call_app(
    app,
    path: str = "/",
    method: str = "GET",
    *,
    host: str | None = "127.0.0.1:8080",
    query: str = "",
) -> tuple[str, dict[str, str], bytes]:
    """Invoke a WSGI app in-process and return (status, headers, body).

    `host` becomes the Host header (None omits it). The default matches the
    default loopback bind, which live mode requires.
    """
    captured: dict[str, Any] = {}

    def start_response(status: str, headers: list[tuple[str, str]], exc_info=None) -> None:
        captured["status"] = status
        captured["headers"] = dict(headers)

    environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query}
    if host is not None:
        environ["HTTP_HOST"] = host
    body = b"".join(app(environ, start_response))
    return captured["status"], captured["headers"], body
