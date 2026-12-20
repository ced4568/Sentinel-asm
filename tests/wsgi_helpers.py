from typing import Any


def call_app(app, path: str = "/", method: str = "GET") -> tuple[str, dict[str, str], bytes]:
    """Invoke a WSGI app in-process and return (status, headers, body)."""
    captured: dict[str, Any] = {}

    def start_response(status: str, headers: list[tuple[str, str]], exc_info=None) -> None:
        captured["status"] = status
        captured["headers"] = dict(headers)

    environ = {"REQUEST_METHOD": method, "PATH_INFO": path}
    body = b"".join(app(environ, start_response))
    return captured["status"], captured["headers"], body
