"""The Local Asset's transport: a chat call to a model on this machine, and nowhere else.

This is the only Jackal module that talks to a language model. It accepts a plain-HTTP URL whose
host is a loopback address (127.0.0.1, ::1 or localhost) and refuses everything else before any
connection is made, so it cannot reach a third-party or production model API. Proxies from the
environment are ignored, so a loopback request is never forwarded off the machine.

It is off unless JACKAL_MIRAGE_LOCAL_MODEL_URL is set, and only the Mirage local-model adapter uses
it, behind the Commission gate.
"""

from __future__ import annotations

import ipaddress
import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

LOOPBACK_NAMES = {"localhost"}
MAX_REPLY_BYTES = 256 * 1024


class LocalModelError(RuntimeError):
    """The local model could not be reached, or answered with something unusable."""


def loopback_url(url: str) -> str:
    """Return the URL normalised (no trailing slash) if it is http:// on a loopback host."""
    parts = urlsplit(url.strip())
    if parts.scheme != "http":
        raise ValueError("local model URL must be plain http:// on this machine")
    host = parts.hostname or ""
    if host not in LOOPBACK_NAMES:
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise ValueError(f"{host} is not a loopback address")
        except ValueError as exc:
            raise ValueError(f"local model host must be loopback, got {host!r}") from exc
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("local model URL must not carry credentials, a query or a fragment")
    if parts.path not in ("", "/"):
        raise ValueError("local model URL must be the server root, e.g. http://127.0.0.1:11434")
    return f"http://{parts.netloc}"


def chat(url: str, model: str, messages: list[dict[str, str]], *, timeout: float = 60.0) -> str:
    """One non-streaming Ollama /api/chat call. Deterministic options; returns the reply text."""
    base = loopback_url(url)
    payload: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {"temperature": 0, "seed": 7},
    }
    req = urllib.request.Request(
        f"{base}/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as res:
            raw = res.read(MAX_REPLY_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise LocalModelError(f"local model at {base} is unreachable: {exc}") from exc
    if len(raw) > MAX_REPLY_BYTES:
        raise LocalModelError("local model reply is too large")
    try:
        body = json.loads(raw)
        return str(body["message"]["content"])
    except (ValueError, KeyError, TypeError) as exc:
        raise LocalModelError("local model reply is not an Ollama chat response") from exc
