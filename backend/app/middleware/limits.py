"""Request body-size limit (SECURITY_REVIEW §5).

No endpoint limited request body size, so any caller could try to exhaust memory with a large
payload. This ASGI middleware rejects a request whose declared Content-Length exceeds the cap,
and also counts streamed bytes so a chunked body without Content-Length can't slip past.
"""

from __future__ import annotations

from starlette.types import ASGIApp, Message, Receive, Scope, Send

# Routes that accept a client's exported logs or results. Matched on the path suffix so the
# engagement id in the middle doesn't matter; everything else keeps the small default cap.
UPLOAD_SUFFIXES = ("/test-fire", "/courier/import")


class BodySizeLimitMiddleware:
    def __init__(self, app: ASGIApp, max_bytes: int, upload_max_bytes: int | None = None) -> None:
        self.app = app
        self.default_max = max_bytes
        self.upload_max = upload_max_bytes or max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", "")).rstrip("/")
        limit = (
            self.upload_max
            if scope.get("method") == "POST" and path.endswith(UPLOAD_SUFFIXES)
            else self.default_max
        )

        headers = dict(scope.get("headers") or [])
        declared = headers.get(b"content-length")
        if declared is not None:
            try:
                if int(declared) > limit:
                    await _reject(send)
                    return
            except ValueError:
                pass

        seen = 0

        async def guarded_receive() -> Message:
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:
                    # Signal end-of-stream; the rejection is sent below by raising to the caller.
                    raise _TooLarge
            return message

        try:
            await self.app(scope, guarded_receive, send)
        except _TooLarge:
            await _reject(send)


class _TooLarge(Exception):
    pass


async def _reject(send: Send) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [(b"content-type", b"application/json")],
        }
    )
    await send({"type": "http.response.body", "body": b'{"detail":"request_too_large"}'})
