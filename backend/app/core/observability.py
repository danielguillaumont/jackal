"""Request IDs, structured logs and Prometheus metrics.

Everything here is stdlib: the metrics are a handful of counters and one histogram rendered in the
Prometheus text exposition format, which is all a scraper needs.

What is deliberately NOT recorded: query strings (an SSO callback carries an authorization code),
request or response bodies, tokens, and user-supplied path segments. Requests are labelled by
their route template (`/engagements/{engagement_id}`), never by the raw path, so neither ids nor
a caller probing random URLs can blow up the metric cardinality.
"""

from __future__ import annotations

import json
import logging
import re
import sys
import threading
import time
import uuid
from contextvars import ContextVar
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

REQUEST_ID_HEADER = "x-request-id"
# A caller-supplied id is kept only if it is short and plain, so it can't inject into log lines.
_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
UNMATCHED = "unmatched"

request_id_var: ContextVar[str] = ContextVar("jackal_request_id", default="-")

log = logging.getLogger("jackal")
access_log = logging.getLogger("jackal.access")


def current_request_id() -> str:
    return request_id_var.get()


def _accept_or_new(raw: bytes | None) -> str:
    if raw:
        value = raw.decode("latin-1")
        if _SAFE_ID.match(value):
            return value
    return uuid.uuid4().hex


# --------------------------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------------------------

_RESERVED = set(vars(logging.makeLogRecord({}))) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    """One JSON object per line: time, level, logger, message, request_id, plus any `extra`."""

    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created))
            + f".{int(record.msecs):03d}Z",
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": record.getMessage(),
            "request_id": current_request_id(),
        }
        for key, value in vars(record).items():
            if key not in _RESERVED and not key.startswith("_"):
                out[key] = value
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, default=str)


class TextFormatter(logging.Formatter):
    def __init__(self) -> None:
        super().__init__("%(asctime)s %(levelname)s %(name)s [%(request_id)s] %(message)s")

    def format(self, record: logging.LogRecord) -> str:
        record.request_id = current_request_id()
        return super().format(record)


def configure_logging(fmt: str, level: str) -> None:
    """Route the `jackal` loggers to stdout in the chosen format. Idempotent."""
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter() if fmt == "json" else TextFormatter())
    handler.set_name("jackal")
    log.handlers = [handler]
    log.setLevel(level if level in logging.getLevelNamesMapping() else "INFO")
    log.propagate = False
    # logging.config.fileConfig (alembic's env.py uses it) disables loggers that already exist;
    # an in-process migration must not silence the API's logs.
    for logger in (log, access_log):
        logger.disabled = False


# --------------------------------------------------------------------------------------------
# Metrics
# --------------------------------------------------------------------------------------------

# Request latency buckets, in seconds.
BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

Labels = tuple[tuple[str, str], ...]


class Metrics:
    """Thread-safe in-process counters and a latency histogram for one app instance."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started = time.time()
        self.counters: dict[str, dict[Labels, float]] = {}
        self.hist_buckets: dict[Labels, list[int]] = {}
        self.hist_sum: dict[Labels, float] = {}
        self.hist_count: dict[Labels, int] = {}

    def inc(self, name: str, labels: dict[str, str] | None = None, value: float = 1.0) -> None:
        key: Labels = tuple(sorted((labels or {}).items()))
        with self._lock:
            series = self.counters.setdefault(name, {})
            series[key] = series.get(key, 0.0) + value

    def observe(self, labels: dict[str, str], seconds: float) -> None:
        key: Labels = tuple(sorted(labels.items()))
        with self._lock:
            buckets = self.hist_buckets.setdefault(key, [0] * len(BUCKETS))
            for i, bound in enumerate(BUCKETS):
                if seconds <= bound:
                    buckets[i] += 1
            self.hist_sum[key] = self.hist_sum.get(key, 0.0) + seconds
            self.hist_count[key] = self.hist_count.get(key, 0) + 1

    def value(self, name: str, **labels: str) -> float:
        return self.counters.get(name, {}).get(tuple(sorted(labels.items())), 0.0)

    def render(self) -> str:
        """The Prometheus text exposition format (version 0.0.4)."""
        lines: list[str] = []
        with self._lock:
            for name, help_text in COUNTERS.items():
                lines += [f"# HELP {name} {help_text}", f"# TYPE {name} counter"]
                for key, val in sorted(self.counters.get(name, {}).items()):
                    lines.append(f"{name}{_fmt(key)} {_num(val)}")
            h = "jackal_http_request_duration_seconds"
            lines += [
                f"# HELP {h} Time to serve a request, by route template.",
                f"# TYPE {h} histogram",
            ]
            for key in sorted(self.hist_count):
                for bound, count in zip(BUCKETS, self.hist_buckets[key], strict=True):
                    lines.append(f"{h}_bucket{_fmt(key + (('le', _num(bound)),))} {count}")
                lines.append(f'{h}_bucket{_fmt(key + (("le", "+Inf"),))} {self.hist_count[key]}')
                lines.append(f"{h}_sum{_fmt(key)} {_num(self.hist_sum[key])}")
                lines.append(f"{h}_count{_fmt(key)} {self.hist_count[key]}")
            g = "jackal_process_start_time_seconds"
            lines += [
                f"# HELP {g} Unix time the API process started.",
                f"# TYPE {g} gauge",
                f"{g} {_num(self.started)}",
            ]
        return "\n".join(lines) + "\n"


COUNTERS = {
    "jackal_http_requests_total": "Requests served, by method, route template and status code.",
    "jackal_gate_refusals_total": "Operational actions the authorization gate refused, by reason.",
    "jackal_audit_events_total": "Audit-chain entries written, by module.",
    "jackal_auth_failures_total": "Refused sign-ins and bearer credentials, by reason.",
    "jackal_audit_stream_failures_total": "Failed audit-stream deliveries to a SIEM, by sink.",
}


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _fmt(labels: Labels) -> str:
    if not labels:
        return ""
    return "{" + ",".join(f'{k}="{_escape(v)}"' for k, v in labels) + "}"


def _num(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else repr(float(value))


# One registry per process; tests that need isolation read deltas.
METRICS = Metrics()


# --------------------------------------------------------------------------------------------
# Middleware
# --------------------------------------------------------------------------------------------


class ObservabilityMiddleware:
    """Outermost middleware: assigns the request id, times the request, logs and counts it.

    Sits outside the body-size limit and CORS so rejected and pre-flight requests are counted
    too. The request id is echoed in the `X-Request-ID` response header, so an operator can quote
    it from the browser and find the matching log line and audit window.
    """

    def __init__(self, app: ASGIApp, metrics: Metrics = METRICS) -> None:
        self.app = app
        self.metrics = metrics

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers") or [])
        rid = _accept_or_new(headers.get(REQUEST_ID_HEADER.encode()))
        token = request_id_var.set(rid)
        status_code = 500
        start = time.perf_counter()

        async def send_with_id(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = int(message["status"])
                raw = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.lower() != REQUEST_ID_HEADER.encode()
                ]
                raw.append((REQUEST_ID_HEADER.encode(), rid.encode()))
                message["headers"] = raw
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        except Exception:
            status_code = 500
            log.exception("unhandled error", extra={"path_template": _route(scope)})
            raise
        finally:
            elapsed = time.perf_counter() - start
            method = str(scope.get("method", "?"))
            route = _route(scope)
            self.metrics.inc(
                "jackal_http_requests_total",
                {"method": method, "route": route, "status": str(status_code)},
            )
            self.metrics.observe({"method": method, "route": route}, elapsed)
            if route not in QUIET_ROUTES:
                access_log.info(
                    "request",
                    extra={
                        "method": method,
                        "route": route,
                        "status": status_code,
                        "duration_ms": round(elapsed * 1000, 1),
                    },
                )
            request_id_var.reset(token)


# Probes and scrapes run every few seconds; counting them is useful, logging them is noise.
QUIET_ROUTES = frozenset({"/health", "/health/ready", "/metrics"})


def _route(scope: Scope) -> str:
    route = scope.get("route")
    path = getattr(route, "path", None)
    return str(path) if path else UNMATCHED


def auth_failure(reason: str) -> None:
    """Count a refused sign-in or credential, and log it (without the credential)."""
    METRICS.inc("jackal_auth_failures_total", {"reason": reason})
    log.warning("auth refused", extra={"reason": reason})
