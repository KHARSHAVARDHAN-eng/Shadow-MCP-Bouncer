"""OpenTelemetry tracing instrumentation and structured JSON logging."""

from __future__ import annotations

import json
import logging
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import SpanProcessor, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    ConsoleSpanExporter,
    SimpleSpanProcessor,
    SpanExporter,
)
from opentelemetry.trace import Link, SpanContext, TraceFlags

from shadow_mcp_bouncer.canonical import utcnow
from shadow_mcp_bouncer.config import Settings

_request_id_var: ContextVar[str] = ContextVar("smb_request_id", default="")
_session_id_var: ContextVar[str] = ContextVar("smb_session_id", default="")

_RESERVED_LOG_ATTRS = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
    }
)


def current_trace_context() -> tuple[str, str]:
    """Return ``(trace_id_hex, span_id_hex)`` for the active span, or empty strings."""
    span = trace.get_current_span()
    ctx = span.get_span_context()
    if ctx and ctx.is_valid:
        return f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"
    return "", ""


def build_span_link(trace_id_hex: str, span_id_hex: str) -> Link | None:
    """Construct an OpenTelemetry Link from hex trace/span IDs."""
    if not trace_id_hex or not span_id_hex:
        return None
    try:
        trace_id = int(trace_id_hex, 16)
        span_id = int(span_id_hex, 16)
        if trace_id == 0 or span_id == 0:
            return None
        ctx = SpanContext(
            trace_id=trace_id,
            span_id=span_id,
            is_remote=False,
            trace_flags=TraceFlags(TraceFlags.SAMPLED),
        )
        return Link(ctx)
    except ValueError:
        return None


@contextmanager
def bind_log_context(
    *, request_id: str | None = None, session_id: str | None = None
) -> Iterator[None]:
    """Temporarily bind request/session correlation IDs into structured logs."""
    req_token = _request_id_var.set(request_id) if request_id is not None else None
    sess_token = _session_id_var.set(session_id) if session_id is not None else None
    try:
        yield
    finally:
        if req_token is not None:
            _request_id_var.reset(req_token)
        if sess_token is not None:
            _session_id_var.reset(sess_token)


class JsonLogFormatter(logging.Formatter):
    """Render log records as single-line structured JSON with trace correlation."""

    def format(self, record: logging.LogRecord) -> str:
        trace_id, span_id = current_trace_context()
        payload: dict[str, Any] = {
            "timestamp": utcnow().isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
            "trace_id": trace_id,
            "span_id": span_id,
        }
        request_id = _request_id_var.get()
        session_id = _session_id_var.get()
        if request_id:
            payload["request_id"] = request_id
        if session_id:
            payload["session_id"] = session_id

        for key, value in record.__dict__.items():
            if key in _RESERVED_LOG_ATTRS or key.startswith("_"):
                continue
            payload[key] = value

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, ensure_ascii=True)


def configure_logging(level: str = "INFO") -> None:
    """Install structured JSON logging on the root logger."""
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter())
    root.handlers.clear()
    root.addHandler(handler)
    # Reduce noisy third-party logs while preserving warnings/errors.
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)


class TelemetryManager:
    """Manages OpenTelemetry TracerProvider and pluggable span export hooks."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._provider: TracerProvider | None = None
        self._configured = False

    @property
    def provider(self) -> TracerProvider | None:
        return self._provider

    def configure(self, extra_exporters: list[SpanExporter] | None = None) -> trace.Tracer:
        """Initialize the tracer provider once and attach configured exporters."""
        if self._provider is None:
            resource = Resource.create(
                {
                    "service.name": self._settings.otel_service_name,
                    "service.version": self._settings.app_version,
                    "deployment.environment": self._settings.app_env,
                }
            )
            self._provider = TracerProvider(resource=resource)
            if self._settings.otel_enabled:
                if self._settings.otel_exporter_otlp_endpoint:
                    otlp = OTLPSpanExporter(endpoint=self._settings.otel_exporter_otlp_endpoint)
                    self._provider.add_span_processor(BatchSpanProcessor(otlp))
                if self._settings.otel_console_export:
                    self._provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))
            if not self._configured:
                trace.set_tracer_provider(self._provider)
                self._configured = True

        if extra_exporters:
            for exporter in extra_exporters:
                self._provider.add_span_processor(SimpleSpanProcessor(exporter))

        return self._provider.get_tracer(
            self._settings.otel_service_name, self._settings.app_version
        )

    def add_span_processor(self, processor: SpanProcessor) -> None:
        """Register an additional OpenTelemetry SpanProcessor export hook."""
        if self._provider is None:
            self.configure()
        if self._provider is not None:
            self._provider.add_span_processor(processor)

    def shutdown(self) -> None:
        """Flush and shut down the tracer provider cleanly."""
        if self._provider is not None:
            self._provider.force_flush()
            self._provider.shutdown()


def get_tracer(name: str = "shadow-mcp-bouncer") -> trace.Tracer:
    """Return an OpenTelemetry tracer bound to the active global provider."""
    return trace.get_tracer(name)
