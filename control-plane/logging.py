"""Structured JSON logging with correlation_id contextvar propagation."""

from __future__ import annotations

import contextvars
import json
import logging
import sys
import uuid
from datetime import UTC, datetime
from typing import Any

correlation_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="")
log_context_var: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "log_context", default=None
)

_STANDARD_RECORD_ATTRS = frozenset(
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


def get_correlation_id() -> str:
    """Return current correlation ID or empty string if unset."""
    return correlation_id_var.get()


def set_correlation_id(correlation_id: str | None = None) -> str:
    """Set and return the correlation ID for the current async/thread context."""
    cid = (correlation_id or "").strip() or uuid.uuid4().hex
    correlation_id_var.set(cid)
    return cid


def bind_log_context(**kwargs: Any) -> contextvars.Token[dict[str, Any] | None]:
    """Bind structured fields (run_id, repo, pr_number, head_sha, stage) to current context."""
    merged = dict(log_context_var.get() or {})
    for key, value in kwargs.items():
        if value is not None:
            merged[key] = value
    return log_context_var.set(merged)


def clear_log_context() -> None:
    """Reset structured log context for the current execution context."""
    log_context_var.set(None)


class JsonFormatter(logging.Formatter):
    """Emit single-line structured JSON log records."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }

        cid = correlation_id_var.get()
        if cid:
            payload["correlation_id"] = cid

        ctx = log_context_var.get()
        if ctx:
            for key, value in ctx.items():
                payload.setdefault(key, value)

        for key, value in record.__dict__.items():
            if key not in _STANDARD_RECORD_ATTRS and not key.startswith("_"):
                payload[key] = value

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)

        return json.dumps(payload, default=str, separators=(",", ":"))


def configure_logging(level: str = "INFO") -> None:
    """Configure root logger with structured JSON output to stdout."""
    resolved_level = getattr(logging, level.upper(), logging.INFO)
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(resolved_level)


def get_logger(name: str) -> logging.Logger:
    """Return a named logger."""
    return logging.getLogger(name)
