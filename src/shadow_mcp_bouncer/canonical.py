"""Canonical JSON serialization, hashing, and payload safety helpers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any


def utcnow() -> datetime:
    """Return timezone-aware current UTC timestamp."""
    return datetime.now(tz=UTC)


def canonical_json(value: Any) -> str:
    """Serialize a JSON-compatible object deterministically."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def sha256_hex(data: str | bytes) -> str:
    """Compute SHA-256 hex digest for text or bytes."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def compute_tool_fingerprint(
    *,
    name: str,
    description: str,
    input_schema: Mapping[str, Any],
    title: str | None = None,
    annotations: Mapping[str, Any] | None = None,
) -> str:
    """Compute a deterministic SHA-256 fingerprint of an MCP tool definition."""
    payload: dict[str, Any] = {
        "name": name,
        "title": title or "",
        "description": description,
        "inputSchema": dict(input_schema),
        "annotations": dict(annotations) if annotations is not None else {},
    }
    return sha256_hex(canonical_json(payload))


def check_json_depth(value: Any, max_depth: int, _current: int = 0) -> None:
    """Raise ValueError if nested dict/list depth exceeds ``max_depth``."""
    if _current > max_depth:
        raise ValueError(f"JSON nesting depth exceeds maximum allowed ({max_depth})")
    if isinstance(value, Mapping):
        for v in value.values():
            check_json_depth(v, max_depth, _current + 1)
    elif isinstance(value, list):
        for item in value:
            check_json_depth(item, max_depth, _current + 1)


def compute_audit_entry_hash(*, prev_hash: str, payload: Mapping[str, Any]) -> str:
    """Compute SHA-256 hash chaining an audit event to the previous hash."""
    chained = {"prev_hash": prev_hash, "payload": dict(payload)}
    return sha256_hex(canonical_json(chained))
