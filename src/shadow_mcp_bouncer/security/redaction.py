"""Deterministic secret and PII redaction engine for inbound and outbound MCP payloads."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from shadow_mcp_bouncer.models.policy import RedactionConfig
from shadow_mcp_bouncer.models.security import RedactionEvent

Direction = Literal["inbound", "outbound"]


@dataclass(frozen=True, slots=True)
class _RedactionRule:
    category: str
    kind: Literal["secret", "pii"]
    pattern: re.Pattern[str]
    placeholder: str
    validator: Callable[[str], bool] | None = None


def _luhn_check(candidate: str) -> bool:
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, digit in enumerate(reverse_digits):
        if idx % 2 == 1:
            doubled = digit * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += digit
    return total % 10 == 0


def _phone_check(candidate: str) -> bool:
    digits = [ch for ch in candidate if ch.isdigit()]
    if len(digits) < 10 or len(digits) > 15:
        return False
    # Exclude ISO dates like 2026-12-30 or trivial sequences.
    return not re.fullmatch(r"\d{4}-\d{2}-\d{2}", candidate.strip())


_DEFAULT_SENSITIVE_FIELDS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "x_api_key",
        "x-api-key",
        "access_token",
        "refresh_token",
        "auth_token",
        "authorization",
        "private_key",
        "aws_secret_access_key",
        "db_password",
        "token",
    }
)

_SECRET_RULES: tuple[_RedactionRule, ...] = (
    _RedactionRule(
        category="private_key",
        kind="secret",
        pattern=re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        placeholder="[REDACTED:PRIVATE_KEY]",
    ),
    _RedactionRule(
        category="aws_access_key",
        kind="secret",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        placeholder="[REDACTED:AWS_ACCESS_KEY]",
    ),
    _RedactionRule(
        category="aws_secret_access_key",
        kind="secret",
        pattern=re.compile(
            r"(?i)(aws_secret_access_key\s*[:=]\s*['\"]?)([A-Za-z0-9/+=]{40})(['\"]?)"
        ),
        placeholder="[REDACTED:AWS_SECRET_KEY]",
    ),
    _RedactionRule(
        category="github_token",
        kind="secret",
        pattern=re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        placeholder="[REDACTED:GITHUB_TOKEN]",
    ),
    _RedactionRule(
        category="api_key_token",
        kind="secret",
        pattern=re.compile(
            r"\b(?:sk-(?:proj-|ant-|svcacct-)?[A-Za-z0-9_-]{20,}|"
            r"sk_(?:live|test)_[A-Za-z0-9]{20,}|"
            r"AIza[0-9A-Za-z_-]{35}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,})\b"
        ),
        placeholder="[REDACTED:API_KEY]",
    ),
    _RedactionRule(
        category="jwt_token",
        kind="secret",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        placeholder="[REDACTED:JWT]",
    ),
    _RedactionRule(
        category="bearer_token",
        kind="secret",
        pattern=re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{20,}\b", re.IGNORECASE),
        placeholder="Bearer [REDACTED:TOKEN]",
    ),
    _RedactionRule(
        category="connection_string_secret",
        kind="secret",
        pattern=re.compile(
            r"\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^:\s/'\"]+:)"
            r"([^@\s/'\"]+)(@[^\s'\"<>]+)",
            re.IGNORECASE,
        ),
        placeholder="[REDACTED:DB_PASSWORD]",
    ),
    _RedactionRule(
        category="inline_env_secret",
        kind="secret",
        pattern=re.compile(
            r"(?i)\b((?:password|passwd|api_key|apikey|secret|access_token|auth_token|client_secret)"
            r"\s*[:=]\s*['\"]?)([^\s'\",;]{6,})(['\"]?)"
        ),
        placeholder="[REDACTED:SECRET]",
    ),
)

_PII_RULES: tuple[_RedactionRule, ...] = (
    _RedactionRule(
        category="email",
        kind="pii",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        placeholder="[REDACTED:EMAIL]",
    ),
    _RedactionRule(
        category="ssn",
        kind="pii",
        pattern=re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        placeholder="[REDACTED:SSN]",
    ),
    _RedactionRule(
        category="credit_card",
        kind="pii",
        pattern=re.compile(r"\b(?:\d[ -]?){12,18}\d\b"),
        placeholder="[REDACTED:CREDIT_CARD]",
        validator=_luhn_check,
    ),
    _RedactionRule(
        category="phone_number",
        kind="pii",
        pattern=re.compile(
            r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\w)"
        ),
        placeholder="[REDACTED:PHONE]",
        validator=_phone_check,
    ),
)


def _apply_rules_to_string(
    text: str,
    *,
    direction: Direction,
    field_path: str,
    active_rules: list[_RedactionRule],
    events: list[RedactionEvent],
) -> str:
    result = text
    for rule in active_rules:
        count = 0

        def _repl(match: re.Match[str], _rule: _RedactionRule = rule) -> str:
            nonlocal count
            matched_text = match.group(0)
            # Avoid double-redacting already substituted placeholders.
            if "[REDACTED:" in matched_text:
                return matched_text
            if _rule.validator is not None and not _rule.validator(matched_text):
                return matched_text
            count += 1
            if _rule.category in (
                "connection_string_secret",
                "inline_env_secret",
                "aws_secret_access_key",
            ):
                return f"{match.group(1)}{_rule.placeholder}{match.group(3)}"
            return _rule.placeholder

        result = rule.pattern.sub(_repl, result)
        if count > 0:
            events.append(
                RedactionEvent(
                    direction=direction,
                    category=rule.category,
                    kind=rule.kind,
                    field_path=field_path,
                    count=count,
                    placeholder=rule.placeholder,
                )
            )
    return result


def redact_payload(
    value: Any,
    *,
    direction: Direction,
    config: RedactionConfig,
    root_path: str = "$",
) -> tuple[Any, list[RedactionEvent]]:
    """Recursively redact secrets and PII from nested JSON-compatible values.

    Returns ``(redacted_value, redaction_events)`` where events contain metadata
    only and never include original raw secret or PII strings.
    """
    if not config.enabled:
        return value, []

    redact_secrets = (
        config.redact_inbound_secrets if direction == "inbound" else config.redact_outbound_secrets
    )
    redact_pii = config.redact_inbound_pii if direction == "inbound" else config.redact_outbound_pii

    active_rules: list[_RedactionRule] = []
    if redact_secrets:
        active_rules.extend(_SECRET_RULES)
    if redact_pii:
        active_rules.extend(_PII_RULES)

    if not active_rules and not redact_secrets:
        return value, []

    sensitive_fields = _DEFAULT_SENSITIVE_FIELDS | {
        field.strip().lower() for field in config.extra_secret_field_names if field.strip()
    }
    events: list[RedactionEvent] = []

    def _walk(node: Any, path: str, field_name: str | None = None) -> Any:
        if (
            redact_secrets
            and field_name is not None
            and field_name.lower() in sensitive_fields
            and isinstance(node, str)
            and node
            and not node.startswith("[REDACTED:")
        ):
            events.append(
                RedactionEvent(
                    direction=direction,
                    category=f"sensitive_field:{field_name.lower()}",
                    kind="secret",
                    field_path=path,
                    count=1,
                    placeholder="[REDACTED:SECRET_FIELD]",
                )
            )
            return "[REDACTED:SECRET_FIELD]"

        if isinstance(node, str):
            stripped = node.strip()
            if (stripped.startswith("{") and stripped.endswith("}")) or (
                stripped.startswith("[") and stripped.endswith("]")
            ):
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError:
                    parsed = None
                if isinstance(parsed, (dict, list)):
                    before = len(events)
                    redacted_inner = _walk(parsed, f"{path}<json>")
                    if len(events) > before:
                        return json.dumps(redacted_inner, ensure_ascii=True)
            return _apply_rules_to_string(
                node,
                direction=direction,
                field_path=path,
                active_rules=active_rules,
                events=events,
            )

        if isinstance(node, Mapping):
            return {
                str(key): _walk(item, f"{path}.{key}", field_name=str(key))
                for key, item in node.items()
            }

        if isinstance(node, list):
            return [_walk(item, f"{path}[{idx}]") for idx, item in enumerate(node)]

        if isinstance(node, tuple):
            return [_walk(item, f"{path}[{idx}]") for idx, item in enumerate(node)]

        return node

    redacted = _walk(value, root_path)
    return redacted, events
