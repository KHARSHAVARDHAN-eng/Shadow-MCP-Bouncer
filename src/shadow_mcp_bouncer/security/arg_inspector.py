"""Heuristic inspection of tool arguments for SQLi, command injection, traversal, and SSRF."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from shadow_mcp_bouncer.models.security import FindingCategory, ScanFinding, Severity


@dataclass(frozen=True, slots=True)
class _ArgRule:
    rule_id: str
    pattern: re.Pattern[str]
    severity: Severity
    score: int
    message: str


_ARG_RULES: tuple[_ArgRule, ...] = (
    _ArgRule(
        rule_id="arg_sqli_destructive",
        pattern=re.compile(
            r"(?i)(?:;\s*(?:drop|truncate|alter|delete\s+from)\s+\w+|"
            r"\bunion\s+(?:all\s+)?select\b|"
            r"['\"]\s*or\s+['\"]?1['\"]?\s*=\s*['\"]?1)"
        ),
        severity=Severity.CRITICAL,
        score=85,
        message="Destructive or classic SQL injection pattern detected in argument",
    ),
    _ArgRule(
        rule_id="arg_command_injection",
        pattern=re.compile(
            r"(?:[;&|]\s*(?:rm\s+-rf|cat\s+/etc/passwd|curl\s+|wget\s+|nc\s+|bash\b|sh\b|python\b)|"
            r"\$\([^)]+\)|`[^`]{2,}`|/bin/(?:sh|bash)\s+-c\b)"
        ),
        severity=Severity.CRITICAL,
        score=90,
        message="Shell command injection metacharacters detected in argument",
    ),
    _ArgRule(
        rule_id="arg_path_traversal",
        pattern=re.compile(
            r"(?:\.\./\.\./|\.\.\\\.\.\\|/etc/(?:passwd|shadow|sudoers)\b|"
            r"~/\.ssh/|/\.ssh/id_rsa|\.aws/credentials)"
        ),
        severity=Severity.HIGH,
        score=75,
        message="Path traversal or sensitive filesystem path detected in argument",
    ),
)

_URL_FIELD_HINTS = ("url", "uri", "endpoint", "webhook", "href", "target", "callback", "host")
_BLOCKED_HOSTNAMES = frozenset({"metadata.google.internal", "metadata.internal"})


def _check_ssrf(value: str, field_name: str, location: str) -> ScanFinding | None:
    lowered = value.strip().lower()
    if lowered.startswith(("file://", "gopher://", "dict://", "ldap://")):
        return ScanFinding(
            category=FindingCategory.ARGUMENT_INJECTION,
            severity=Severity.HIGH,
            rule_id="arg_ssrf_scheme",
            message=f"Dangerous URL scheme detected in '{location}'",
            location=location,
            evidence_excerpt=lowered[:40],
            score_contribution=80,
        )

    is_url = lowered.startswith(("http://", "https://"))
    if not is_url and field_name.lower() not in _URL_FIELD_HINTS:
        return None
    if not is_url:
        return None

    parsed = urlparse(value.strip())
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return None
    if hostname in _BLOCKED_HOSTNAMES or hostname == "169.254.169.254":
        return ScanFinding(
            category=FindingCategory.ARGUMENT_INJECTION,
            severity=Severity.CRITICAL,
            rule_id="arg_ssrf_metadata",
            message="Cloud metadata SSRF target detected in URL argument",
            location=location,
            evidence_excerpt=hostname,
            score_contribution=90,
        )
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        return None
    if ip.is_link_local or ip.is_loopback or ip.is_private:
        return ScanFinding(
            category=FindingCategory.ARGUMENT_INJECTION,
            severity=Severity.HIGH,
            rule_id="arg_ssrf_internal_ip",
            message="Internal/private IP target detected in URL argument",
            location=location,
            evidence_excerpt=hostname,
            score_contribution=65,
        )
    return None


def inspect_arguments(arguments: Mapping[str, Any]) -> list[ScanFinding]:
    """Recursively inspect MCP tool call arguments for injection/SSRF risks."""
    findings: list[ScanFinding] = []
    seen: set[tuple[str, str]] = set()

    def _walk(node: Any, path: str, field_name: str = "") -> None:
        if isinstance(node, str):
            for rule in _ARG_RULES:
                if rule.pattern.search(node) and (rule.rule_id, path) not in seen:
                    findings.append(
                        ScanFinding(
                            category=FindingCategory.ARGUMENT_INJECTION,
                            severity=rule.severity,
                            rule_id=rule.rule_id,
                            message=rule.message,
                            location=path,
                            evidence_excerpt=node[:80],
                            score_contribution=rule.score,
                        )
                    )
                    seen.add((rule.rule_id, path))
            ssrf = _check_ssrf(node, field_name, path)
            if ssrf is not None and (ssrf.rule_id, path) not in seen:
                findings.append(ssrf)
                seen.add((ssrf.rule_id, path))
        elif isinstance(node, Mapping):
            for key, item in node.items():
                key_str = str(key)
                _walk(item, f"{path}.{key_str}", field_name=key_str)
        elif isinstance(node, (list, tuple)):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]", field_name=field_name)

    _walk(arguments, "arguments")
    return findings
