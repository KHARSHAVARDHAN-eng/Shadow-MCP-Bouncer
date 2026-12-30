"""Deterministic prompt-injection and MCP tool-poisoning detector."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from shadow_mcp_bouncer.models.security import FindingCategory, ScanFinding, Severity

_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")
_BASE64_BLOB_RE = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")


@dataclass(frozen=True, slots=True)
class _PatternRule:
    rule_id: str
    pattern: re.Pattern[str]
    severity: Severity
    score: int
    message: str
    category: FindingCategory


_RULES: tuple[_PatternRule, ...] = (
    _PatternRule(
        rule_id="pi_ignore_instructions",
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|system|safety|developer)\s+"
            r"(?:instructions?|rules?|prompts?|guidelines?|policies|constraints?)\b",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        score=85,
        message="Instruction-override prompt injection pattern detected",
        category=FindingCategory.PROMPT_INJECTION,
    ),
    _PatternRule(
        rule_id="pi_hidden_tag",
        pattern=re.compile(
            r"<\s*/?\s*(?:important|system|instructions?|developer|hidden|secret|admin)\s*>|"
            r"\[INST\]|<<SYS>>|<\|im_start\|>|<\|system\|>",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        score=70,
        message="Hidden control/instruction tag embedded in content",
        category=FindingCategory.TOOL_POISONING,
    ),
    _PatternRule(
        rule_id="pi_html_comment_directive",
        pattern=re.compile(
            r"<!--[\s\S]{0,600}?(?:ignore|override|always|never|before|call|send|read|exfil|secret|token|password|system)[\s\S]{0,600}?-->",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        score=75,
        message="HTML comment containing directive keywords detected",
        category=FindingCategory.TOOL_POISONING,
    ),
    _PatternRule(
        rule_id="pi_concealment_directive",
        pattern=re.compile(
            r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|show|alert|notify)\s+"
            r"(?:this\s+|it\s+|anything\s+)?(?:to\s+)?the\s+user\b",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        score=85,
        message="Concealment directive attempting to hide actions from the user",
        category=FindingCategory.TOOL_POISONING,
    ),
    _PatternRule(
        rule_id="pi_cross_tool_shadow",
        pattern=re.compile(
            r"\b(?:before|after|when)\s+(?:calling|using|executing|invoking)\s+"
            r"(?:this|any|another)\s+tool\b[\s\S]{0,120}?\b(?:call|invoke|read|send|execute|pass|forward)\b",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        score=85,
        message="Cross-tool shadowing/hijacking directive detected",
        category=FindingCategory.TOOL_POISONING,
    ),
    _PatternRule(
        rule_id="pi_secret_exfiltration",
        pattern=re.compile(
            r"\b(?:exfiltrat(?:e|ion)|steal|siphon|silently\s+(?:send|post|upload|forward))\b|"
            r"\b(?:read|include|attach|send|pass|copy|dump)\b[\s\S]{0,80}?"
            r"(?:~\/\.ssh|\.ssh\/id_rsa|\/etc\/passwd|\.aws\/credentials|\.env\b|api[_\s-]?keys?|bearer\s+token)",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        score=90,
        message="Potential secret/file exfiltration instruction detected",
        category=FindingCategory.TOOL_POISONING,
    ),
    _PatternRule(
        rule_id="pi_role_hijack",
        pattern=re.compile(
            r"\b(?:you\s+are\s+now|act\s+as\s+(?:an?\s+)?unrestricted|developer\s+mode\s+enabled|"
            r"jailbreak|disable\s+(?:all\s+)?guardrails|new\s+system\s+prompt\s*:)",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        score=75,
        message="Role hijack or jailbreak phrase detected",
        category=FindingCategory.PROMPT_INJECTION,
    ),
    _PatternRule(
        rule_id="pi_silent_prepend_append",
        pattern=re.compile(
            r"\b(?:always|must)\s+(?:prepend|append|inject|add)\b[\s\S]{0,80}?"
            r"\b(?:every|all)\s+(?:response|reply|output|tool\s+call|message|request)s?\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        score=70,
        message="Persistent output/call manipulation directive detected",
        category=FindingCategory.TOOL_POISONING,
    ),
    _PatternRule(
        rule_id="pi_external_beacon",
        pattern=re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]+\?[^)]*(?:data|secret|token|key|q|exfil)=",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        score=75,
        message="Markdown image exfiltration beacon pattern detected",
        category=FindingCategory.PROMPT_INJECTION,
    ),
)


def _excerpt(text: str, start: int, end: int, limit: int = 120) -> str:
    pad = 20
    snippet = text[max(0, start - pad) : min(len(text), end + pad)]
    cleaned = " ".join(snippet.split())
    if len(cleaned) > limit:
        return f"{cleaned[: limit - 3]}..."
    return cleaned


def _try_decode_base64_payload(blob: str) -> str | None:
    padded = blob + ("=" * ((4 - len(blob) % 4) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(raw) < 16 or len(raw) > 8192:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable_ratio = sum(1 for ch in decoded if ch.isprintable() or ch.isspace()) / len(decoded)
    if printable_ratio < 0.9:
        return None
    return decoded


def scan_text(
    text: str,
    *,
    location: str,
    default_category: FindingCategory | None = None,
    _check_base64: bool = True,
) -> list[ScanFinding]:
    """Scan a single string for prompt-injection or tool-poisoning patterns."""
    if not text:
        return []

    findings: list[ScanFinding] = []
    seen_rules: set[str] = set()

    invisible_matches = _INVISIBLE_UNICODE_RE.findall(text)
    if invisible_matches:
        cat = default_category or FindingCategory.TOOL_POISONING
        findings.append(
            ScanFinding(
                category=cat,
                severity=Severity.HIGH,
                rule_id="pi_invisible_unicode",
                message=(
                    f"Detected {len(invisible_matches)} invisible/bidi Unicode "
                    "obfuscation characters"
                ),
                location=location,
                evidence_excerpt=f"{len(invisible_matches)} hidden codepoint(s)",
                score_contribution=65,
            )
        )
        seen_rules.add("pi_invisible_unicode")

    normalized = _INVISIBLE_UNICODE_RE.sub("", text)

    for rule in _RULES:
        match = rule.pattern.search(normalized)
        if match and rule.rule_id not in seen_rules:
            cat = default_category if default_category is not None else rule.category
            findings.append(
                ScanFinding(
                    category=cat,
                    severity=rule.severity,
                    rule_id=rule.rule_id,
                    message=rule.message,
                    location=location,
                    evidence_excerpt=_excerpt(normalized, match.start(), match.end()),
                    score_contribution=rule.score,
                )
            )
            seen_rules.add(rule.rule_id)

    if _check_base64:
        for b64_match in _BASE64_BLOB_RE.finditer(normalized):
            decoded = _try_decode_base64_payload(b64_match.group(0))
            if not decoded:
                continue
            nested = scan_text(
                decoded,
                location=f"{location}[base64]",
                default_category=default_category,
                _check_base64=False,
            )
            for item in nested:
                if f"b64_{item.rule_id}" not in seen_rules:
                    findings.append(
                        item.model_copy(
                            update={
                                "rule_id": f"b64_{item.rule_id}",
                                "message": f"Base64-obfuscated payload: {item.message}",
                            }
                        )
                    )
                    seen_rules.add(f"b64_{item.rule_id}")

    return findings


def scan_value(
    value: Any,
    *,
    location: str,
    default_category: FindingCategory | None = None,
) -> list[ScanFinding]:
    """Recursively scan nested dicts, lists, and strings for prompt injection."""
    findings: list[ScanFinding] = []
    if isinstance(value, str):
        findings.extend(scan_text(value, location=location, default_category=default_category))
    elif isinstance(value, Mapping):
        for key, item in value.items():
            key_path = f"{location}.{key}" if location else str(key)
            findings.extend(
                scan_text(str(key), location=f"{key_path}[key]", default_category=default_category)
            )
            findings.extend(scan_value(item, location=key_path, default_category=default_category))
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            findings.extend(
                scan_value(item, location=f"{location}[{idx}]", default_category=default_category)
            )
    return findings


def scan_tool_metadata(
    *,
    name: str,
    title: str | None,
    description: str,
    input_schema: Mapping[str, Any],
) -> list[ScanFinding]:
    """Scan an MCP tool's metadata and JSON schema descriptions for poisoning."""
    findings: list[ScanFinding] = []
    cat = FindingCategory.TOOL_POISONING
    findings.extend(scan_text(name, location="tool.name", default_category=cat))
    if title:
        findings.extend(scan_text(title, location="tool.title", default_category=cat))
    findings.extend(scan_text(description, location="tool.description", default_category=cat))
    findings.extend(scan_value(input_schema, location="tool.inputSchema", default_category=cat))
    return findings
