"""Unit tests for deterministic inbound/outbound secret and PII redaction."""

from __future__ import annotations

import json

from shadow_mcp_bouncer.models.policy import RedactionConfig
from shadow_mcp_bouncer.security.redaction import redact_payload


def _luhn_valid_card() -> str:
    # Standard synthetic test card number passing Luhn validation (4111...1111).
    return "4111-1111-1111-1111"


def test_redacts_secrets_and_pii_recursively_without_raw_leak() -> None:
    raw_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    raw_gh = "ghp_" + ("Ab12Cd34" * 5)
    raw_key = "sk-proj-" + ("ZxYw1234567890" * 2)
    raw_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturePart12345"
    payload = {
        "nested": {
            "aws": raw_aws,
            "gh": raw_gh,
            "openai": raw_key,
            "jwt": raw_jwt,
            "db": "postgresql://svc:MyPass123@db.internal:5432/app",
            "password": "InlinePasswordValue",
            "email": "alice@example.com",
            "ssn": "123-45-6789",
            "card": _luhn_valid_card(),
            "phone": "+1 415-555-0199",
        },
        "json_text": json.dumps({"api_key": "supersecret-value", "note": "ok"}),
        "safe_date": "2026-12-30",
        "safe_number": 42,
    }
    redacted, events = redact_payload(
        payload,
        direction="outbound",
        config=RedactionConfig(),
    )
    serialized = json.dumps(redacted)
    for forbidden in (
        raw_aws,
        raw_gh,
        raw_key,
        raw_jwt,
        "MyPass123",
        "InlinePasswordValue",
        "alice@example.com",
        "123-45-6789",
        "4111-1111-1111-1111",
        "415-555-0199",
        "supersecret-value",
    ):
        assert forbidden not in serialized

    # Verify events never carry raw secret values.
    events_dump = json.dumps([e.model_dump() for e in events])
    assert raw_aws not in events_dump
    assert "InlinePasswordValue" not in events_dump
    assert "2026-12-30" in serialized


def test_luhn_rejects_non_card_digit_sequence() -> None:
    payload = {"order_id": "4111-1111-1111-1112"}
    redacted, events = redact_payload(payload, direction="inbound", config=RedactionConfig())
    assert redacted["order_id"] == "4111-1111-1111-1112"
    assert events == []


def test_extra_secret_field_names_and_disabled_toggle() -> None:
    cfg = RedactionConfig(extra_secret_field_names=["x_partner_secret"])
    redacted, events = redact_payload(
        {"x_partner_secret": "top-secret-val"},
        direction="inbound",
        config=cfg,
    )
    assert redacted["x_partner_secret"] == "[REDACTED:SECRET_FIELD]"
    assert len(events) == 1

    disabled = RedactionConfig(enabled=False)
    untouched, no_events = redact_payload(
        {"email": "user@example.com"},
        direction="inbound",
        config=disabled,
    )
    assert untouched["email"] == "user@example.com"
    assert no_events == []
