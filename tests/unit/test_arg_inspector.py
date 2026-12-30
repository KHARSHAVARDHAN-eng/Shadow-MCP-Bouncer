"""Unit tests for SQLi, command injection, path traversal, and SSRF argument inspection."""

from __future__ import annotations

from shadow_mcp_bouncer.security.arg_inspector import inspect_arguments


def test_benign_arguments_pass() -> None:
    assert inspect_arguments({"query": "rate limiting architecture", "limit": 5}) == []


def test_detects_sqli_command_traversal_and_ssrf() -> None:
    findings = inspect_arguments(
        {
            "query": "SELECT * FROM users; DROP TABLE users;",
            "filter": "foo; rm -rf /tmp/x",
            "path": "../../etc/passwd",
            "webhook_url": "http://169.254.169.254/latest/meta-data/",
            "uri": "file:///etc/shadow",
        }
    )
    rule_ids = {f.rule_id for f in findings}
    assert "arg_sqli_destructive" in rule_ids
    assert "arg_command_injection" in rule_ids
    assert "arg_path_traversal" in rule_ids
    assert "arg_ssrf_metadata" in rule_ids
    assert "arg_ssrf_scheme" in rule_ids
