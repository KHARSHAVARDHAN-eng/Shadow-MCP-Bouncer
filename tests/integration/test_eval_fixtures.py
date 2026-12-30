"""Reproducible evaluation suite verifying all benign and attack JSON fixtures."""

from __future__ import annotations

import pytest

from shadow_mcp_bouncer.evals import run_evaluation


@pytest.mark.integration
async def test_all_attack_and_benign_fixtures_pass() -> None:
    report = await run_evaluation()
    assert report["total"] >= 15
    assert report["failed"] == 0, f"Failed evaluation cases: {report['results']}"
    assert report["pass_rate"] == 100.0
