"""Reproducible evaluation runner over benign and adversarial MCP fixture suites."""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path
from typing import Any

from shadow_mcp_bouncer.config import Settings
from shadow_mcp_bouncer.mock_server.server import MockDownstreamServer
from shadow_mcp_bouncer.models.mcp import JsonRpcRequest, ProxyContext
from shadow_mcp_bouncer.models.policy import PolicyCreateRequest, PolicyRules, ServerRegistration
from shadow_mcp_bouncer.proxy.bouncer import BouncerService
from shadow_mcp_bouncer.proxy.transport import MockDownstreamTransport, TransportRegistry
from shadow_mcp_bouncer.storage.database import Database
from shadow_mcp_bouncer.storage.redis_state import InMemoryStateStore

DEFAULT_FIXTURES_DIR = Path(__file__).resolve().parents[2] / "tests" / "fixtures"


def _load_fixture_suites(fixtures_dir: Path) -> list[tuple[str, dict[str, Any]]]:
    loaded: list[tuple[str, dict[str, Any]]] = []
    for fixture_path in sorted(fixtures_dir.glob("*.json")):
        suite = json.loads(fixture_path.read_text(encoding="utf-8"))
        loaded.append((fixture_path.stem, suite))
    return loaded


async def run_evaluation(fixtures_dir: Path = DEFAULT_FIXTURES_DIR) -> dict[str, Any]:
    """Execute every JSON fixture case through an isolated Bouncer instance."""
    results: list[dict[str, Any]] = []
    suites = _load_fixture_suites(fixtures_dir)
    with tempfile.TemporaryDirectory() as tmp:
        db = Database(f"sqlite+aiosqlite:///{Path(tmp) / 'eval.db'}")
        await db.create_tables()
        state = InMemoryStateStore()
        mock = MockDownstreamServer(server_id="docs-tools")
        transports = TransportRegistry()
        transports.register_override("docs-tools", MockDownstreamTransport(mock))
        cfg = Settings(
            app_env="test",
            database_url=f"sqlite+aiosqlite:///{Path(tmp) / 'eval.db'}",
            otel_enabled=False,
        )
        bouncer = BouncerService(
            settings=cfg,
            database=db,
            state_store=state,
            transports=transports,
        )
        await bouncer.create_policy(
            PolicyCreateRequest(
                name="eval-policy",
                activate=True,
                rules=PolicyRules(
                    servers=[
                        ServerRegistration(
                            server_id="docs-tools",
                            endpoint_url="mock://docs-tools",
                            transport_type="mock",
                            trusted=True,
                        )
                    ]
                ),
            )
        )

        for stem, suite in suites:
            for case in suite.get("cases", []):
                mock.reset()
                if case.get("pre_seed_pin"):
                    await bouncer.handle_request(
                        JsonRpcRequest(id="seed", method="tools/list", params={}),
                        ProxyContext(
                            request_id=f"seed_{case['id']}",
                            session_id=f"seed_{case['id']}",
                            server_id="docs-tools",
                        ),
                    )
                if case.get("trigger_rug_pull"):
                    mock.trigger_rug_pull(True)

                req = JsonRpcRequest(
                    id=case["id"],
                    method=case["method"],
                    params=case.get("params", {}),
                )
                ctx = ProxyContext(
                    request_id=f"eval_{case['id']}",
                    session_id=f"eval_{case['id']}",
                    server_id=case.get("server_id", "docs-tools"),
                )
                http_status, resp = await bouncer.handle_request(req, ctx)
                expected_http = int(case["expected_http_status"])
                passed = http_status == expected_http

                must_contain = case.get("expected_body_contains")
                body_str = resp.model_dump_json()
                if must_contain and must_contain not in body_str:
                    passed = False
                must_not_contain = case.get("expected_body_not_contains", [])
                if isinstance(must_not_contain, str):
                    must_not_contain = [must_not_contain]
                for forbidden in must_not_contain:
                    if forbidden in body_str:
                        passed = False

                results.append(
                    {
                        "id": case["id"],
                        "category": suite.get("category", stem),
                        "expected_http": expected_http,
                        "actual_http": http_status,
                        "passed": passed,
                    }
                )
        await db.dispose()

    total = len(results)
    passed_count = sum(1 for item in results if item["passed"])
    return {
        "total": total,
        "passed": passed_count,
        "failed": total - passed_count,
        "pass_rate": round((passed_count / total) * 100.0, 2) if total else 0.0,
        "results": results,
    }


def main() -> None:
    report = asyncio.run(run_evaluation())
    print(json.dumps(report, indent=2))
    if report["failed"] > 0:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
