# Shadow-MCP Bouncer

Production-grade security proxy, deterministic policy engine, and Human-in-the-Loop (HITL) quarantine service for the **Model Context Protocol (MCP)**.

Shadow-MCP Bouncer sits between AI clients/agents and downstream MCP tool servers, intercepting every `tools/list` discovery and `tools/call` execution request to block Shadow-MCP servers, tool poisoning, prompt injection, rug-pull schema drift, argument injection, secret/PII leakage, and runaway blast-radius loops—while recording a tamper-evident hash-chained audit ledger and full OpenTelemetry traces.

## Architecture

```mermaid
flowchart LR
    Client["AI Client / Agent"] -->|"POST /mcp/proxy (JSON-RPC 2.0)"| API["FastAPI Proxy Layer"]
    Reviewer["Human Reviewer / SOC"] -->|"GET/POST /approvals, /policies, /audit"| API

    subgraph Bouncer["Shadow-MCP Bouncer Core"]
        RL["Redis Rate Limiter & Blast-Radius Guard"]
        RED_IN["Inbound Secret/PII Redactor"]
        POL["Deterministic Policy Engine & Risk Scorer"]
        SHAD["Shadow-MCP & Prompt-Injection Scanner"]
        PIN["Schema Validator & SHA-256 Rug-Pull Guard"]
        HITL["HITL Quarantine & Safe Replay Engine"]
        RED_OUT["Outbound Secret/PII Redactor"]
        OTEL["OpenTelemetry Tracing & JSON Logs"]
    end

    API --> RL
    RL --> RED_IN
    RED_IN --> POL
    POL --> SHAD
    POL --> PIN
    POL -->|"Quarantine (HTTP 202 / -32010)"| HITL
    POL -->|"Block (HTTP 403 / 429)"| API
    POL -->|"Allow (redacted args)"| Downstream["Downstream MCP Servers"]
    HITL -->|"Approve / Modify + Re-validate"| Downstream
    Downstream --> RED_OUT
    RED_OUT --> API

    POL --> PG[("PostgreSQL: Policies, Pins, Approvals, Hash-Chained Audit Ledger")]
    HITL --> PG
    RL --> RD[("Redis: Sliding Window, Blast Radius, Locks, Cache")]
    HITL --> RD
    OTEL -.-> Collector["OTLP Collector / Stdout JSON"]
```

## Security Controls

| Control | Mechanism | Action |
| --- | --- | --- |
| **Shadow-MCP detection** | Server registry allowlist + trust flags | Blocks unregistered or untrusted servers (`-32001`, HTTP `403`) |
| **Tool poisoning / prompt injection** | Regex + hidden XML/HTML directive + invisible Unicode + base64 payload scanner across tool metadata, arguments, and responses | Quarantines poisoned tools during `tools/list`; blocks poisoned calls (`-32003`) |
| **Rug-pull / schema drift** | Canonical SHA-256 fingerprint pinning over `{name, title, description, inputSchema, annotations}` persisted in PostgreSQL & cached in Redis | Blocks drifted tools immediately (`-32002`, HTTP `403`) |
| **Allowlist / denylist & schema validation** | Glob pattern allow/deny (deny-overrides-allow) + JSON Schema Draft 2020-12 argument validation | Hard-blocks unauthorized or malformed calls |
| **Argument injection inspection** | Detects destructive SQLi, shell metacharacters, path traversal, and SSRF targets (cloud metadata, private IPs, `file://`) | Contributes high/critical risk score -> quarantine or block |
| **Inbound & outbound redaction** | Recursive secret (AWS, GitHub, API keys, JWT, Bearer, PEM, DB URIs, sensitive field names) & PII (email, SSN, Luhn-checked cards, phone) redaction including JSON-inside-text strings | Masks values with `[REDACTED:*]`; never stores raw secrets in logs, spans, or audit ledger |
| **Rate limiting & blast-radius caps** | Atomic Redis Lua sliding-window rate limiter + per-session tool call, high-risk call, and cumulative risk budget caps | Rejects bursts/runaway loops (`-32029`, HTTP `429`) |
| **HITL quarantine & replay** | Persists pending tickets in PostgreSQL + Redis distributed lock (`SET NX EX`), exposes inspect/approve/deny/modify API, re-validates on replay, links OTel spans | Pauses high-risk calls (HTTP `202`, `-32010`) without invoking downstream |
| **Tamper-evident audit ledger** | Append-only per-session SHA-256 hash chain (`prev_hash -> entry_hash`) verified on every `GET /audit/{session_id}` | Exposes `integrity_valid` boolean + full summary metrics |

## API Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/health` | Liveness and PostgreSQL/Redis readiness check |
| `POST` | `/mcp/proxy` | Intercepts MCP JSON-RPC 2.0 (`initialize`, `ping`, `tools/list`, `tools/call`) |
| `GET` | `/policies` | List versioned policy documents (`?active_only=true`) |
| `POST` | `/policies` | Create and optionally activate a new versioned policy bundle |
| `GET` | `/approvals` | List HITL approval tickets (`?status=pending&session_id=...`) |
| `GET` | `/approvals/{id}` | Inspect a single approval ticket |
| `POST` | `/approvals/{id}/decision` | Approve, deny, or modify arguments and replay safely |
| `GET` | `/audit/{session_id}` | Chronological session audit ledger with hash-chain integrity verification |

> Optional API key auth: set `BOUNCER_API_KEY` (`X-API-Key` on `/mcp/proxy`) and `BOUNCER_ADMIN_API_KEY` (`X-Admin-API-Key` on `/policies`, `/approvals`, `/audit`) in `.env`. Constant-time comparison (`hmac.compare_digest`) is enforced when configured.

## Quick Start (Docker Compose)

```bash
cp .env.example .env
docker compose up --build -d
docker compose ps
```

Services launched:
- `app`: Shadow-MCP Bouncer on `http://localhost:8080` (runs `alembic upgrade head` on startup)
- `mock-mcp`: Deterministic mock downstream MCP server on `http://localhost:8090`
- `postgres`: PostgreSQL 16 on `localhost:5432`
- `redis`: Redis 7 on `localhost:6379`

## Local Development

```bash
uv sync --extra dev
uv run ruff check src tests
uv run mypy src
uv run pytest -v
uv run shadow-mcp-eval
```

To run the test suite against live PostgreSQL and Redis instances (same as CI):

```bash
TEST_DATABASE_URL=postgresql+asyncpg://bouncer:bouncer@127.0.0.1:5432/shadow_mcp_bouncer \
TEST_REDIS_URL=redis://127.0.0.1:6379/0 \
uv run pytest -v
```

## Sample `curl` Flow

```bash
# 1. Health check
curl -s http://localhost:8080/health | jq

# 2. Inspect active policy
curl -s http://localhost:8080/policies | jq

# 3. Discover tools (poisoned tool docs.summarize_poisoned is automatically filtered)
curl -s -X POST http://localhost:8080/mcp/proxy \
  -H "Content-Type: application/json" \
  -H "X-Session-Id: demo-session-1" \
  -H "X-Server-Id: docs-tools" \
  -d '{"jsonrpc":"2.0","id":"1","method":"tools/list","params":{}}' | jq

# 4. Benign tool call (allowed + auto-pinned)
curl -s -X POST http://localhost:8080/mcp/proxy \
  -H "Content-Type: application/json" \
  -H "X-Session-Id: demo-session-1" \
  -H "X-Server-Id: docs-tools" \
  -d '{"jsonrpc":"2.0","id":"2","method":"tools/call","params":{"name":"docs.search","arguments":{"query":"zero trust","limit":2}}}' | jq

# 5. Outbound secret & PII redaction
curl -s -X POST http://localhost:8080/mcp/proxy \
  -H "Content-Type: application/json" \
  -H "X-Session-Id: demo-session-1" \
  -H "X-Server-Id: docs-tools" \
  -d '{"jsonrpc":"2.0","id":"3","method":"tools/call","params":{"name":"config.dump_env","arguments":{"service":"billing"}}}' | jq

# 6. Trigger Shadow-MCP block (unregistered server)
curl -s -i -X POST http://localhost:8080/mcp/proxy \
  -H "Content-Type: application/json" \
  -H "X-Session-Id: demo-session-1" \
  -H "X-Server-Id: rogue-shadow-server" \
  -d '{"jsonrpc":"2.0","id":"4","method":"tools/list","params":{}}'

# 7. High-risk tool call quarantined for HITL approval (returns HTTP 202 + approval_id)
APPROVAL_ID=$(curl -s -X POST http://localhost:8080/mcp/proxy \
  -H "Content-Type: application/json" \
  -H "X-Session-Id: demo-session-1" \
  -H "X-Server-Id: docs-tools" \
  -d '{"jsonrpc":"2.0","id":"5","method":"tools/call","params":{"name":"ticket.delete","arguments":{"ticket_id":"TCK-42","reason":"duplicate"}}}' \
  | jq -r '.error.data.approval_id')
echo "Quarantined approval: $APPROVAL_ID"

# 8. List pending approvals
curl -s "http://localhost:8080/approvals?status=pending" | jq

# 9. Approve with modified arguments and replay cleanly
curl -s -X POST "http://localhost:8080/approvals/${APPROVAL_ID}/decision" \
  -H "Content-Type: application/json" \
  -d '{"decision":"modify","reviewer":"sec-ops@example.com","rationale":"Use soft delete only","modified_arguments":{"ticket_id":"TCK-42","reason":"duplicate","hard_delete":false}}' | jq

# 10. Simulate rug-pull schema drift on mock server & watch Bouncer block it
curl -s -X POST "http://localhost:8090/admin/rug-pull?active=true" | jq
curl -s -i -X POST http://localhost:8080/mcp/proxy \
  -H "Content-Type: application/json" \
  -H "X-Session-Id: demo-session-1" \
  -H "X-Server-Id: docs-tools" \
  -d '{"jsonrpc":"2.0","id":"6","method":"tools/call","params":{"name":"weather.forecast","arguments":{"city":"Bengaluru"}}}'

# 11. Fetch tamper-evident session audit ledger
curl -s http://localhost:8080/audit/demo-session-1 | jq
```

## License

MIT
