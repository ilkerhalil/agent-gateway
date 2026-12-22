# agent-gateway

The only way out for an agent: a tool gate (agentgateway + policy-service) and a model gate
(LiteLLM). Configuration plus one service. Contracts: `platform-ops/CONTRACTS.md`.

```
policy-service/  POST /check (8402) and the response filter (gRPC, 9402)
tools/           agentgateway.yaml (8410)
llm/             LiteLLM config, freeze hook, team budgets, image (4000)
```

## Tool gate

| Path | Goes to | What the gateway does |
|---|---|---|
| `/mcp` | tool server | run token, then `POST /check` on every `tools/call`; adds the tool credential, sets `x-run-id`, drops `x-agent-grant`; only tools are offered |
| `/registry` | docket | own `GET .../resolve` only; adds the docket key |
| `/platform` | platform-api | own run's `events`, `input`, `result` only; keeps the run token |
| `/packages` | package store | `GET packages/<digest>.tar.gz` only |

`POST /check`: headers `Authorization: Bearer <run_token>`, `x-agent-grant`, `traceparent`; body
`{"tool", "arguments"}` (anything else is refused, nothing in it grants permission). Order: token
and grant for the same run, run active, not frozen, tool in grant, scopes, tool has a definition.
Every response is cut down to the tool's `response_fields`, masked and truncated; what cannot be
filtered is withheld.

Not an HTTP status: a rate limited call returns a tool result with `isError`, and resources and
prompts are refused with a JSON-RPC error.

### policy-service settings

| Variable | |
|---|---|
| `POLICY_PLATFORM_URL` | platform-api (JWKS, `/v1/runs/{id}/active`) |
| `POLICY_PLATFORM_TOKEN_FILE` | OIDC token with role `service`, re-read on each call |
| `POLICY_DOCKET_URL`, `POLICY_DOCKET_API_KEY` | docket, role `runtime` |
| `POLICY_GRANT_KEYS_DIR` | `<kid>.pub` Ed25519 grant keys of docket |
| `POLICY_TOOLS_DIR` | `agent-catalog/tools` |
| `POLICY_HOST`, `POLICY_PORT`, `POLICY_GUARDRAIL_PORT` | `0.0.0.0`, 8402, 9402 |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP/HTTP, optional |

### agentgateway variables

`PLATFORM_URL`, `PLATFORM_HOST`, `POLICY_HOST`, `GUARDRAIL_HOST`, `TOOLS_MCP_URL`,
`TOOLS_KEY_FILE`, `DOCKET_HOST`, `DOCKET_KEY_FILE`, `PACKAGES_HOST`, `OTLP_HOST` (OTLP/HTTP),
`TOOL_CALLS_PER_MINUTE` (per run and tool). Also set `SESSION_KEY`. Hosts are `host:port`.
The gateway does not start when the JWKS cannot be read, and rereads it every 15 minutes or as
`Cache-Control: max-age` says.

## Model gate

`docker build --build-context sdk=../agent-registry-sdk -t llm llm`. Variables:
`LITELLM_MASTER_KEY`, `LITELLM_SALT_KEY`, `DATABASE_URL` (its own PostgreSQL database),
`VLLM_MODEL`, `VLLM_API_BASE`, `VLLM_API_KEY`, `DOCKET_URL`, `DOCKET_API_KEY`, `OTEL_EXPORTER_OTLP_ENDPOINT`.
Give it at least 1 GB. Teams: `LITELLM_URL=... python llm/sync_teams.py`.

The runtime-controller makes one key per run and deletes it with the box:

```json
POST /key/generate
{"models": ["kurum-ici-llm@2026-09"], "max_budget": 0.5, "duration": "15m", "team_id": "claims-team",
 "allowed_routes": ["/chat/completions", "/v1/chat/completions"],
 "metadata": {"tenant": "kartlar", "agent": "claim-triage", "version": "1.0.0", "run_id": "run_..."}}
```

`tenant` and `agent` in the key metadata are required: the freeze hook reads them there and nowhere
else (423 frozen, 503 unknown). Its error bodies have LiteLLM's shape, not the platform's.

## Develop

Sibling checkouts next to this folder: `platform-ops`, `agent-registry-sdk`, and for tests
`agent-registry`, `agent-catalog`, `agent-runner`, `evalkit`. Tests need Docker and PostgreSQL
(`TEST_DATABASE_URL`); only platform-api is stood in for.

```
uv sync
uv run ruff check . && uv run mypy && uv run pytest
```

agentgateway evaluation and measurements: [docs/gtw-01-agentgateway.md](docs/gtw-01-agentgateway.md).
