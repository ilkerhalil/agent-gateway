# GTW-01: agentgateway v1.8.1

**Decision: yes.** Keep agentgateway; the Envoy fallback is not needed. `policy-service` stays
behind a plain HTTP `POST /check`, so the gateway can still be replaced.

## What it supports (checked in the v1.8.1 source and against the image)

- `extAuthz` over HTTP: CEL builds the body from `mcp.tool.name` and `mcp.tool.arguments`; the
  status and error body of `/check` reach the MCP client; `failureMode` denies with 503.
- Responses cannot be rewritten by `extAuthz`. `mcpGuardrails` does it over gRPC
  (`ext_mcp.proto`, `CheckResponse`), fail closed. CEL expressions alone cannot do the checksums
  the masking needs.
- `jwtAuth` (mode `strict`; the default is `optional`), `backendAuth`, per-key rate limits,
  `oauthTokenExchange`, OTLP traces that continue the caller's `traceparent`.

## Six tests (`tests/test_gateway_e2e.py`)

| Test | Result |
|---|---|
| Allowed call | 200, `test_official_client_gets_only_allowed_fields_and_no_secret_leaks_upstream` |
| Call not allowed | 403, `test_403_for_tool_scope_and_another_agents_grant` |
| Frozen agent | 423 after 4.3 to 4.8 s, `test_423_after_docket_freezes_the_agent` |
| Registry unreachable | 503, `test_503_when_the_registry_is_unreachable` |
| Masking in the response | pass, `test_tckn_iban_and_card_never_reach_the_agent` |
| Token exchange | pass with a fake RFC 8693 endpoint, **not Keycloak**, `tests/test_token_exchange.py` |

## Added latency

100 sequential `tools/call` to the mock tool server, one laptop (WSL2, Docker Desktop, shared with
other work), 2026-12-22. The gateway runs in a container and everything else on the host, so each
hop crosses the Docker VM; read the differences, not the absolute numbers.

| Path | p50 ms | p95 ms |
|---|---|---|
| client -> mock | 2.6 | 3.9 |
| client -> gateway (no policies) -> mock | 11.1 | 14.1 |
| client -> gateway (all policies) -> mock | 18.7 | 59.9 |

`/check` alone, in process, run state cached: p50 3 to 6 ms, p95 5 to 11 ms (`test_p95_latency`).
The p95 of the full path is about 45 ms above the bare gateway; the cause was not investigated.
Measure again in the cluster before setting a target.

## Limits found

- A `tools/call` over the gateway's own rate limit is a tool result with `isError`, HTTP 200
  (`ProxyError::MCP(RateLimited)` in `proxy/mod.rs`), so the limit is policy-service's: its 429 and
  `Retry-After` pass through `extAuthz`.
- The request timeout is per route and chosen before the MCP body is read, not per tool. The tool
  servers apply the catalog's `timeout_seconds`, which `/check` hands on (README.md).
- The JWKS is reread every 15 minutes or as `Cache-Control: max-age` says (60 s at least). A new
  signing key must be published before it signs.
- The first request to a backend after a start can be refused while it connects (fail closed).
- The response hook sees the final result of a call, not server notifications sent before it, nor
  JSON-RPC error objects.
