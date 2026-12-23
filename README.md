# agent-gateway

The only way out for an agent: a tool gate (agentgateway + policy-service + OPA) and a model gate
(LiteLLM). Configuration, one service and one tool server. Contracts: `platform-ops/CONTRACTS.md`.

```
policy-service/  POST /check (8402) and the response filter (gRPC, 9402)
tool-servers/    Jira and GitHub tools (8421), see tool-servers/README.md; agent.peer_call (8422)
tools/           agentgateway.yaml (8410), opa.yaml (8181)
llm/             LiteLLM config, freeze hook, team budgets, image (4000)
```

## Tool gate

| Path | Goes to | What the gateway does |
|---|---|---|
| `/mcp` | both tool servers | run token, then `POST /check` on every `tools/call`; adds each server's own key, sets `x-run-id`, drops `x-agent-grant`; only tools are offered |
| `/registry` | docket | own `GET .../resolve`, `POST .../attest`, `GET /v1/revocations`; adds the docket key |
| `/platform` | platform-api | own run's `events`, `input`, `result`, `POST :suspend`, `GET`/`PUT checkpoints...` (6 MB); keeps the run token |
| `/content` | content store | own run's `PUT .../steps/{step}/{part}` (8 MB); nothing can be read |
| `/git` | Git server | `info/refs`, `git-upload-pack`, `git-receive-pack` after `POST /check/git`; see below |
| `/packages` | package store | `GET packages/<digest>.tar.gz` only |

The two tool servers (`TOOLS_MCP_URL` and `tool-servers/`) show as one list with the catalog's
names (`prefixMode: never`): a call goes to the server that offers the name. A name that both offer
is closed, and while either server is down no tool call works.

### On behalf of a user

A tool file says `acts_as`: `service` or `user`. Without token exchange a write or egress with
`acts_as: user` is 403 `user_context_unavailable`. With an identity system that does RFC 8693:
in `tools/agentgateway.yaml` give the target of the user tools this `backendAuth` in place of its
key (one target per `audience`), then set `POLICY_TOKEN_EXCHANGE=true`. The subject token is the
run_token; the identity system maps the run to the person, whose token never enters the box.

```yaml
oauthTokenExchange:
  host: ${STS_HOST}
  path: /token
  audiences: [card-tools]
  clientAuth: {clientId: agent-gateway, clientSecret: "${STS_CLIENT_SECRET}", method: clientSecretBasic}
```

### Agent calls agent

`agent.peer_call` is served by its own server, `python -m tool_servers.peer` (port 8422;
`PEER_KEY_FILE`, `PEER_PLATFORM_URL`, `PEER_PLATFORM_TOKEN_FILE`). It asks platform-api for a child
run and waits for its answer; the same question of the same run is the same child. platform-api
decides who may call whom, how deep and with what budget. policy-service stores the caller's scopes
before it allows the call. A called agent only reads (`child_read_only`) and holds a scope only if
its own grant and the caller's `scope_ceiling` both do. docket's rule asks for every scope
of the manifest, so a caller must hold all `data_scopes` of the agent it asks; with one missing the
called agent reaches no tool. It gets no Git repository: the gate cannot tell a push
from a clone.

## Git

The box clones `${GATEWAY_URL}/git/<owner>/<repo>.git` and sends `Authorization` and
`x-agent-grant` as extra headers. The grant needs the scope `repo:<owner>/<repo>`.

**A push needs no approval only because the Git server limits the box to the branch
`agent/<run_id>`.** The gateway cannot see which ref a push updates. The server behind `GIT_HOST`
must refuse every other ref for the gateway's credential, with `x-run-id` as the run id (in a
`pre-receive` hook: `HTTP_X_RUN_ID`; `tests/git_server.py` has one). Without that rule, do not
deploy this route. `GIT_KEY_FILE` holds `base64(user:token)`; it is sent as `Basic`.

### Rules and approvals

After the order below, `policy-service` asks OPA once: `POST /v1/data/platform/authz/decision`
with docket's Rego from the signed bundle of platform-ops (`policy-bundler`). OPA runs beside it on
localhost with `tools/opa.yaml`; without a bundle every call is 503. A call that needs a person is
403 `approval_required` with `details: {"tool", "args_digest"}`; the approval of exactly that call
is spent last, once. Calling a tool with `untrusted_output` marks the run tainted first.

`POST /check`: headers `Authorization: Bearer <run_token>`, `x-agent-grant`, `traceparent`; body
`{"tool", "arguments"}` (anything else is refused, nothing in it grants permission). Order: token
and grant for the same run, run active, not frozen, tool in grant, scopes, tool has a definition,
then the rules.
Every response is cut down to the tool's `response_fields`, masked and truncated; what cannot be
filtered is withheld.

Not an HTTP status: resources and prompts are refused with a JSON-RPC error.

### Calls per minute

More than `POLICY_TOOL_CALLS_PER_MINUTE` calls of one tool by one run is 429 `rate_limited` with
`Retry-After`, before any other rule, so no approval is spent. Refused calls count too. Tool names
without a definition share one count. The count is in memory, per policy-service replica.
policy-service counts because agentgateway v1.8.1 turns its own MCP limit into HTTP 200 with an
`isError` result. `McpSession` raises `McpError` for the 429 (the box: a failed tool, the run goes
on), and `SdkTransport` (`mcp` 2.x) keeps its session. The official `mcp` client 1.x ends its
session on it, as on 403, 423 and 503.

A freeze can also cover one tool or the writes of an agent. The code tells them apart:
`agent_frozen` ends the run, `tool_frozen` and `writes_frozen` close only that call. A write freeze
closes the Git door too, clones included, because the two look alike there.

### Time per tool

A tool may take the `timeout_seconds` of its catalog file: 30 when it names none, at most 300 (a
larger value stops policy-service at start). agentgateway cannot time out by tool (its `timeout`
is per route and chosen before the body is read), so `/check` answers with `x-tool-timeout`, the
gateway copies it onto the call (over anything the box sent), and **the tool server must enforce
it**. `tool-servers/` does. A server behind `TOOLS_MCP_URL` has to do the same; if it does not,
only the gateway's 310 s stop its call (HTTP 504, a text body).

A tool that ran out of time answers an `isError` result saying so. For a write it says that the
outcome is unknown: the gateway and the tool servers never send a call again, and nothing may
report it as not done. A caller that gives up before the tool does learns nothing of this, so its
own timeout must be above 310 s.

### policy-service settings

| Variable | |
|---|---|
| `POLICY_PLATFORM_URL` | platform-api (JWKS, `/active`, `:taint`, `approvals:use`) |
| `POLICY_PLATFORM_TOKEN_FILE` | OIDC token with role `service`, re-read on each call |
| `POLICY_DOCKET_URL`, `POLICY_DOCKET_API_KEY` | docket, role `runtime` |
| `POLICY_GRANT_KEYS_DIR` | `<kid>.pub` Ed25519 grant keys of docket |
| `POLICY_TOOLS_DIR` | `agent-catalog/tools` |
| `POLICY_TOOL_LIST_URLS` | JSON list, one per tool server: `["http://<gateway>:8411/tools", ".../devtools", ".../peer"]` |
| `POLICY_SCHEMA_INTERVAL`, `POLICY_SCHEMA_MAX_AGE` | 30 and 120 seconds |
| `POLICY_OPA_URL` | `http://127.0.0.1:8181` |
| `POLICY_TOKEN_EXCHANGE` | `true` once the gateway exchanges tokens, see above |
| `POLICY_TOOL_CALLS_PER_MINUTE` | 60, per run and tool |
| `POLICY_HOST`, `POLICY_PORT`, `POLICY_GUARDRAIL_PORT` | `0.0.0.0`, 8402, 9402 |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | OTLP/HTTP, optional |

### agentgateway variables

`PLATFORM_URL`, `PLATFORM_HOST`, `POLICY_HOST`, `GUARDRAIL_HOST`, `TOOLS_MCP_URL`,
`TOOLS_KEY_FILE`, `DEVTOOLS_MCP_URL`, `DEVTOOLS_KEY_FILE`, `PEER_MCP_URL`, `PEER_KEY_FILE`, `CONTENT_HOST`, `GIT_HOST`,
`GIT_KEY_FILE`, `DOCKET_HOST`, `DOCKET_KEY_FILE`, `PACKAGES_HOST`, `OTLP_HOST` (OTLP/HTTP). Also
set `SESSION_KEY`. Hosts are `host:port`.
The gateway does not start when the JWKS cannot be read, and rereads it every 15 minutes or as
`Cache-Control: max-age` says.

### Changed tool schemas

A tool runs only while its live schema is the approved one. policy-service lists every tool server
through port 8411 (lists only, no token: open it to policy-service alone, never to a box), hashes
what it sees like docket-runner does, and compares with the `schema_hash` of docket's tool catalog,
which policy-bundler puts into the signed bundle. Otherwise `/check` answers 403
`tool_not_approved` or `tool_schema_changed`, and 503 while it does not know. Approving
(`PUT /v1/catalogs/tools/{name}`) opens the tool once the bundle is pulled (about 6 s with the
webhook). A silent tool server keeps its last listing for `POLICY_SCHEMA_MAX_AGE`. What is served
is reported to docket when it changes, for its drift alarm. A new MCP target needs its own route on
port 8411.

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
else (423 frozen, agent or model; 503 unknown). Its error bodies have LiteLLM's shape, not the platform's.

## Develop

Sibling checkouts next to this folder: `platform-ops` (contracts, and `policy-bundler` for tests),
`agent-registry-sdk`, and for tests
`agent-registry`, `agent-catalog`, `agent-runner`, `evalkit`. Tests need Docker and PostgreSQL
(`TEST_DATABASE_URL`); only platform-api is stood in for.

```
uv sync
uv run ruff check . && uv run mypy && uv run pytest
```

agentgateway evaluation and measurements: [docs/gtw-01-agentgateway.md](docs/gtw-01-agentgateway.md).
