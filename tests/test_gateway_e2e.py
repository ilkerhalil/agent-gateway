"""MCP client -> agentgateway (container) -> policy-service -> mock MCP server of agent-catalog."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from gateway_stack import (
    ALLOWED,
    CALLS_PER_MINUTE,
    CARD,
    IBAN,
    READ,
    TCKN,
    TOOL_KEY,
    Stack,
    agentgateway,
    rpc_body,
)
from support import (
    HOST,
    PUBLISHER_KEY,
    TENANT,
    Docket,
    Grants,
    Platform,
    PolicyService,
    Served,
    free_port,
)

FIXTURES = Path(__file__).parent / "fixtures"
WRITE = "card.create_installment"


@pytest.fixture(scope="module")
def stack(
    tmp_path_factory: pytest.TempPathFactory, platform: Platform, docket: Docket, grants: Grants
) -> Iterator[Stack]:
    result = Stack(tmp_path_factory.mktemp("gateway"), platform, docket, grants)
    yield result
    result.stop()


def denied(stack: Stack, response: httpx.Response, status: int, code: str | None = None) -> None:
    assert response.status_code == status, (response.status_code, response.text)
    if code:
        assert response.json()["error"]["code"] == code, response.text
    assert WRITE not in stack.received()


def test_official_client_gets_only_allowed_fields_and_no_secret_leaks_upstream(
    stack: Stack,
) -> None:
    claims = stack.platform.claims()
    headers = stack.headers(claims, **{"x-run-id": "run_forged"})

    async def run() -> tuple[list[str], Any]:
        async with (
            httpx.AsyncClient(headers=headers, timeout=20) as http,
            streamable_http_client(stack.gateway.url + "/mcp", http_client=http) as (r, w, _),
            ClientSession(r, w) as session,
        ):
            await session.initialize()
            listed = [t.name for t in (await session.list_tools()).tools]
            return listed, await session.call_tool(READ, {})

    before = len(stack.upstream.seen)
    listed, result = asyncio.run(run())
    assert READ in listed
    assert result.structuredContent == ALLOWED
    assert json.loads(result.content[0].text) == ALLOWED
    sent = [h for h in stack.upstream.seen[before:] if h[":path"] == "/mcp"]
    assert sent
    for upstream_headers in sent:
        assert upstream_headers["authorization"] == f"Bearer {TOOL_KEY}"
        assert "x-agent-grant" not in upstream_headers
        assert claims["run_id"] == upstream_headers["x-run-id"]
        assert headers["x-agent-grant"] not in upstream_headers.values()


def test_tckn_iban_and_card_never_reach_the_agent(stack: Stack) -> None:
    response = stack.call("kb.search", {"query": "iade"}, tools=["kb.search"])
    assert response.status_code == 200, response.text
    text = json.dumps(rpc_body(response))
    assert "[TCKN]" in text and "[IBAN]" in text and "[CARD *1111]" in text
    for secret in (TCKN, IBAN, CARD):
        assert secret not in text


def test_401_without_a_valid_run_token(stack: Stack) -> None:
    claims = stack.platform.claims()
    expired = stack.platform.token(claims | {"exp": int(time.time()) - 120})
    foreign = stack.platform.token(claims | {"aud": ["platform-api"]})
    for token in (None, "not-a-token", expired, foreign):
        denied(stack, stack.call(WRITE, claims=claims, tools=[WRITE], token=token), 401)
    finished = stack.platform.claims()
    stack.platform.finished.add(finished["run_id"])
    denied(stack, stack.call(WRITE, claims=finished, tools=[WRITE]), 401, "run_finished")


def test_403_for_tool_scope_and_another_agents_grant(stack: Stack) -> None:
    claims = stack.platform.claims()
    denied(stack, stack.call(WRITE, claims=claims), 403, "tool_not_allowed")
    other = stack.grants.issue(claims | {"agent": "claim-triage"}, tools=[WRITE])
    denied(stack, stack.call(WRITE, claims=claims, grant=other), 403, "grant_mismatch")
    denied(stack, stack.call(WRITE, claims=claims, grant=None), 403, "missing_grant")
    narrow = stack.grants.issue(claims, tools=[WRITE], scopes=["cards:read"])
    denied(stack, stack.call(WRITE, claims=claims, grant=narrow), 403, "missing_scope")


def test_body_forgery_does_not_open_a_write_tool(stack: Stack) -> None:
    claims = stack.platform.claims()
    forged = {
        "manifest": {"agent": claims["agent"], "tools": [WRITE]},
        "scopes": ["cards:write"], "amount": 10, "installments": 2,
    }  # fmt: skip
    denied(stack, stack.call(WRITE, forged, claims=claims), 403)

    headers = stack.headers(claims, tools=[READ]) | {"content-type": "application/json"}

    def rpc(params: str, extra: str = '"id":1,') -> str:
        return '{"jsonrpc":"2.0",' + extra + '"method":"tools/call","params":' + params + "}"

    def named(*names: str) -> str:
        keys = "".join(f'"name":"{name}",' for name in names)
        return "{" + keys + '"arguments":{"amount":10,"installments":2}}'

    padded = json.dumps({"name": WRITE, "arguments": {"pad": "x" * 3_000_000}})
    bodies = [
        # duplicate keys: whichever one is read, /check and the tool server must see the same
        rpc(named(READ, WRITE)),
        rpc(named(WRITE, READ)),
        rpc(named(WRITE), '"id":1,"method":"ping",'),
        # a batch, and a body too large to be inspected
        "[" + rpc(named(WRITE)) + "]",
        rpc(padded),
        # a notification has no id
        rpc(named(WRITE), ""),
    ]
    for body in bodies:
        httpx.post(f"{stack.gateway.url}/mcp", headers=headers, content=body, timeout=20)
        assert WRITE not in stack.received(), body[:200]


def test_only_tools_are_offered(stack: Stack) -> None:
    claims = stack.platform.claims()
    for method in ("resources/list", "prompts/list"):
        response = httpx.post(
            f"{stack.gateway.url}/mcp",
            headers=stack.headers(claims),
            json={"jsonrpc": "2.0", "id": 1, "method": method},
            timeout=20,
        )
        assert "only tools are available" in rpc_body(response)["error"]["message"]


def test_423_after_docket_freezes_the_agent(stack: Stack) -> None:
    agent = "e2e-" + uuid.uuid4().hex[:8]
    stack.docket.register(agent)
    claims = stack.platform.claims(agent)
    assert stack.call(READ, claims=claims).status_code == 200
    stack.docket.freeze(agent)
    started = time.monotonic()
    while (response := stack.call(READ, claims=stack.platform.claims(agent))).status_code == 200:
        assert time.monotonic() - started < 10
        time.sleep(0.25)
    print(f"\nfreeze took effect on the tool gate after {time.monotonic() - started:.1f}s")
    denied(stack, response, 423, "agent_frozen")


def test_503_when_run_state_is_unknown(stack: Stack, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(stack.platform, "down", True)
    denied(stack, stack.call(READ), 503, "run_state_unknown")


def test_503_when_the_registry_is_unreachable(stack: Stack) -> None:
    env = stack.policy.env | {"POLICY_DOCKET_URL": f"http://127.0.0.1:{free_port()}"}
    blind = PolicyService(env)
    at = {"POLICY_HOST": f"{HOST}:{blind.port}", "GUARDRAIL_HOST": f"{HOST}:{blind.grpc_port}"}
    gateway = stack.start_gateway(**at)
    try:
        end = time.monotonic() + 40
        while "freeze_state_unknown" not in (response := stack.call(READ, gateway=gateway)).text:
            assert time.monotonic() < end, response.text
            time.sleep(0.2)
        denied(stack, response, 503, "freeze_state_unknown")
    finally:
        gateway.remove()
        blind.stop()


def test_policy_service_down_denies(stack: Stack) -> None:
    before = len(stack.received())
    stack.policy.stop()
    try:
        denied(stack, stack.call(READ), 503)
        assert len(stack.received()) == before
    finally:
        stack.policy.start()
    restarted = time.monotonic()
    while stack.call(READ).status_code != 200:
        assert time.monotonic() - restarted < 60
        time.sleep(1)
    print(f"\nallowed again {time.monotonic() - restarted:.1f}s after the restart")


def test_unfiltered_response_is_withheld_when_the_filter_is_down(stack: Stack) -> None:
    gateway = stack.start_gateway(GUARDRAIL_HOST=f"{HOST}:{free_port()}")
    try:
        stack.warm_up(gateway)
        response = stack.call(READ, gateway=gateway)
        assert "private" not in response.text and CARD not in response.text
        assert "error" in rpc_body(response)
    finally:
        gateway.remove()


def test_calls_are_limited_per_run_and_tool(stack: Stack) -> None:
    claims = stack.platform.claims()
    answers = [rpc_body(stack.call(READ, claims=claims)) for _ in range(CALLS_PER_MINUTE + 1)]
    # agentgateway answers a limited tools/call with an error result, not with HTTP 429.
    limited = [a["result"].get("isError", False) for a in answers]
    assert limited == [False] * CALLS_PER_MINUTE + [True]
    assert "rate limit" in answers[-1]["result"]["content"][0]["text"]
    assert not rpc_body(stack.call(READ))["result"].get("isError")


def test_concurrent_allowed_and_denied_calls_do_not_mix(stack: Stack) -> None:
    jobs = [(READ, 200), (WRITE, 403)] * 10
    with ThreadPoolExecutor(8) as pool:
        responses = list(pool.map(lambda job: stack.call(job[0]), jobs))
    wrong = [r.text for r, (_, expected) in zip(responses, jobs, strict=True)
             if r.status_code != expected]  # fmt: skip
    assert not wrong, (wrong[:2], stack.gateway.logs()[-3000:])
    assert WRITE not in stack.received()


def test_other_routes_reach_only_the_callers_own_address(stack: Stack) -> None:
    claims = stack.platform.claims("claim-triage")
    token = stack.platform.token(claims)
    auth = {"authorization": f"Bearer {token}"}
    url = stack.gateway.url
    stack.docket.client.get("/healthz")

    own = f"{url}/registry/v1/agents/{TENANT}/claim-triage/resolve?env=pilot"
    reached = httpx.get(own, headers=auth)
    # docket answered (no version is released): the gateway added a key it accepts.
    assert reached.status_code == 404 and "error" in reached.json(), reached.text
    assert PUBLISHER_KEY not in reached.text
    for method, path in (
        ("GET", f"/registry/v1/agents/{TENANT}/other-agent/resolve"),
        ("GET", "/registry/v1/agents/other/claim-triage/resolve"),
        ("POST", f"/registry/v1/agents/{TENANT}/claim-triage:freeze"),
        ("POST", f"/registry/v1/agents/{TENANT}/other-agent/attest"),
        ("GET", f"/registry/v1/agents/{TENANT}/claim-triage/attest"),
        ("GET", "/registry/v1/frozen"),
        ("GET", f"/registry/v1/agents/{TENANT}/claim-triage/resolve/../../other-agent/resolve"),
    ):
        assert httpx.request(method, url + path, headers=auth).status_code in (403, 404), path
    assert httpx.get(own).status_code == 401
    revocations = httpx.get(f"{url}/registry/v1/revocations?since=0", headers=auth)
    assert revocations.status_code == 200 and "changes" in revocations.json()
    attest = f"{url}/registry/v1/agents/{TENANT}/claim-triage/attest"
    # 422 is docket's own answer to an empty report: the gateway let it through.
    assert httpx.post(attest, headers=auth, json={}).status_code == 422

    events = f"{url}/platform/v1/runs/{claims['run_id']}/events"
    assert httpx.post(events, headers=auth, json={}).status_code == 200
    assert stack.platform.events[-1]["authorization"] == f"Bearer {token}"
    for path in (
        f"/platform/v1/runs/run_{'0' * 32}/events",
        f"/platform/v1/runs/{claims['run_id']}/active",
        "/platform/v1/runs",
    ):
        assert httpx.get(url + path, headers=auth).status_code == 403, path

    digest = "a" * 64
    end = time.monotonic() + 40
    # As on /mcp, the first request to a backend can fail while it is being connected to.
    package = f"{url}/packages/{digest}.tar.gz"
    while (archive := httpx.get(package, headers=auth)).status_code == 503:
        assert time.monotonic() < end
        time.sleep(0.2)
    assert archive.content == b"archive"
    assert "authorization" not in stack.packages.seen[-1]
    assert httpx.put(f"{url}/packages/{digest}.tar.gz", headers=auth).status_code == 403
    assert httpx.get(f"{url}/packages/versions", headers=auth).status_code == 403
    assert httpx.get(f"{url}/packages/{digest}.tar.gz").status_code == 401


def test_allowed_call_is_one_trace_without_content(stack: Stack) -> None:
    claims = stack.platform.claims()
    end = time.monotonic() + 60
    spans: list[Any] = []
    # A batch exported before the collector is reachable is dropped, so a new call is made then.
    while len({s.name for s in spans}) < 2:
        assert time.monotonic() < end, [s.name for s in spans]
        trace_id = uuid.uuid4().hex
        traceparent = f"00-{trace_id}-{'1' * 16}-01"
        headers = stack.headers(claims, tools=["kb.search"], traceparent=traceparent)
        response = httpx.post(
            f"{stack.gateway.url}/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": {"name": "kb.search", "arguments": {"query": f"limit {TCKN}"}}},
        )  # fmt: skip
        assert response.status_code == 200
        wait = time.monotonic() + 10
        while len({s.name for s in spans}) < 2 and time.monotonic() < wait:
            time.sleep(0.2)
            spans = stack.collector.of_trace(trace_id)
        claims = stack.platform.claims()
    assert "execute_tool kb.search" in [s.name for s in spans]
    exported = b"".join(stack.collector.raw)
    token = headers["authorization"].split()[1]
    for secret in (CARD, TCKN, IBAN, token, headers["x-agent-grant"], TOOL_KEY):
        assert secret.encode() not in exported


def test_the_gateway_can_exchange_the_token_for_the_tool_server(stack: Stack) -> None:
    forms: list[dict[str, str]] = []

    async def token(request: Request) -> Response:
        forms.append(dict(parse_qsl((await request.body()).decode())))
        return JSONResponse({"access_token": "test-only-user-token", "token_type": "Bearer",
                             "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                             "expires_in": 60})  # fmt: skip

    sts = Served(Starlette(routes=[Route("/token", token, methods=["POST"])]))
    gateway = agentgateway(
        stack.directory,
        stack.env() | {"STS_HOST": f"{HOST}:{sts.port}"},
        FIXTURES / "token-exchange.yaml",
    )
    try:
        incoming = {
            "accept": "application/json, text/event-stream",
            "authorization": "Bearer test-only-incoming-token",
            "x-case-id": "c1",
        }
        end = time.monotonic() + 40
        while True:
            response = httpx.post(
                gateway.url + "/mcp", headers=incoming, timeout=20,
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                      "params": {"name": READ, "arguments": {}}},
            )  # fmt: skip
            if response.status_code == 200 and "result" in rpc_body(response):
                break
            assert time.monotonic() < end, response.text + gateway.logs()[-1500:]
            time.sleep(0.2)
        assert stack.upstream.seen[-1]["authorization"] == "Bearer test-only-user-token"
        assert forms[-1]["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
        assert forms[-1]["subject_token"] == "test-only-incoming-token"
        assert forms[-1]["audience"] == "card-tools"
    finally:
        gateway.remove()
        sts.stop()


def test_latency_with_and_without_the_gateway(stack: Stack) -> None:
    def measure(url: str, headers: dict[str, str]) -> tuple[float, float]:
        times = []
        with httpx.Client(headers=headers, timeout=20) as client:
            for _ in range(100):
                claims = stack.platform.claims()
                if "authorization" in headers:
                    client.headers.update(stack.headers(claims))
                start = time.perf_counter()
                response = client.post(url, json={
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": READ, "arguments": {}}})  # fmt: skip
                times.append((time.perf_counter() - start) * 1000)
                assert response.status_code == 200, response.text
        times.sort()
        return times[49], times[94]

    direct = measure(
        stack.mock.url + "/mcp",
        {"accept": "application/json, text/event-stream", "x-case-id": "c1"},
    )
    bare = agentgateway(stack.directory, stack.env(), FIXTURES / "bare.yaml")
    try:
        case = {"accept": "application/json, text/event-stream", "x-case-id": "c1"}
        httpx.post(bare.url + "/mcp", headers=case)  # resolve the backend first
        time.sleep(1)
        proxied = measure(bare.url + "/mcp", case)
    finally:
        bare.remove()
    gated = measure(stack.gateway.url + "/mcp", stack.headers(stack.platform.claims()))
    print(f"\ndirect p50={direct[0]:.1f}ms p95={direct[1]:.1f}ms")
    print(f"bare   p50={proxied[0]:.1f}ms p95={proxied[1]:.1f}ms")
    print(f"gated  p50={gated[0]:.1f}ms p95={gated[1]:.1f}ms")
