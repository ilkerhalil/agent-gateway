"""POST /check against real docket and PostgreSQL: the order, every status, the proven bugs."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from docket.revocation import RevocationCache
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from platform_contracts import validate, validate_span

from policy_service.app import create_app
from policy_service.catalog import load_tools
from policy_service.config import Settings
from support import RUNTIME_KEY, TOOLS_DIR, Docket, Grants, Platform, free_port, policy_env

READ = "card.get_statement"
WRITE = "card.create_installment"


class Gate:
    def __init__(self, client: TestClient, platform: Platform, grants: Grants) -> None:
        self.client, self.platform, self.grants = client, platform, grants
        self.spans = InMemorySpanExporter()

    def check(
        self,
        tool: str = READ,
        claims: dict[str, Any] | None = None,
        grant: str | None = "",
        token: str | None = "",
        **body: Any,
    ):
        claims = claims or self.platform.claims()
        if grant == "":
            grant = self.grants.issue(claims, tools=[READ])
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token or self.platform.token(claims)}"
        if grant is not None:
            headers["x-agent-grant"] = grant
        return self.client.post("/check", json={"tool": tool} | body, headers=headers)


def settings(
    tmp_path: Path, platform: Platform, docket_url: str, grants: Grants, opa_url: str
) -> Settings:
    url = platform.url  # type: ignore[attr-defined]
    env = policy_env(tmp_path, url, docket_url, grants, opa_url)
    values = {k.removeprefix("POLICY_").lower(): v for k, v in env.items()}
    values["tool_list_urls"] = json.loads(values["tool_list_urls"])
    values["tool_calls_per_minute"] = 1000  # test_p95_latency asks 200 times for one run
    return Settings(**values, host="127.0.0.1", guardrail_port=free_port())  # type: ignore[arg-type]


@pytest.fixture
def gate(
    tmp_path: Path, platform: Platform, docket: Docket, grants: Grants, rules: str
) -> Iterator[Gate]:
    exporter = InMemorySpanExporter()
    config = settings(tmp_path, platform, docket.url, grants, rules)
    app = create_app(config, span_exporter=exporter)
    with TestClient(app) as client:
        result = Gate(client, platform, grants)
        result.spans = exporter
        yield result


def error(response: Any) -> dict[str, Any]:
    validate("error", response.json())
    assert response.json()["error"]["status"] == response.status_code
    return response.json()["error"]


def test_allowed_call(gate: Gate) -> None:
    response = gate.check()
    assert response.status_code == 200 and response.json() == {"decision": "allow"}, response.text


@pytest.mark.parametrize(
    "case", ["none", "garbage", "expired", "wrong_key", "wrong_aud", "wrong_iss", "hs256", "noalg"]
)
def test_bad_run_token_is_401(gate: Gate, case: str) -> None:
    import jwt

    p = gate.platform
    claims = p.claims()
    token: str | None = {
        "none": None,
        "garbage": "not-a-token",
        "expired": p.token(p.claims(exp=int(time.time()) - 5)),
        "wrong_key": p.token(claims, key=ec.generate_private_key(ec.SECP256R1())),
        "wrong_aud": p.token(p.claims(aud=["platform-api"])),
        "wrong_iss": p.token(p.claims(iss="someone-else")),
        "hs256": jwt.encode(claims, "k" * 32, algorithm="HS256", headers={"kid": p.keys[0][0]}),
        "noalg": jwt.encode(claims, None, algorithm="none", headers={"kid": p.keys[0][0]}),
    }[case]
    response = gate.check(claims=claims, token=token)
    assert response.status_code == 401
    error(response)


def test_key_rotation_needs_no_restart(gate: Gate) -> None:
    assert gate.check().status_code == 200
    gate.platform.rotate()
    time.sleep(1.1)
    assert gate.check().status_code == 200


@pytest.mark.parametrize("field", ["tenant", "agent", "version", "env"])
def test_grant_of_another_run_is_refused(gate: Gate, field: str) -> None:
    claims = gate.platform.claims()
    other = {"tenant": "other", "agent": "other-agent", "version": "2.0.0", "env": "prod"}[field]
    grant = gate.grants.issue(claims, tools=[READ], **{field: other})
    response = gate.check(claims=claims, grant=grant)
    assert response.status_code == 403
    assert error(response)["code"] == "grant_mismatch"


def test_missing_forged_and_expired_grants_are_refused(gate: Gate, tmp_path: Path) -> None:
    claims = gate.platform.claims()
    (tmp_path / "forger").mkdir()
    forged = Grants(tmp_path / "forger").issue(claims, tools=[READ])
    expired = gate.grants.issue(
        claims, tools=[READ], expires_at=datetime.now(UTC) - timedelta(seconds=1)
    )
    for grant, code in (
        (None, "missing_grant"),
        (forged, "invalid_grant"),
        (expired, "invalid_grant"),
    ):
        response = gate.check(claims=claims, grant=grant)
        assert response.status_code == 403 and error(response)["code"] == code


def test_tool_outside_the_grant_is_403_rule_1(gate: Gate) -> None:
    response = gate.check(WRITE)
    assert response.status_code == 403
    assert error(response) | {"run_id": None, "message": None} == {
        "code": "tool_not_allowed", "status": 403, "rule": 1, "run_id": None, "message": None
    }  # fmt: skip


def test_missing_scope_is_403(gate: Gate) -> None:
    claims = gate.platform.claims()
    grant = gate.grants.issue(claims, tools=[WRITE], scopes=["cards:read"])
    response = gate.check(WRITE, claims, grant)
    assert response.status_code == 403 and error(response)["code"] == "missing_scope"


def test_a_granted_write_still_needs_an_approval(gate: Gate) -> None:
    claims = gate.platform.claims()
    grant = gate.grants.issue(claims, tools=[WRITE])
    response = gate.check(WRITE, claims, grant)
    assert response.status_code == 403
    assert (error(response)["code"], error(response)["rule"]) == ("approval_required", 2)


def test_tool_without_a_definition_is_closed_even_if_granted(gate: Gate) -> None:
    claims = gate.platform.claims()
    for audience in (["card.delete_all"], ["*"]):
        grant = gate.grants.issue(claims, tools=audience)
        response = gate.check("card.delete_all", claims, grant)
        assert response.status_code == 403 and error(response)["code"] == "tool_closed"


@pytest.mark.parametrize(
    "forged",
    [
        {"manifest": {"agent": "statement-summary", "tools": [WRITE]}},
        {"scopes": ["cards:write"]},
        {"audience": [WRITE]},
        {"context": {"approval_ids": ["apr_1"]}},
    ],
)
def test_nothing_in_the_body_grants_permission(gate: Gate, forged: dict[str, Any]) -> None:
    """Prototype bug: a manifest sent with the request opened a write tool."""
    assert gate.check(WRITE, **forged).status_code != 200


def test_forged_arguments_grant_nothing(gate: Gate) -> None:
    response = gate.check(WRITE, arguments={"tools": [WRITE], "scopes": ["cards:write"]})
    assert response.status_code == 403


@pytest.mark.parametrize(
    "path", ["/v1/approvals", "/v1/agents/x/freeze", "/v1/tools/call", "/v1/model/complete"]
)
def test_nobody_can_approve_or_freeze_here(gate: Gate, path: str) -> None:
    """Prototype bug: anyone could approve or freeze without identity. There is no such door."""
    assert gate.client.post(path, json={"frozen": True}).status_code == 404


def test_finished_run_is_401_and_state_is_cached_for_5_seconds(gate: Gate) -> None:
    claims = gate.platform.claims()
    assert gate.check(claims=claims).status_code == 200
    assert gate.check(claims=claims).status_code == 200
    assert gate.platform.active_calls[claims["run_id"]] == 1
    gate.platform.finished.add(claims["run_id"])
    assert gate.check(claims=claims).status_code == 200  # still within the cache
    time.sleep(5.1)
    response = gate.check(claims=claims)
    assert response.status_code == 401 and error(response)["code"] == "run_finished"


def test_unknown_run_state_is_503(gate: Gate, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gate.platform, "down", True)
    response = gate.check()
    assert response.status_code == 503 and error(response)["code"] == "run_state_unknown"


def test_unreadable_keys_are_503(
    tmp_path: Path, platform: Platform, docket: Docket, grants: Grants, rules: str
) -> None:
    config = settings(tmp_path, platform, docket.url, grants, rules)
    config.platform_url = f"http://127.0.0.1:{free_port()}"
    with TestClient(create_app(config)) as client:
        response = Gate(client, platform, grants).check()
    assert response.status_code == 503 and error(response)["code"] == "keys_unavailable"


def test_frozen_agent_is_423_after_the_cache_expires(
    tmp_path: Path, platform: Platform, docket: Docket, grants: Grants, rules: str
) -> None:
    agent = "gate-frozen"
    cache = RevocationCache(base_url=docket.url, api_key=RUNTIME_KEY, ttl_seconds=0.3)
    config = settings(tmp_path, platform, docket.url, grants, rules)
    app = create_app(config, revocations=cache)
    with TestClient(app) as client:
        gate = Gate(client, platform, grants)
        claims = platform.claims(agent)
        assert gate.check(claims=claims).status_code == 200
        docket.freeze(agent)
        time.sleep(0.4)
        response = gate.check(claims=claims)
        assert response.status_code == 423
        assert error(response)["rule"] == 6
        # A frozen agent is told so even for a tool it never had.
        assert gate.check(WRITE, claims).status_code == 423


def test_one_tool_or_the_writes_are_closed_and_the_rest_goes_on(
    tmp_path: Path, platform: Platform, docket: Docket, grants: Grants, rules: str
) -> None:
    agent = "gate-scoped"
    cache = RevocationCache(base_url=docket.url, api_key=RUNTIME_KEY, ttl_seconds=0.3)
    config = settings(tmp_path, platform, docket.url, grants, rules)
    with TestClient(create_app(config, revocations=cache)) as client:
        gate = Gate(client, platform, grants)
        claims = platform.claims(agent)
        docket.freeze_scope(agent, "write")
        time.sleep(0.4)
        response = gate.check(claims=claims)
        assert response.status_code == 200, response.text
        response = gate.check(WRITE, claims)
        assert (response.status_code, error(response)["code"]) == (423, "writes_frozen")
        docket.freeze_scope(agent, "tool", READ)
        time.sleep(0.4)
        response = gate.check(claims=claims)
        assert (response.status_code, error(response)["code"]) == (423, "tool_frozen")


def test_freeze_state_never_read_is_503_for_every_call(
    tmp_path: Path, platform: Platform, grants: Grants, rules: str
) -> None:
    """A shared cache has no grace before its first read; concurrent first calls are all denied."""
    down = f"http://127.0.0.1:{free_port()}"
    config = settings(tmp_path, platform, down, grants, rules)
    with TestClient(create_app(config)) as client:
        gate = Gate(client, platform, grants)

        async def burst() -> list[int]:
            return await asyncio.gather(
                *[asyncio.to_thread(lambda: gate.check().status_code) for _ in range(8)]
            )

        assert asyncio.run(burst()) == [503] * 8


def test_every_decision_is_a_span_under_the_callers_trace(gate: Gate) -> None:
    trace_id = uuid.uuid4().hex
    claims = gate.platform.claims()
    for tool, grant_tools in ((READ, [READ]), (WRITE, [READ])):
        gate.client.post(
            "/check",
            json={"tool": tool},
            headers={
                "Authorization": f"Bearer {gate.platform.token(claims)}",
                "x-agent-grant": gate.grants.issue(claims, tools=grant_tools),
                "traceparent": f"00-{trace_id}-{'1' * 16}-01",
            },
        )
    gate.client.__exit__(None, None, None)  # flush
    spans = gate.spans.get_finished_spans()
    assert [s.attributes["platform.policy.decision"] for s in spans] == ["allow", "deny"]
    assert spans[1].attributes["platform.policy.rule"] == 1
    for span in spans:
        validate_span(dict(span.attributes))
        assert f"{span.context.trace_id:032x}" == trace_id
    gate.client.__enter__()


def test_p95_latency(gate: Gate) -> None:
    claims = gate.platform.claims()
    token, grant = gate.platform.token(claims), gate.grants.issue(claims, tools=[READ])
    times = []
    for _ in range(200):
        start = time.perf_counter()
        assert gate.check(claims=claims, grant=grant, token=token).status_code == 200
        times.append(time.perf_counter() - start)
    p95 = sorted(times)[189] * 1000
    print(f"\n/check p50={sorted(times)[99] * 1000:.1f}ms p95={p95:.1f}ms")
    assert p95 < 100


def test_git_door_needs_a_live_unfrozen_run_and_the_repository_scope(
    tmp_path: Path, platform: Platform, docket: Docket, grants: Grants, rules: str
) -> None:
    cache = RevocationCache(base_url=docket.url, api_key=RUNTIME_KEY, ttl_seconds=0.3)
    config = settings(tmp_path, platform, docket.url, grants, rules)
    with TestClient(create_app(config, revocations=cache)) as client:
        claims = platform.claims("git-frozen")
        docket.register("git-frozen")

        def ask(repo: str, scope: str = "acme/widgets") -> Any:
            grant = grants.issue(claims, tools=[READ], scopes=[f"repo:{scope}"])
            headers = {"Authorization": f"Bearer {platform.token(claims)}", "x-agent-grant": grant}
            return client.post("/check/git", json={"repo": repo}, headers=headers)

        assert ask("acme/widgets.git").status_code == 200
        assert ask("acme/widgets").status_code == 400
        # Exactly one ".git" suffix is cut: the name decided about is the one Git opens.
        assert ask("org/site.github.io.git", "org/site.github.io").status_code == 200
        assert ask("org/site.github.io.git", "org/sitehub.io").status_code == 403
        assert ask("o/a.gitb.git", "o/ab").status_code == 403
        response = ask("acme/other.git")
        assert response.status_code == 403 and error(response)["code"] == "missing_scope"
        assert ask("../etc.git").status_code == 400
        # A push cannot be told from a clone here, so a called agent gets neither.
        claims["chain"] = ["another-agent", "git-frozen"]
        response = ask("acme/widgets.git")
        assert response.status_code == 403 and error(response)["code"] == "child_read_only"
        claims["chain"] = ["git-frozen"]
        docket.freeze("git-frozen")
        time.sleep(0.4)
        response = ask("acme/widgets.git")
        assert response.status_code == 423 and error(response)["rule"] == 6


@pytest.mark.parametrize(("declared", "told"), [(None, "30"), (7, "7"), (300, "300")])
def test_allowed_call_names_the_time_the_catalog_gives_the_tool(
    tmp_path: Path, platform: Platform, docket: Docket, grants: Grants, rules: str,
    declared: int | None, told: str,
) -> None:  # fmt: skip
    directory = tmp_path / "tools"
    directory.mkdir()
    text = (TOOLS_DIR / f"{READ}.yaml").read_text()
    extra = f"timeout_seconds: {declared}\n" if declared else ""
    (directory / f"{READ}.yaml").write_text(extra + text)
    config = settings(tmp_path, platform, docket.url, grants, rules)
    with TestClient(create_app(config.model_copy(update={"tools_dir": directory}))) as client:
        response = Gate(client, platform, grants).check()
        assert response.status_code == 200, response.text
        assert response.headers["x-tool-timeout"] == told


def test_a_tool_cannot_ask_for_more_than_the_upper_bound(tmp_path: Path) -> None:
    text = (TOOLS_DIR / f"{READ}.yaml").read_text()
    (tmp_path / f"{READ}.yaml").write_text("timeout_seconds: 301\n" + text)
    with pytest.raises(ValueError):
        load_tools(tmp_path)


def test_calls_over_the_limit_are_429_per_run_and_tool(
    tmp_path: Path, platform: Platform, docket: Docket, grants: Grants, rules: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    now = [1000.0]
    monkeypatch.setattr("policy_service.limits.time.monotonic", lambda: now[0])
    config = settings(tmp_path, platform, docket.url, grants, rules)
    with TestClient(create_app(config.model_copy(update={"tool_calls_per_minute": 2}))) as client:
        gate = Gate(client, platform, grants)
        claims = platform.claims()
        assert [gate.check(claims=claims).status_code for _ in range(2)] == [200, 200]
        now[0] += 12.5
        limited = gate.check(claims=claims)
        assert limited.status_code == 429 and limited.headers["retry-after"] == "48"
        assert error(limited)["code"] == "rate_limited"
        assert error(limited)["run_id"] == claims["run_id"]
        assert "x-tool-timeout" not in limited.headers
        # Another tool and another run have their own count.
        assert gate.check("kb.search", claims=claims).status_code == 403
        assert gate.check().status_code == 200
        # Names without a definition share one count, so they cannot fill the memory.
        codes = [gate.check(f"made.up_{n}", claims=claims).status_code for n in range(3)]
        assert codes == [403, 403, 429]
        now[0] += 48
        assert gate.check(claims=claims).status_code == 200
