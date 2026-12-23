"""The model gate: the real LiteLLM image with an OpenAI-compatible fake model, no paid call."""

from __future__ import annotations

import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from support import (
    ADMIN_DB,
    HOST,
    ROOT,
    RUNTIME_KEY,
    TENANT,
    Collector,
    Container,
    Docket,
    Served,
    create_database,
)

MODEL = "kurum-ici-llm@2026-09"
CLOUD = "cloud-model@2026-01"
MASTER = "sk-test-only-master"
PROMPT = "synthetic prompt that must not be traced"
ANSWER = "synthetic answer that must not be traced"


class FakeModel:
    def __init__(self) -> None:
        self.calls = 0
        self.down = False
        self.served = Served(
            Starlette(routes=[Route("/v1/chat/completions", self._complete, methods=["POST"])])
        )

    async def _complete(self, request: Request) -> Response:
        if self.down:
            return Response("model is off", status_code=503)
        self.calls += 1
        body = await request.json()
        return JSONResponse({
            "id": "chatcmpl-" + uuid.uuid4().hex, "object": "chat.completion",
            "created": int(time.time()), "model": body["model"],
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": ANSWER}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
        })  # fmt: skip


class Switch:
    """A docket that can be unplugged: forwards /v1/revocations to the real registry."""

    def __init__(self, docket: Docket) -> None:
        self.up = False
        self.docket = docket
        self.served = Served(Starlette(routes=[Route("/v1/revocations", self._forward)]))

    async def _forward(self, request: Request) -> Response:
        if not self.up:
            return Response(status_code=502)
        real = httpx.get(
            self.docket.url + "/v1/revocations",
            params=request.query_params,
            headers={"authorization": request.headers["authorization"]},
        )
        return Response(real.content, real.status_code, media_type="application/json")


class Llm:
    def __init__(self, directory: Path, docket: Docket) -> None:
        self.docket = docket
        self.model, self.cloud, self.collector = FakeModel(), FakeModel(), Collector()
        self.switch = Switch(docket)
        sdk = f"sdk={ROOT.parent / 'agent-registry-sdk'}"
        subprocess.run(
            ["docker", "build", "-q", "--build-context", sdk,
             "-t", "agent-gateway-llm:test", str(ROOT / "llm")],
            check=True, capture_output=True,
        )  # fmt: skip
        # The shipped config plus a cloud model, to show that nothing ever falls back to it.
        config = yaml.safe_load((ROOT / "llm" / "config.yaml").read_text())
        config["model_list"].append({
            "model_name": CLOUD,
            "litellm_params": {"model": "openai/cloud", "api_key": "test-only",
                               "api_base": self._inside(self.cloud.served) + "/v1"},
        })  # fmt: skip
        directory.chmod(0o755)
        (directory / "config.yaml").write_text(yaml.safe_dump(config))
        create_database("agent_gateway_litellm")
        database = ADMIN_DB.rsplit("/", 1)[0].replace("127.0.0.1", HOST) + "/agent_gateway_litellm"
        env = {
            "LITELLM_MASTER_KEY": MASTER,
            "LITELLM_SALT_KEY": "sk-test-only-salt",
            "DATABASE_URL": database,
            "VLLM_API_BASE": self._inside(self.model.served) + "/v1",
            "VLLM_API_KEY": "test-only",
            "VLLM_MODEL": "hosted_vllm/kurum-ici-llm-2026-09",
            "DOCKET_URL": self._inside(self.switch.served),
            "DOCKET_API_KEY": RUNTIME_KEY,
            "OTEL_EXPORTER_OTLP_ENDPOINT": self._inside(self.collector.served),
            "OTEL_BSP_SCHEDULE_DELAY": "200",
        }
        args = ["--memory", "1g", "-v", f"{directory}/config.yaml:/app/llm/config.yaml:ro"]
        for name, value in env.items():
            args += ["-e", f"{name}={value}"]
        self.container = Container("agent-gateway-llm:test", 4000, *args)
        self.url = self.container.url
        try:
            self.container.wait(self.url + "/health/liveliness", 110)
        except RuntimeError:
            self.stop()
            raise
        self.admin = httpx.Client(
            base_url=self.url, headers={"Authorization": f"Bearer {MASTER}"}, timeout=30
        )

    @staticmethod
    def _inside(served: Served) -> str:
        return f"http://{HOST}:{served.port}"

    def key(self, agent: str = "statement-summary", **over: Any) -> str:
        """The request the runtime-controller makes for one run."""
        body = {
            "models": [MODEL],
            "max_budget": 1.0,
            "duration": "15m",
            "allowed_routes": ["/chat/completions", "/v1/chat/completions"],
            "metadata": {"tenant": TENANT, "agent": agent, "version": "1.0.0",
                         "run_id": "run_" + uuid.uuid4().hex},
        } | over  # fmt: skip
        response = self.admin.post("/key/generate", json=body)
        assert response.status_code == 200, response.text
        return str(response.json()["key"])

    def chat(self, key: str, model: str = MODEL, headers: dict[str, str] | None = None,
             **body: Any) -> httpx.Response:  # fmt: skip
        return httpx.post(
            f"{self.url}/v1/chat/completions",
            headers={"Authorization": f"Bearer {key}"} | (headers or {}),
            json={"model": model, "messages": [{"role": "user", "content": PROMPT}]} | body,
            timeout=30,
        )

    def stop(self) -> None:
        self.container.remove()
        for served in (self.model.served, self.cloud.served, self.collector.served,
                       self.switch.served):  # fmt: skip
            served.stop()


@pytest.fixture(scope="module")
def llm(tmp_path_factory: pytest.TempPathFactory, docket: Docket) -> Iterator[Llm]:
    result = Llm(tmp_path_factory.mktemp("llm"), docket)
    yield result
    result.stop()


def test_503_until_the_freeze_list_was_read_once(llm: Llm) -> None:
    """First in the file on purpose: the cache has never been read."""
    key = llm.key()
    before = llm.model.calls
    response = llm.chat(key)
    assert response.status_code == 503, response.text
    assert llm.model.calls == before
    llm.switch.up = True
    end = time.monotonic() + 10
    while llm.chat(key).status_code != 200:
        assert time.monotonic() < end
        time.sleep(0.5)


def test_a_run_that_used_up_its_budget_is_refused(llm: Llm) -> None:
    key = llm.key(max_budget=0.0001)  # one call costs 0.0002
    assert llm.chat(key).status_code == 200
    end = time.monotonic() + 20
    while (response := llm.chat(key)).status_code == 200:
        assert time.monotonic() < end
        time.sleep(0.2)
    assert "budget" in response.text.lower(), response.text
    calls = llm.model.calls
    assert llm.chat(key).status_code == response.status_code
    assert llm.model.calls == calls


def test_concurrent_calls_cannot_run_far_past_the_budget(llm: Llm) -> None:
    key = llm.key(max_budget=0.001)  # five calls
    with ThreadPoolExecutor(20) as pool:
        statuses = list(pool.map(lambda _: llm.chat(key).status_code, range(40)))
    print(f"\n{statuses.count(200)} of 40 concurrent calls passed a budget of 5 calls")
    assert 1 <= statuses.count(200) <= 5


def test_team_budget_warns_at_80_and_refuses_at_120_percent(llm: Llm, tmp_path: Path) -> None:
    teams = tmp_path / "teams.yaml"
    teams.write_text("teams:\n  claims-team:\n    monthly_budget_usd: 0.0001\n")
    sys.path.insert(0, str(ROOT / "llm"))
    from sync_teams import sync

    sync(llm.admin, teams)
    sync(llm.admin, teams)  # idempotent
    info = llm.admin.get("/team/info", params={"team_id": "claims-team"}).json()["team_info"]
    assert info["max_budget"] == pytest.approx(0.00012)
    assert info["soft_budget"] == pytest.approx(0.00008)
    assert info["budget_duration"] == "1mo"
    key = llm.key(team_id="claims-team")
    assert llm.chat(key).status_code == 200
    end = time.monotonic() + 20
    while (response := llm.chat(key)).status_code == 200:
        assert time.monotonic() < end
        time.sleep(0.2)
    assert "budget" in response.text.lower(), response.text


def test_key_expiry_delete_and_model_allow_list(llm: Llm) -> None:
    short = llm.key(duration="3s")
    assert llm.chat(short).status_code == 200
    time.sleep(4)
    assert llm.chat(short).status_code == 401

    key = llm.key()
    cloud_calls = llm.cloud.calls
    assert llm.chat(key, CLOUD).status_code in (401, 403)
    assert llm.cloud.calls == cloud_calls
    llm.admin.post("/key/delete", json={"keys": [key]}).raise_for_status()
    assert llm.chat(key).status_code == 401


def test_a_run_key_cannot_manage_keys(llm: Llm) -> None:
    key = llm.key()
    for path, body in (
        ("/key/generate", {"models": [CLOUD]}),
        ("/key/update", {"key": key, "max_budget": 1000, "models": [MODEL, CLOUD]}),
        ("/team/new", {"team_id": "mine"}),
    ):
        response = httpx.post(
            llm.url + path, json=body, headers={"Authorization": f"Bearer {key}"}, timeout=30
        )
        assert response.status_code in (401, 403), (path, response.text)


def test_no_fallback_to_the_cloud_when_the_model_is_off(llm: Llm) -> None:
    key = llm.key(models=[MODEL, CLOUD])
    llm.model.down = True
    try:
        cloud_calls = llm.cloud.calls
        for body in ({}, {"fallbacks": [CLOUD]}):
            response = llm.chat(key, **body)
            assert response.status_code >= 500, response.text
        assert llm.cloud.calls == cloud_calls
    finally:
        llm.model.down = False


def test_keys_without_an_agent_cannot_call_models(llm: Llm) -> None:
    for key in (MASTER, llm.key(metadata={})):
        assert llm.chat(key).status_code == 403


def test_the_first_call_after_a_freeze_is_refused(llm: Llm) -> None:
    agent = "llm-" + uuid.uuid4().hex[:8]
    llm.docket.register(agent)
    key = llm.key(agent)
    assert llm.chat(key).status_code == 200
    llm.docket.freeze(agent)
    started = time.monotonic()
    while (response := llm.chat(key)).status_code == 200:
        assert time.monotonic() - started < 10
        time.sleep(0.25)
    print(f"\nfreeze took effect on the model gate after {time.monotonic() - started:.1f}s")
    assert response.status_code == 423, response.text
    # The request cannot say that it is another agent.
    calls = llm.model.calls
    forged = llm.chat(key, metadata={"agent": "statement-summary", "tenant": TENANT})
    assert forged.status_code == 423, forged.text
    assert llm.model.calls == calls


def test_only_the_frozen_model_is_closed(llm: Llm) -> None:
    agent = "llm-" + uuid.uuid4().hex[:8]
    llm.docket.register(agent)
    key = llm.key(agent)
    llm.docket.freeze_scope(agent, "model", "another-model")
    llm.docket.freeze_scope(agent, "write")
    time.sleep(5)  # the gate has read both by now
    assert llm.chat(key).status_code == 200
    llm.docket.freeze_scope(agent, "model", MODEL)
    started = time.monotonic()
    while (response := llm.chat(key)).status_code == 200:
        assert time.monotonic() - started < 10
        time.sleep(0.25)
    assert response.status_code == 423 and "model is frozen" in response.text


def test_model_call_is_under_the_callers_trace_without_content(llm: Llm) -> None:
    key = llm.key()
    end = time.monotonic() + 60
    spans: list[Any] = []
    # A batch exported before the collector is reachable is dropped, so a new call is made then.
    while not spans:
        assert time.monotonic() < end, sorted({s.name for s in llm.collector.spans})
        trace_id = uuid.uuid4().hex
        response = llm.chat(key, headers={"traceparent": f"00-{trace_id}-{'1' * 16}-01"})
        assert response.status_code == 200
        wait = time.monotonic() + 10
        while not spans and time.monotonic() < wait:
            time.sleep(0.5)
            spans = [s for s in llm.collector.of_trace(trace_id) if s.name.startswith("chat ")]
    exported = b"".join(llm.collector.raw)
    assert PROMPT.encode() not in exported and ANSWER.encode() not in exported
