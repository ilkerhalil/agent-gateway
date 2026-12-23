"""agent.peer_call over real MCP, against a fake platform-api."""

import asyncio
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from platform_contracts import validate
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from test_tool_servers import served

from tool_servers.peer import DESCRIPTION, SCHEMA, TOOL, PeerSettings, create_app

CATALOG = Path(__file__).parents[3] / "agent-catalog/tools/agent.peer_call.yaml"
KEY, TOKEN = "gateway-key", "service-token-51aa"


class Platform:
    """The one endpoint the tool calls; a call_key always means the same child."""

    def __init__(self) -> None:
        self.children: dict[str, dict[str, Any]] = {}
        self.calls: list[tuple[str, dict[str, Any], str]] = []
        self.ends: dict[str, Any] = {"status": "completed", "result": {"summary": "ok"}}
        self.asks_until_done = 1
        self.refuse: tuple[int, str] | None = None
        self.app = Starlette(
            routes=[Route("/v1/runs/{run}/children", self._child, methods=["POST"])]
        )

    async def _child(self, request: Request) -> JSONResponse:
        body = await request.json()
        sent = request.headers.get("authorization", "")
        self.calls.append((request.path_params["run"], body, sent))
        if self.refuse:
            status, code = self.refuse
            return JSONResponse({"error": {"code": code, "message": sent}}, status)
        child = self.children.setdefault(body["call_key"], {"asks": 0})
        child["asks"] += 1
        if child["asks"] < self.asks_until_done:
            return JSONResponse({"status": "running"}, 202)
        return JSONResponse(self.ends)


class Stack:
    def __init__(self, url: str, platform: Platform) -> None:
        self.url, self.platform = url, platform

    async def _session(
        self, key: str, run_id: str | None, use: Any, extra: dict[str, str] | None = None
    ) -> Any:
        headers = {"authorization": f"Bearer {key}"} | ({"x-run-id": run_id} if run_id else {})
        headers |= extra or {}
        async with (
            streamablehttp_client(self.url, headers=headers) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            return await use(session)

    def call(
        self,
        args: dict[str, Any],
        run_id: str | None = "run_1",
        key: str = KEY,
        headers: dict[str, str] | None = None,
    ) -> Any:
        return asyncio.run(self._session(key, run_id, lambda s: s.call_tool(TOOL, args), headers))

    def tools(self) -> list[Any]:
        return asyncio.run(self._session(KEY, None, lambda s: s.list_tools())).tools


ASK = {"agent": "claim-triage", "input": "Bu itiraz hangi gruba girer?"}


@pytest.fixture
def stack(tmp_path: Path) -> Iterator[Stack]:
    platform = Platform()
    (tmp_path / "key").write_text(KEY + "\n")
    (tmp_path / "token").write_text(TOKEN + "\n")
    with served(platform.app) as platform_url:
        settings = PeerSettings(
            key_file=tmp_path / "key",
            platform_url=platform_url,
            platform_token_file=tmp_path / "token",
            wait_seconds=2,
        )
        with served(create_app(settings)) as url:
            yield Stack(f"{url}/mcp", platform)


def refused(result: Any) -> str:
    assert result.isError
    text = str(result.content[0].text)
    assert TOKEN not in text
    return text


def test_the_listed_tool_is_the_one_in_the_catalog(stack: Stack) -> None:
    definition = yaml.safe_load(CATALOG.read_text("utf-8"))
    validate("tool", definition)
    assert definition["untrusted_output"] is True
    assert [(t.name, t.description, t.inputSchema) for t in stack.tools()] == [
        (TOOL, DESCRIPTION, SCHEMA)
    ]
    assert (definition["description"], definition["input_schema"]) == (DESCRIPTION, SCHEMA)


def test_the_answer_of_the_child_run_is_waited_for(stack: Stack) -> None:
    stack.platform.asks_until_done = 2
    result = stack.call(ASK)
    assert result.structuredContent == {"agent": "claim-triage", "answer": '{"summary": "ok"}'}
    (run, first, sent), (_, second, _) = stack.platform.calls
    assert (run, sent) == ("run_1", f"Bearer {TOKEN}")
    assert first == second and first["agent"] == "claim-triage" and first["input"] == ASK["input"]


def test_the_same_question_is_the_same_child(stack: Stack) -> None:
    for _ in range(2):
        assert not stack.call(ASK).isError
    assert len(stack.platform.children) == 1
    stack.call(ASK | {"input": "Başka bir soru"})
    assert len(stack.platform.children) == 2


def test_a_child_that_fails_or_does_not_end_is_an_error(stack: Stack) -> None:
    stack.platform.ends = {"status": "failed", "result": None}
    assert "failed" in refused(stack.call(ASK))
    stack.platform.asks_until_done = 100
    assert "still working" in refused(stack.call(ASK | {"input": "uzun"}))


def test_the_deadline_of_the_tool_ends_the_wait(stack: Stack) -> None:
    stack.platform.asks_until_done = 1000
    started = time.monotonic()
    # wait_seconds is 2; the tool's own time is shorter.
    text = refused(stack.call(ASK, headers={"x-tool-timeout": "1"}))
    assert "still working" in text or "did not finish" in text, text
    assert time.monotonic() - started < 1.8


def test_platform_api_refusals_are_passed_on_by_code_only(stack: Stack) -> None:
    for status, code in ((403, "chain_too_deep"), (403, "chain_loop"), (409, "run_not_active")):
        stack.platform.refuse = (status, code)
        assert code in refused(stack.call(ASK))


def test_no_call_without_the_gateways_key_and_run(stack: Stack) -> None:
    with pytest.raises(BaseException):  # noqa: B017 - the client wraps the 401
        stack.call(ASK, key="wrong")
    assert "x-run-id" in refused(stack.call(ASK, run_id=None))
    assert "agent" in refused(stack.call({"input": "soru"}))
    assert not stack.platform.calls
