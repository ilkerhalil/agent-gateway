"""agent.peer_call: one agent asks another. A server of its own, `python -m tool_servers.peer`.

It holds two secrets and no other: the key agentgateway presents, and its service token at
platform-api. Who may call whom, the depth and the budget are platform-api's to decide.
"""

import asyncio
import json
import logging
import time
from pathlib import Path
from typing import Any

import httpx
import mcp.types as types
import uvicorn
from mcp.server.lowlevel import Server
from platform_contracts import TERMINAL, args_digest
from pydantic_settings import BaseSettings, SettingsConfigDict
from starlette.applications import Starlette

from .mcp_http import mcp_app, tool_timeout
from .rest import ToolError

TOOL = "agent.peer_call"
# Name, description and schema are what agent-catalog/tools holds.
DESCRIPTION = "Uzman bir agent'a soru sorar ve cevabını döndürür"
SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["agent", "input"],
    "properties": {"agent": {"type": "string"}, "input": {"type": "string", "minLength": 1}},
}
WAIT = 20  # the longest platform-api holds one request

logger = logging.getLogger(__name__)


class PeerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="PEER_")

    key_file: Path
    platform_url: str
    platform_token_file: Path  # OIDC token with role `service`, re-read on each request
    wait_seconds: float = 240  # the tool's own time (x-tool-timeout) cuts it shorter
    host: str = "0.0.0.0"
    port: int = 8422


class Peer:
    def __init__(self, settings: PeerSettings) -> None:
        self._settings = settings
        self.client = httpx.AsyncClient(
            base_url=settings.platform_url.rstrip("/"), timeout=WAIT + 10
        )

    async def call(self, run_id: str, agent: str, question: str, seconds: float) -> dict[str, Any]:
        """The same run asking the same thing again gets the same child, not a second one."""
        body = {
            "agent": agent,
            "input": question,
            "call_key": args_digest(TOOL, {"agent": agent, "input": question}),
        }
        # A second short of the tool's time, so the answer says to ask again.
        end = time.monotonic() + max(0.0, min(self._settings.wait_seconds, seconds - 1))
        while True:
            asked = time.monotonic()
            run = await self._ask(run_id, body, max(0, min(WAIT, int(end - asked))))
            status = run.get("status")
            if status == "completed":
                result = run.get("result")
                if not isinstance(result, str):
                    result = json.dumps(result, ensure_ascii=False)
                return {"agent": agent, "answer": result}
            if status in TERMINAL:
                raise ToolError(f"the other agent ended as {status}")
            if time.monotonic() >= end:
                raise ToolError("the other agent is still working; ask the same again later")
            # platform-api normally holds the request; do not spin when it does not.
            await asyncio.sleep(max(0.0, 1 - (time.monotonic() - asked)))

    async def _ask(self, run_id: str, body: dict[str, str], wait: int) -> dict[str, Any]:
        try:
            token = self._settings.platform_token_file.read_text(encoding="utf-8").strip()
            response = await self.client.post(
                f"/v1/runs/{run_id}/children",
                params={"wait": wait},
                json=body,
                headers={"Authorization": f"Bearer {token}"},
            )
            document = response.json()
            if response.is_success:
                return dict(document)
            # The code is platform-api's own word (chain_loop, ...); nothing else is passed on.
            code = str(document["error"]["code"])
        except (OSError, httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise ToolError("the other agent cannot be reached") from exc
        raise ToolError(f"the other agent was not called: {code}")


def create_app(settings: PeerSettings) -> Starlette:
    peer = Peer(settings)
    server: Server = Server("peer")

    @server.list_tools()  # type: ignore[no-untyped-call, untyped-decorator]
    async def list_tools() -> list[types.Tool]:
        return [types.Tool(name=TOOL, description=DESCRIPTION, inputSchema=SCHEMA)]

    # The library checks the arguments against inputSchema before this runs.
    @server.call_tool()  # type: ignore[untyped-decorator]
    async def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        request = server.request_context.request
        run_id = request.headers.get("x-run-id") if request else None
        if name != TOOL or not run_id:
            raise ToolError("unknown tool, or no x-run-id of the gateway")
        seconds = tool_timeout(request.headers if request else {})
        try:
            async with asyncio.timeout(seconds):
                return await peer.call(run_id, arguments["agent"], arguments["input"], seconds)
        except TimeoutError:
            raise ToolError(f"{TOOL} did not finish within {seconds:g}s") from None

    return mcp_app(server, settings.key_file, (peer.client.aclose,))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    settings = PeerSettings()
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port)
