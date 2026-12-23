"""The tool gate as deployed: agentgateway container, policy-service, mock tool server."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import httpx
from catalog_kit.mock.server import create_app
from catalog_kit.tools import load_tools
from mcp.server.fastmcp import FastMCP
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from git_server import GIT_CREDENTIAL, GitServer
from support import (
    AGENTGATEWAY_IMAGE,
    HOST,
    ROOT,
    RUNTIME_KEY,
    SERVICE_TOKEN,
    TOOLS_DIR,
    Collector,
    Container,
    Docket,
    Grants,
    Platform,
    PolicyService,
    Served,
    free_port,
    policy_env,
)
from tool_servers.peer import PeerSettings
from tool_servers.peer import create_app as create_peer_app

READ = "card.get_statement"
TCKN, IBAN, CARD = "10000000146", "TR33 0006 1005 1978 6457 8413 26", "4111 1111 1111 1111"
TOOL_KEY = "test-only-tool-server-key"
DEVTOOLS_KEY = "test-only-devtools-server-key"
PEER_KEY = "test-only-peer-server-key"
CALLS_PER_MINUTE = 5
ALLOWED = {"period_debt": 12450, "minimum_payment": 100, "due_date": "2026-12-28",
           "currency": "TRY", "card_last4": "4821"}  # fmt: skip
EXTRA = {f"extra_{n}": f"private {n}" for n in range(15)} | {"card_no": CARD}


def agentgateway(
    directory: Path, env: dict[str, str], config: Path | None = None, list_port: int | None = None
) -> Container:
    directory.chmod(0o755)
    args = ["--memory", "256m", "-v", f"{directory}:/etc/gateway:ro"]
    for name, value in env.items():
        args += ["-e", f"{name}={value}"]
    args += ["-v", f"{config or ROOT / 'tools' / 'agentgateway.yaml'}:/config.yaml:ro"]
    if list_port:
        args += ["-p", f"127.0.0.1:{list_port}:8411"]
    container = Container(AGENTGATEWAY_IMAGE, 8410, *args, command=("-f", "/config.yaml"))
    try:
        container.wait(container.url + "/mcp", 40)
    except RuntimeError:
        container.remove()
        raise
    return container


class Recording:
    """Keeps the headers of everything an upstream receives."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self.seen: list[dict[str, str]] = []

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            self.seen.append(
                {k.decode(): v.decode("latin-1") for k, v in scope["headers"]}
                | {":path": scope["path"]}
            )
        await self.app(scope, receive, send)


def rpc_body(response: httpx.Response) -> dict[str, Any]:
    """The JSON-RPC message of an MCP response, sent as JSON or as one SSE event."""
    if response.headers.get("content-type", "").startswith("text/event-stream"):
        data = [line[5:] for line in response.text.splitlines() if line.startswith("data:")]
        return json.loads(data[-1])
    return response.json()


async def stored(request: Request) -> Response:
    return JSONResponse({"bytes": len(await request.body())})


def devtools_server() -> Starlette:
    """A second MCP server with one tool, standing where tool-servers stands."""
    server = FastMCP("devtools", stateless_http=True, host="0.0.0.0", json_response=True)

    @server.tool(name="jira.get_issue", structured_output=False)
    def get_issue(key: str) -> str:
        return json.dumps({"key": key, "summary": "from devtools", "secret_field": "private"})

    # What it lists is what the catalog holds, or the gate would take it for a changed tool.
    defined = load_tools(TOOLS_DIR)["jira.get_issue"]
    listed = server._tool_manager.get_tool("jira.get_issue")
    assert listed is not None
    listed.description, listed.parameters = defined["description"], defined["input_schema"]
    return server.streamable_http_app()


class Stack:
    def __init__(
        self, directory: Path, platform: Platform, docket: Docket, grants: Grants, opa_url: str
    ) -> None:
        self.directory, self.platform, self.docket, self.grants = (
            directory,
            platform,
            docket,
            grants,
        )
        # Jira and GitHub are the other server's: a name two servers offer would be dropped.
        tools = {
            name: tool
            for name, tool in load_tools(TOOLS_DIR).items()
            if not name.startswith(("jira.", "github.", "agent."))
        }
        # The mock drops undeclared fields itself; widen it so the gateway has something to remove.
        tools[READ] = tools[READ] | {"response_fields": [*ALLOWED, *EXTRA]}
        self.upstream = Recording(create_app(tools))
        self.mock = Served(self.upstream)
        httpx.put(
            f"{self.mock.url}/admin/cases/c1",
            json={
                "statement": ALLOWED | EXTRA,
                "kb": [{"text": f"TCKN {TCKN} IBAN {IBAN} kart {CARD}"}],
            },
        ).raise_for_status()

        async def package(_: Any) -> Response:
            return Response(b"archive")

        self.packages = Recording(Starlette(routes=[Route("/packages/{name}", package)]))
        self.package_store = Served(self.packages)
        self.content = Recording(
            Starlette(routes=[Route("/v1/runs/{path:path}", stored, methods=["GET", "PUT"])])
        )
        self.content_store = Served(self.content)
        self.devtools = Recording(devtools_server())
        self.devtools_served = Served(self.devtools)
        (directory / "platform.token").write_text(SERVICE_TOKEN)
        (directory / "peer.key").write_text(PEER_KEY)
        self.peer = Served(
            create_peer_app(
                PeerSettings(
                    key_file=directory / "peer.key",
                    platform_url=platform.url,  # type: ignore[attr-defined]
                    platform_token_file=directory / "platform.token",
                )
            )
        )
        self.git = GitServer(directory / "repos")
        self.collector = Collector()
        (directory / "git.key").write_text(GIT_CREDENTIAL)
        (directory / "devtools.key").write_text(DEVTOOLS_KEY)
        (directory / "tool.key").write_text(TOOL_KEY)
        (directory / "docket.key").write_text(RUNTIME_KEY)
        # policy-service lists the tools through the gateway, which starts after it.
        self.list_port = free_port()
        listing = f"http://127.0.0.1:{self.list_port}"
        self.policy = PolicyService(
            policy_env(directory, platform.url, docket.url, grants, opa_url)  # type: ignore[attr-defined]
            | {"POLICY_TOOL_CALLS_PER_MINUTE": str(CALLS_PER_MINUTE)}
            | {"POLICY_TOOL_LIST_URLS": json.dumps(
                [f"{listing}/{name}" for name in ("tools", "devtools", "peer")])}
            | {"OTEL_EXPORTER_OTLP_ENDPOINT": self.collector.served.url,
               "OTEL_BSP_SCHEDULE_DELAY": "200"}
        )  # fmt: skip
        self.gateway = agentgateway(directory, self.env(), list_port=self.list_port)
        self.warm_up(self.gateway)

    def warm_up(self, gateway: Container) -> None:
        """The first calls are denied until the gateway has resolved its backends."""
        end = time.monotonic() + 40
        while (response := self.call(READ, gateway=gateway)).status_code != 200:
            assert time.monotonic() < end, response.text + gateway.logs()[-2000:]
            time.sleep(0.2)

    def env(self) -> dict[str, str]:
        def at(url: str) -> str:
            return f"{HOST}:{url.rsplit(':', 1)[1]}"

        return {
            "OTLP_HOST": at(self.collector.served.url),
            "PLATFORM_URL": "http://" + at(self.platform.url),  # type: ignore[attr-defined]
            "PLATFORM_HOST": at(self.platform.url),  # type: ignore[attr-defined]
            "POLICY_HOST": at(self.policy.url),
            "GUARDRAIL_HOST": f"{HOST}:{self.policy.grpc_port}",
            "TOOLS_MCP_URL": f"http://{at(self.mock.url)}/mcp",
            "TOOLS_KEY_FILE": "/etc/gateway/tool.key",
            "DEVTOOLS_MCP_URL": f"http://{at(self.devtools_served.url)}/mcp",
            "DEVTOOLS_KEY_FILE": "/etc/gateway/devtools.key",
            "PEER_MCP_URL": f"http://{at(self.peer.url)}/mcp",
            "PEER_KEY_FILE": "/etc/gateway/peer.key",
            "CONTENT_HOST": at(self.content_store.url),
            "GIT_HOST": at(self.git.url),
            "GIT_KEY_FILE": "/etc/gateway/git.key",
            "DOCKET_HOST": at(self.docket.url),
            "DOCKET_KEY_FILE": "/etc/gateway/docket.key",
            "PACKAGES_HOST": at(self.package_store.url),
        }

    def start_gateway(self, **over: str) -> Container:
        return agentgateway(self.directory, self.env() | over)

    def headers(
        self,
        claims: dict[str, Any],
        tools: list[str] | None = None,
        *,
        token: str | None = "",
        grant: str | None = "",
        **extra: str,
    ) -> dict[str, str]:
        headers = {"accept": "application/json, text/event-stream"} | extra
        if token is not None:
            headers["authorization"] = f"Bearer {token or self.platform.token(claims)}"
        if grant is not None:
            headers["x-agent-grant"] = grant or self.grants.issue(claims, tools=tools or [READ])
        return headers

    def call(
        self,
        tool: str,
        arguments: dict[str, Any] | None = None,
        *,
        claims: dict[str, Any] | None = None,
        gateway: Container | None = None,
        **headers: Any,
    ) -> httpx.Response:
        claims = claims or self.platform.claims()
        return httpx.post(
            f"{(gateway or self.gateway).url}/mcp",
            headers=self.headers(claims, **headers),
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": {"name": tool, "arguments": arguments or {}}},
            timeout=20,
        )  # fmt: skip

    def received(self) -> list[str]:
        """Tools the tool server was actually asked to run."""
        calls = httpx.get(f"{self.mock.url}/admin/cases/c1").json()["calls"]
        return [c["tool"] for c in calls]

    def stop(self) -> None:
        self.gateway.remove()
        self.policy.stop()
        for served in (
            self.mock,
            self.devtools_served,
            self.peer,
            self.git,
            self.content_store,
            self.package_store,
            self.collector.served,
        ):
            served.stop()
