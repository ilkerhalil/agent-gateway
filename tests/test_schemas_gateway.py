"""The gateway's listing port: the tool servers' own schemas, with their keys, and no calls."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from catalog_kit.mock.server import create_app
from catalog_kit.tools import load_tools
from docket_runner.errors import McpError
from docket_runner.mcp import McpSession, McpTool
from docket_runner.mcp_http import HttpTransport

from gateway_stack import Recording, devtools_server
from support import AGENTGATEWAY_IMAGE, HOST, ROOT, TOOLS_DIR, Container, Platform, Served

CONFIG = Path(os.environ.get("GATEWAY_CONFIG", ROOT / "tools" / "agentgateway.yaml"))


@pytest.fixture(scope="module")
def listing(
    platform: Platform, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[tuple[str, Recording, Recording]]:
    directory = tmp_path_factory.mktemp("listing")
    directory.chmod(0o755)
    tools = Recording(create_app(load_tools(TOOLS_DIR)))
    devtools = Recording(devtools_server())
    served = [Served(tools), Served(devtools)]
    keys = {"tool.key": "key-of-tools", "devtools.key": "key-of-devtools"}
    for name in [*keys, "docket.key", "git.key"]:
        (directory / name).write_text(keys.get(name, "unused"))

    def at(url: str) -> str:
        return f"{HOST}:{url.rsplit(':', 1)[1]}"

    nowhere = f"{HOST}:9"
    env = {
        "PLATFORM_URL": "http://" + at(platform.url),  # type: ignore[attr-defined]
        "TOOLS_MCP_URL": f"http://{at(served[0].url)}/mcp",
        "DEVTOOLS_MCP_URL": f"http://{at(served[1].url)}/mcp",
        "PEER_MCP_URL": f"http://{nowhere}/mcp",
        "PEER_KEY_FILE": "/etc/gateway/devtools.key",
        "TOOLS_KEY_FILE": "/etc/gateway/tool.key",
        "DEVTOOLS_KEY_FILE": "/etc/gateway/devtools.key",
        "DOCKET_KEY_FILE": "/etc/gateway/docket.key",
        "GIT_KEY_FILE": "/etc/gateway/git.key",
        "TOOL_CALLS_PER_MINUTE": "60",
    } | dict.fromkeys(
        ["OTLP_HOST", "PLATFORM_HOST", "POLICY_HOST", "GUARDRAIL_HOST", "DOCKET_HOST",
         "PACKAGES_HOST", "CONTENT_HOST", "GIT_HOST"],
        nowhere,
    )  # fmt: skip
    args = ["--memory", "256m", "-v", f"{directory}:/etc/gateway:ro"]
    for name, value in env.items():
        args += ["-e", f"{name}={value}"]
    args += ["-v", f"{CONFIG}:/config.yaml:ro"]
    gateway = Container(AGENTGATEWAY_IMAGE, 8411, *args, command=("-f", "/config.yaml"))
    try:
        gateway.wait(gateway.url + "/tools", 40)
        # The first requests fail until the gateway has resolved its backends.
        end = time.monotonic() + 40
        for route in ("/tools", "/devtools"):
            while True:
                try:
                    listed(gateway.url + route)
                    break
                except McpError:
                    assert time.monotonic() < end, gateway.logs()[-2000:]
                    time.sleep(0.2)
        yield gateway.url, tools, devtools
    finally:
        gateway.remove()
        for server in served:
            server.stop()


def listed(url: str) -> dict[str, str]:
    session = McpSession(HttpTransport(url))
    session.initialize()
    return {tool.name: tool.schema_hash for tool in session.list_tools()}


def test_the_hashes_are_those_of_the_catalog(listing: tuple[str, Recording, Recording]) -> None:
    url, tools, devtools = listing

    hashes = listed(url + "/tools")

    assert hashes == {
        name: McpTool(name, t["description"], t["input_schema"]).schema_hash
        for name, t in load_tools(TOOLS_DIR).items()
    }
    assert list(listed(url + "/devtools")) == ["jira.get_issue"]
    assert {h.get("authorization") for h in tools.seen} == {"Bearer key-of-tools"}
    assert {h.get("authorization") for h in devtools.seen} == {"Bearer key-of-devtools"}


@pytest.mark.parametrize("method", ["tools/call", "resources/list", "prompts/list"])
def test_nothing_but_the_list_gets_through(
    listing: tuple[str, Recording, Recording], method: str
) -> None:
    url, _, _ = listing
    session = McpSession(HttpTransport(url + "/tools"))
    session.initialize()
    params = {"name": "card.get_statement", "arguments": {}} if method == "tools/call" else {}

    try:
        reply = session.transport.request(method, params)
    except Exception as exc:
        reply = {"refused": str(exc)}

    assert "only lists tools" in json.dumps(reply)
