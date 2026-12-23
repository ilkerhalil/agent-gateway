"""The MCP server: four narrow tools, reachable only with the gateway's key."""

import asyncio
import hashlib
import logging
from collections.abc import Awaitable, Callable
from typing import Any

import mcp.types as types
from mcp.server.lowlevel import Server
from platform_contracts import args_digest
from starlette.applications import Starlette

from .config import Settings
from .github import GitHub
from .jira import Jira
from .mcp_http import mcp_app, tool_timeout
from .rest import Rest, ToolError


def _schema(required: list[str], **properties: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": required,
        "properties": properties,
    }


logger = logging.getLogger(__name__)

KEY = {"type": "string", "pattern": r"^[A-Z][A-Z0-9_]{0,30}-[0-9]{1,9}$"}
NAME = {"type": "string", "pattern": r"^(?!\.{1,2}$)[A-Za-z0-9_.-]{1,100}$"}
BRANCH = {"type": "string", "pattern": r"^[^\s:~^?*\[\\]{1,200}$"}
REPO = {"owner": NAME, "repo": NAME}

# Name, description and schema are what agent-catalog/tools holds: its schema_hash covers all three,
# so a change here closes the tool until it is approved there.
TOOLS = {
    "jira.get_issue": (
        "Bir Jira kaydını son yorumlarıyla getirir",
        _schema(["key"], key=KEY),
    ),
    "jira.add_comment": (
        "Bir Jira kaydına yorum ekler",
        _schema(["key", "body"], key=KEY, body={"type": "string", "minLength": 1}),
    ),
    "github.get_pr": (
        "Bir pull request'in özetini getirir",
        _schema(["owner", "repo", "number"], **REPO, number={"type": "integer", "minimum": 1}),
    ),
    "github.create_draft_pr": (
        "Var olan bir daldan taslak pull request açar",
        _schema(
            ["owner", "repo", "head", "base", "title"],
            **REPO,
            head=BRANCH,
            base=BRANCH,
            title={"type": "string", "minLength": 1, "maxLength": 256},
            body={"type": "string"},
        ),
    ),
}


WRITES = {"jira.add_comment", "github.create_draft_pr"}


def call_mark(run_id: str, tool: str, arguments: dict[str, Any]) -> str:
    """Names one write: the same run asking for the same thing is the same call."""
    return hashlib.sha256(f"{run_id}\n{args_digest(tool, arguments)}".encode()).hexdigest()[:32]


def create_app(settings: Settings) -> Starlette:
    wait = settings.timeout_seconds
    jira_rest = Rest("jira", settings.jira_url, settings.jira_token_file, wait, settings.jira_user)
    github_rest = Rest("github", settings.github_url, settings.github_token_file, wait)
    jira, github = Jira(jira_rest), GitHub(github_rest)
    calls: dict[str, Callable[..., Awaitable[dict[str, Any]]]] = {
        "jira.get_issue": jira.get_issue,
        "jira.add_comment": jira.add_comment,
        "github.get_pr": github.get_pr,
        "github.create_draft_pr": github.create_draft_pr,
    }
    server: Server = Server("tool-servers")

    @server.list_tools()  # type: ignore[no-untyped-call, untyped-decorator]
    async def list_tools() -> list[types.Tool]:
        return [types.Tool(name=n, description=d, inputSchema=s) for n, (d, s) in TOOLS.items()]

    # The library checks the arguments against inputSchema before this runs.
    @server.call_tool()  # type: ignore[untyped-decorator]
    async def call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name not in calls:
            raise ToolError("unknown tool")
        mark: list[str] = []
        request = server.request_context.request
        seconds = tool_timeout(request.headers if request else {})
        if name in WRITES:
            run_id = request.headers.get("x-run-id") if request else None
            if not run_id:
                raise ToolError("a write needs the x-run-id of the gateway")
            mark = [call_mark(run_id, name, arguments)]
        try:
            async with asyncio.timeout(seconds):
                return await calls[name](*mark, **arguments)
        except ToolError:
            raise
        except TimeoutError:
            message = f"{name} did not finish within {seconds:g}s"
            if name in WRITES:
                # Nothing here sends it again, and it must not be taken for not done.
                message += (
                    "; the write may have happened, its outcome is unknown: "
                    "do not report it as not done"
                )
            raise ToolError(message) from None
        except Exception:
            # The library hands the exception text to the agent; it may hold anything.
            logger.exception("%s failed", name)
            raise ToolError(f"{name} failed") from None

    return mcp_app(server, settings.key_file, (jira_rest.aclose, github_rest.aclose))
