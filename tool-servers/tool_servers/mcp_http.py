"""An MCP server over HTTP at /mcp that only answers the holder of the gateway's key."""

import contextlib
import hmac
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping, Sequence
from pathlib import Path

from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

DEFAULT_SECONDS = 30.0
MAX_SECONDS = 300.0


def tool_timeout(headers: Mapping[str, str]) -> float:
    """The time this call may take: the gateway's x-tool-timeout, from the tool's definition."""
    try:
        seconds = float(headers.get("x-tool-timeout", ""))
    except ValueError:
        return DEFAULT_SECONDS
    return min(seconds, MAX_SECONDS) if seconds > 0 else DEFAULT_SECONDS


def mcp_app(
    server: Server, key_file: Path, closers: Sequence[Callable[[], Awaitable[None]]]
) -> Starlette:
    manager = StreamableHTTPSessionManager(server, stateless=True, json_response=True)

    class Endpoint:
        """A class, so that Starlette hands over the raw request."""

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            sent = dict(scope["headers"]).get(b"authorization", b"")
            key = key_file.read_text(encoding="utf-8").strip()
            # An empty key file must not let "Bearer " in.
            if not key or not hmac.compare_digest(sent, f"Bearer {key}".encode()):
                refused = JSONResponse({"error": "unauthorized"}, status_code=401)
                await refused(scope, receive, send)
                return
            await manager.handle_request(scope, receive, send)

    @contextlib.asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        async with manager.run():
            yield
        for close in closers:
            await close()

    return Starlette(routes=[Route("/mcp", Endpoint())], lifespan=lifespan)
