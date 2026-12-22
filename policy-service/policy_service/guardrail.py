"""agentgateway mcpGuardrails (ExtMcp over gRPC): the response side of tools/call."""

import json
import logging

import grpc
from platform_contracts.models.tool import Tool

from . import ext_mcp_pb2 as pb
from . import ext_mcp_pb2_grpc as pb_grpc
from .respond import filter_result

log = logging.getLogger(__name__)


class Guardrail(pb_grpc.ExtMcpServicer):
    def __init__(self, tools: dict[str, Tool]) -> None:
        self.tools = tools

    async def CheckResponse(self, request: pb.McpResponse, context: object) -> pb.McpResponseResult:
        # `tool` is set by the gateway configuration from the request it parsed.
        field = request.metadata_context.fields.get("tool")
        tool = self.tools.get(field.string_value) if field else None
        if request.method != "tools/call" or tool is None:
            return _refuse("the response of an unknown tool is closed")
        try:
            filtered = filter_result(tool, json.loads(request.mcp_response))
        except Exception:  # noqa: BLE001 - never let an unfiltered result through
            log.exception("could not filter the response of %s", tool.name)
            return _refuse("the response could not be filtered")
        return pb.McpResponseResult(mutated=json.dumps(filtered, ensure_ascii=False).encode())


def _refuse(reason: str) -> pb.McpResponseResult:
    code = pb.AuthorizationError.PERMISSION_DENIED
    return pb.McpResponseResult(error=pb.AuthorizationError(code=code, reason=reason))


async def serve(tools: dict[str, Tool], host: str, port: int) -> grpc.aio.Server:
    server = grpc.aio.server()
    pb_grpc.add_ExtMcpServicer_to_server(Guardrail(tools), server)  # type: ignore[no-untyped-call]
    server.add_insecure_port(f"{host}:{port}")
    await server.start()
    return server
