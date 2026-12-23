"""POST /check, called by agentgateway (extAuthz) on every tools/call."""

import contextlib
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Annotated, Any

import httpx
from docket.revocation import RevocationCache
from fastapi import FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from opentelemetry.sdk.trace.export import SpanExporter
from pydantic import BaseModel, ConfigDict, Field

from .auth import RunTokens
from .catalog import load_tools
from .config import Settings
from .decide import Policy, grant_verifier
from .errors import Deny
from .guardrail import serve
from .limits import CallLimit
from .opa import Opa
from .runs import Runs
from .schemas import Schemas
from .trace import record_decision, tracer_provider

# For a tool whose definition names no timeout_seconds; the contract caps what it may name.
TOOL_TIMEOUT_SECONDS = 30


class CheckIn(BaseModel):
    """What is being asked for. Nothing here can grant anything, so nothing else is accepted."""

    model_config = ConfigDict(extra="forbid")

    tool: str = Field(min_length=1, max_length=200)
    arguments: dict[str, Any] | None = None


class GitIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # The path segments as they are: "<owner>/<repo>.git".
    repo: str = Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*[.]git$")


def create_app(
    settings: Settings, *, revocations: RevocationCache | None = None,
    span_exporter: SpanExporter | None = None,
) -> FastAPI:  # fmt: skip
    tools = load_tools(settings.tools_dir)
    client = httpx.AsyncClient(base_url=settings.platform_url.rstrip("/"), timeout=1.5)
    tokens = RunTokens(settings.platform_url.rstrip("/"))
    opa = Opa(settings.opa_url)
    schemas = Schemas(
        settings.tool_list_urls,
        settings.opa_url,
        settings.docket_url,
        settings.docket_api_key.get_secret_value(),
        settings.schema_interval,
        settings.schema_max_age,
    )
    policy = Policy(
        tools,
        Runs(client, settings.platform_token_file),
        opa,
        revocations
        or RevocationCache(
            base_url=settings.docket_url,
            api_key=settings.docket_api_key.get_secret_value(),
            # agentgateway gives up on /check after 2 seconds.
            timeout=1.5,
        ),
        grant_verifier(settings.grant_keys_dir),
        settings.token_exchange,
        schemas,
    )
    limit = CallLimit(settings.tool_calls_per_minute)
    provider = tracer_provider(span_exporter)
    tracer = provider.get_tracer("policy-service")

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        server = await serve(tools, settings.host, settings.guardrail_port)
        await schemas.start()
        try:
            yield
        finally:
            await server.stop(grace=1)
            await schemas.stop()
            await client.aclose()
            await opa.aclose()
            provider.shutdown()

    app = FastAPI(title="policy-service", lifespan=lifespan)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, __: RequestValidationError) -> JSONResponse:
        error = Deny(400, "invalid_request", "the request does not match the contract")
        return JSONResponse(error.body(None), status_code=400)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    async def decide(
        request: Request,
        authorization: str | None,
        tool: str,
        check: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> JSONResponse:
        run_id = None
        try:
            claims = await tokens.verify(authorization)
            run_id = claims["run_id"]
            await check(claims)
        except Deny as deny:
            if run_id is not None:
                record_decision(
                    tracer, request.headers, run_id=run_id, tool=tool,
                    decision="approval_required" if deny.code == "approval_required" else "deny",
                    rule=deny.rule,
                )  # fmt: skip
            return JSONResponse(deny.body(run_id), status_code=deny.status, headers=deny.headers)
        record_decision(
            tracer, request.headers, run_id=run_id, tool=tool, decision="allow", rule=None
        )
        return JSONResponse({"decision": "allow"})

    @app.post("/check")
    async def check(
        body: CheckIn,
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
        x_agent_grant: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        arguments = body.arguments or {}

        async def limited(claims: dict[str, Any]) -> None:
            # First, so a call over the limit spends no approval. Names without a definition
            # share one count: a box cannot grow the memory with them.
            wait = limit.take(claims["run_id"], body.tool if body.tool in tools else "")
            if wait:
                message = f"too many calls of this tool in a minute; retry after {wait}s"
                raise Deny(429, "rate_limited", message, headers={"retry-after": str(wait)})
            await policy.check(claims, x_agent_grant, body.tool, arguments)

        response = await decide(request, authorization, body.tool, limited)
        if response.status_code == 200:
            # The gateway copies it onto the call, over anything the box sent; the tool server
            # enforces it (README.md).
            seconds = tools[body.tool].timeout_seconds or TOOL_TIMEOUT_SECONDS
            response.headers["x-tool-timeout"] = str(seconds)
        return response

    @app.post("/check/git")
    async def check_git(
        body: GitIn,
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
        x_agent_grant: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        return await decide(
            request,
            authorization,
            "git",
            lambda claims: policy.check_git(claims, x_agent_grant, body.repo.removesuffix(".git")),
        )

    return app
