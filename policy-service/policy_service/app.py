"""POST /check, called by agentgateway (extAuthz) on every tools/call."""

import contextlib
from collections.abc import AsyncIterator
from typing import Annotated, Any

import httpx
from docket.revocation import RevocationCache
from fastapi import FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from opentelemetry.sdk.trace.export import SpanExporter
from pydantic import BaseModel, ConfigDict, Field

from .auth import RunStates, RunTokens
from .catalog import load_tools
from .config import Settings
from .decide import Policy, grant_verifier
from .errors import Deny
from .guardrail import serve
from .trace import record_decision, tracer_provider


class CheckIn(BaseModel):
    """What is being asked for. Nothing here can grant anything, so nothing else is accepted."""

    model_config = ConfigDict(extra="forbid")

    tool: str = Field(min_length=1, max_length=200)
    arguments: dict[str, Any] | None = None


def create_app(
    settings: Settings, *, revocations: RevocationCache | None = None,
    span_exporter: SpanExporter | None = None,
) -> FastAPI:  # fmt: skip
    tools = load_tools(settings.tools_dir)
    client = httpx.AsyncClient(base_url=settings.platform_url.rstrip("/"), timeout=1.5)
    tokens = RunTokens(settings.platform_url.rstrip("/"))
    policy = Policy(
        tools,
        RunStates(client, settings.platform_token_file),
        revocations
        or RevocationCache(
            base_url=settings.docket_url,
            api_key=settings.docket_api_key.get_secret_value(),
            # agentgateway gives up on /check after 2 seconds.
            timeout=1.5,
        ),
        grant_verifier(settings.grant_keys_dir),
    )
    provider = tracer_provider(span_exporter)
    tracer = provider.get_tracer("policy-service")

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        server = await serve(tools, settings.host, settings.guardrail_port)
        try:
            yield
        finally:
            await server.stop(grace=1)
            await client.aclose()
            provider.shutdown()

    app = FastAPI(title="policy-service", lifespan=lifespan)

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, __: RequestValidationError) -> JSONResponse:
        error = Deny(400, "invalid_request", "the request does not match the contract")
        return JSONResponse(error.body(None), status_code=400)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/check")
    async def check(
        body: CheckIn,
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
        x_agent_grant: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        run_id = None
        try:
            claims = await tokens.verify(authorization)
            run_id = claims["run_id"]
            await policy.check(claims, x_agent_grant, body.tool)
        except Deny as deny:
            if run_id is not None:
                record_decision(
                    tracer, request.headers, run_id=run_id, tool=body.tool,
                    decision="deny", rule=deny.rule,
                )  # fmt: skip
            return JSONResponse(deny.body(run_id), status_code=deny.status)
        record_decision(
            tracer, request.headers, run_id=run_id, tool=body.tool, decision="allow", rule=None
        )
        return JSONResponse({"decision": "allow"})

    return app
