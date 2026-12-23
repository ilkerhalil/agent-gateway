"""On behalf of a user: the shipped gateway config with the tool server's key swapped for RFC 8693.

The identity system and the tool server that knows the person's rights are test stand-ins.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from typing import Any
from urllib.parse import parse_qsl

import httpx
import jwt
import pytest
from catalog_kit.mock.server import create_app
from catalog_kit.tools import load_tools
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from gateway_stack import READ, TOOL_KEY, Recording, Stack, agentgateway
from support import HOST, ROOT, TOOLS_DIR, Served

KEY_AUTH = 'key: {value: {file: "${TOOLS_KEY_FILE}"}}'
# What a deployment with an identity system writes in place of the key; also in README.md.
EXCHANGE = """oauthTokenExchange:
                  host: ${STS_HOST}
                  path: /token
                  audiences: [card-tools]
                  clientAuth:
                    clientId: agent-gateway
                    clientSecret: test-only-client-secret
                    method: clientSecretBasic"""


class Identity:
    """Knows which person each run belongs to; the box never holds that person's token."""

    def __init__(self) -> None:
        self.people: dict[str, str] = {}  # run_id -> person
        self.forms: list[dict[str, str]] = []
        self.supported = True
        self.served = Served(Starlette(routes=[Route("/token", self._token, methods=["POST"])]))

    async def _token(self, request: Request) -> Response:
        form = dict(parse_qsl((await request.body()).decode()))
        self.forms.append(form)
        run = jwt.decode(form["subject_token"], options={"verify_signature": False})["run_id"]
        if not self.supported or run not in self.people:
            return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)
        return JSONResponse(
            {"access_token": f"person:{self.people[run]}:{form['audience']}",
             "token_type": "Bearer", "expires_in": 60,
             "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"}
        )  # fmt: skip


class Rights:
    """In front of the tool server: only a person with the right gets through."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        sent = dict(scope.get("headers") or []).get(b"authorization")
        checked = scope["type"] == "http" and scope["path"] == "/mcp"
        if checked and sent != b"Bearer person:allowed:card-tools":
            await Response(status_code=403)(scope, receive, send)
            return
        await self.app(scope, receive, send)


@pytest.fixture
def exchange(stack: Stack) -> Iterator[tuple[Identity, Recording, Recording, Any]]:
    identity = Identity()
    mock = create_app({n: t for n, t in load_tools(TOOLS_DIR).items() if n.startswith("card.")})
    allowed = Recording(mock)  # what got past the tool server's own check
    upstream = Recording(Rights(allowed))
    bank = Served(upstream)
    case = {"statement": {"period_debt": 1}}
    httpx.put(f"{bank.url}/admin/cases/c1", json=case).raise_for_status()
    shipped = (ROOT / "tools" / "agentgateway.yaml").read_text()
    assert KEY_AUTH in shipped  # first at the box's route; the listing port keeps its keys
    config = stack.directory / "exchange.yaml"
    config.write_text(shipped.replace(KEY_AUTH, EXCHANGE, 1))
    env = stack.env() | {
        "STS_HOST": f"{HOST}:{identity.served.port}",
        "TOOLS_MCP_URL": f"http://{HOST}:{bank.port}/mcp",
    }
    gateway = agentgateway(stack.directory, env, config)
    yield identity, upstream, allowed, gateway
    gateway.remove()
    bank.stop()
    identity.served.stop()


def test_the_tool_gets_the_persons_token_and_refuses_a_person_without_the_right(
    stack: Stack, exchange: tuple[Identity, Recording, Recording, Any]
) -> None:
    identity, upstream, allowed, gateway = exchange

    def call(person: str | None) -> tuple[Any, str]:
        claims = stack.platform.claims()
        if person:
            identity.people[claims["run_id"]] = person
        token = stack.platform.token(claims)
        return stack.call(READ, claims=claims, gateway=gateway, token=token), token

    identity.people["warm-up"] = "allowed"
    end = time.monotonic() + 40
    while True:
        response, token = call("allowed")
        if response.status_code == 200 and "period_debt" in response.text:
            break
        assert time.monotonic() < end, response.text + gateway.logs()[-1500:]
        time.sleep(0.2)
    assert identity.forms[-1]["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
    assert identity.forms[-1]["subject_token"] == token
    assert identity.forms[-1]["audience"] == "card-tools"
    assert upstream.seen[-1]["authorization"] == "Bearer person:allowed:card-tools"

    ran = len(allowed.seen)
    response, _ = call("stranger")
    assert "period_debt" not in response.text
    assert upstream.seen[-1]["authorization"] == "Bearer person:stranger:card-tools"
    assert len(allowed.seen) == ran

    identity.supported = False
    reached = len(upstream.seen)
    response, token = call("allowed")
    assert "period_debt" not in response.text
    # No fallback to a wider credential, and the run token goes no further than the gateway.
    sent = [h for h in upstream.seen if h[":path"] == "/mcp"]
    for headers in upstream.seen[reached:]:
        assert headers["authorization"].startswith("Bearer person:")
    for headers in sent:
        assert TOOL_KEY not in headers["authorization"] and token not in headers["authorization"]
