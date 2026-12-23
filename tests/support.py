"""Real pieces for the tests: docket, the mock tool server, PostgreSQL, policy-service.

Only platform-api is stood in for (JWKS, run state, one event endpoint).
"""

from __future__ import annotations

import functools
import json
import os
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import jwt
import psycopg
import uvicorn
from catalog_kit.mock.server import create_app
from catalog_kit.tools import load_tools
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from docket.grants import issue_grant
from docket.signers import Ed25519Signer
from docket_runner.mcp import McpTool
from jwt.algorithms import ECAlgorithm
from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest
from platform_contracts import args_digest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = ROOT.parent / "agent-catalog" / "tools"
ADMIN_DB = os.environ.get("TEST_DATABASE_URL", "postgresql://postgres:dev@127.0.0.1:55432/postgres")
TENANT = "kartlar"
SERVICE_TOKEN = "test-only-service-token"
PUBLISHER_KEY = "test-only-docket-publisher"
RUNTIME_KEY = "test-only-docket-runtime"
SCOPES = ["cards:read", "cards:write", "kb:read", "web:read", "jira:read"]


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("0.0.0.0", 0))
        return int(sock.getsockname()[1])


def wait_http(url: str, seconds: float = 40) -> None:
    end = time.monotonic() + seconds
    while True:
        try:
            httpx.get(url, timeout=1)
            return
        except httpx.TransportError:
            if time.monotonic() > end:
                raise
            time.sleep(0.05)


class Served:
    """An ASGI app on its own thread. Containers reach it, so it listens on every interface."""

    def __init__(self, app: Any, port: int | None = None) -> None:
        self.port = port or free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.server = uvicorn.Server(
            uvicorn.Config(app, host="0.0.0.0", port=self.port, log_level="critical")
        )
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        while not self.server.started:
            if not self.thread.is_alive():
                raise RuntimeError("server did not start")
            time.sleep(0.02)

    def stop(self) -> None:
        self.server.should_exit = True
        self.server.force_exit = True
        self.thread.join(timeout=10)


class Platform:
    def __init__(self) -> None:
        self.keys: list[tuple[str, ec.EllipticCurvePrivateKey]] = []
        self.rotate()
        self.finished: set[str] = set()
        self.active_calls: dict[str, int] = {}
        self.events: list[dict[str, str]] = []
        self.tainted: set[str] = set()
        self.approvals: list[dict[str, Any]] = []
        self.ceilings: dict[str, list[str]] = {}
        self.children: list[tuple[str, dict[str, Any]]] = []
        self.spent: list[str] = []  # every approvals:use, granted or not
        self.broken: set[str] = set()  # "taint", "use", "ceiling": those endpoints answer 500
        self.box_calls: list[tuple[str, str]] = []
        self.down = False
        self.app = Starlette(
            routes=[
                Route("/.well-known/jwks.json", self._jwks),
                Route("/v1/runs/{run_id}/active", self._active),
                Route("/v1/runs/{run_id}/events", self._events, methods=["POST"]),
                Route("/v1/runs/{run_id}:taint", self._taint, methods=["POST"]),
                Route("/v1/runs/{run_id}:ceiling", self._ceiling, methods=["POST"]),
                Route("/v1/runs/{run_id}/children", self._child, methods=["POST"]),
                Route("/v1/runs/{run_id}/approvals:use", self._use, methods=["POST"]),
                Route("/v1/runs/{run_id}:suspend", self._box, methods=["POST"]),
                Route("/v1/runs/{run_id}/checkpoints", self._box),
                Route(
                    "/v1/runs/{run_id}/checkpoints/{rest:path}", self._box, methods=["GET", "PUT"]
                ),
            ]
        )

    def rotate(self) -> None:
        self.keys.insert(0, (uuid.uuid4().hex, ec.generate_private_key(ec.SECP256R1())))

    async def _jwks(self, request: Request) -> Response:
        keys = [
            json.loads(ECAlgorithm.to_jwk(key.public_key())) | {"kid": kid, "alg": "ES256"}
            for kid, key in self.keys
        ]
        return JSONResponse({"keys": keys})

    async def _active(self, request: Request) -> Response:
        if self.down:
            return Response(status_code=500)
        if request.headers.get("authorization") != f"Bearer {SERVICE_TOKEN}":
            return Response(status_code=401)
        run_id = request.path_params["run_id"]
        self.active_calls[run_id] = self.active_calls.get(run_id, 0) + 1
        return JSONResponse(
            {"active": run_id not in self.finished, "tainted": run_id in self.tainted}
        )

    def _service(self, request: Request) -> bool:
        return request.headers.get("authorization") == f"Bearer {SERVICE_TOKEN}"

    async def _taint(self, request: Request) -> Response:
        if not self._service(request):
            return Response(status_code=401)
        if "taint" in self.broken:
            return Response(status_code=500)
        self.tainted.add(request.path_params["run_id"])
        return Response(status_code=204)

    async def _ceiling(self, request: Request) -> Response:
        if not self._service(request):
            return Response(status_code=401)
        if "ceiling" in self.broken:
            return Response(status_code=500)
        self.ceilings[request.path_params["run_id"]] = (await request.json())["scopes"]
        return Response(status_code=204)

    async def _child(self, request: Request) -> Response:
        """The called agent answers at once."""
        if not self._service(request):
            return Response(status_code=401)
        self.children.append((request.path_params["run_id"], await request.json()))
        return JSONResponse({"status": "completed", "result": "cevap"})

    def approve(
        self, run_id: str, tool: str, arguments: dict[str, Any], *, seconds: float = 60
    ) -> str:
        """An approval a person gave, as platform-api stores it."""
        approval_id = "apr_" + uuid.uuid4().hex
        self.approvals.append(
            {"approval_id": approval_id, "run_id": run_id, "tool": tool,
             "args_digest": args_digest(tool, arguments), "status": "approved",
             "expires": time.time() + seconds}
        )  # fmt: skip
        return approval_id

    async def _use(self, request: Request) -> Response:
        if not self._service(request):
            return Response(status_code=401)
        if "use" in self.broken:
            return Response(status_code=500)
        run_id, body = request.path_params["run_id"], await request.json()
        self.spent.append(run_id)
        # No await between the look and the mark: of two calls one loses.
        for approval in self.approvals:
            if (
                approval["run_id"] == run_id
                and approval["tool"] == body["tool"]
                and approval["args_digest"] == body["args_digest"]
                and approval["status"] == "approved"
                and approval["expires"] > time.time()
            ):
                approval["status"] = "used"
                return JSONResponse({"approval_id": approval["approval_id"]})
        return JSONResponse({"error": {"code": "no_approval"}}, status_code=409)

    async def _box(self, request: Request) -> Response:
        self.box_calls.append((request.method, request.url.path))
        return JSONResponse({"bytes": len(await request.body())})

    async def _events(self, request: Request) -> Response:
        self.events.append(dict(request.headers))
        return JSONResponse({"last_seq": 1})

    def claims(self, agent: str = "statement-summary", **over: Any) -> dict[str, Any]:
        now = int(time.time())
        return {
            "iss": "platform-api",
            "aud": ["agent-gateway", "platform-api"],
            "sub": "sub_test",
            "subject_type": "customer",
            "tenant": TENANT,
            "agent": agent,
            "version": "1.0.0",
            "env": "pilot",
            "run_id": "run_" + uuid.uuid4().hex,
            "chain": [agent],
            "pilot_group": None,
            "iat": now,
            "exp": now + 600,
            "jti": uuid.uuid4().hex,
        } | over

    def token(self, claims: dict[str, Any], *, key: Any = None, kid: str | None = None) -> str:
        return jwt.encode(
            claims,
            key or self.keys[0][1],
            algorithm="ES256",
            headers={"kid": kid or self.keys[0][0]},
        )


class Grants:
    """Signs grants the way docket does, with its own Ed25519 key."""

    def __init__(self, directory: Path) -> None:
        private = ed25519.Ed25519PrivateKey.generate()
        pem = private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        (directory / "grant.pem").write_bytes(pem)
        self.keys_dir = directory / "grant-keys"
        self.keys_dir.mkdir()
        (self.keys_dir / "default.pub").write_bytes(
            private.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )
        self.signer = Ed25519Signer(private_key_path=directory / "grant.pem")

    def issue(self, claims: dict[str, Any], *, tools: list[str], **over: Any) -> str:
        fields: dict[str, Any] = {
            "agent": claims["agent"],
            "tenant": claims["tenant"],
            "version": claims["version"],
            "env": claims["env"],
            "scopes": SCOPES,
            "audience": tools,
            "expires_at": datetime.now(UTC) + timedelta(minutes=5),
        } | over
        return str(issue_grant(signer=self.signer, **fields)["token"])


def create_database(name: str) -> str:
    with psycopg.connect(ADMIN_DB, autocommit=True) as db:
        db.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        db.execute(f'CREATE DATABASE "{name}"')
    return ADMIN_DB.rsplit("/", 1)[0] + "/" + name


def approval(tool: str) -> dict[str, str]:
    """The schema a security officer approves: that of the catalog's definition, if any."""
    defined = load_tools(TOOLS_DIR).get(tool)
    if defined is None:
        return {}
    schema_hash = McpTool(tool, defined["description"], defined["input_schema"]).schema_hash
    return {"schema_hash": schema_hash}


@functools.cache
def tool_list_url() -> str:
    """Stands for the gateway's listing port where a test runs without a gateway."""
    return Served(create_app(load_tools(TOOLS_DIR))).url + "/mcp"


class Docket:
    """The real registry, on PostgreSQL."""

    def __init__(self, directory: Path) -> None:
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        keys = {
            PUBLISHER_KEY: {
                "actor": "security",
                "roles": ["publisher", "security"],
                "tenants": [TENANT],
            },
            RUNTIME_KEY: {"actor": "gateway", "roles": ["runtime"], "tenants": [TENANT]},
        }
        env = os.environ | {
            "DATABASE_URL": create_database("agent_gateway_f2"),
            "REGISTRY_ENV_FILE": "",
            "REGISTRY_API_KEYS": json.dumps(keys),
            "REGISTRY_SIGNING_KEY": "test-only-manifest-signing-key-012345",
        }
        subprocess.run(
            [sys.executable, "-m", "agent_registry.cli", "init-db"],
            env=env, check=True, capture_output=True, cwd=directory,
        )  # fmt: skip
        self.process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "agent_registry.api:app",
             "--host", "0.0.0.0", "--port", str(self.port)],
            env=env, cwd=directory, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )  # fmt: skip
        wait_http(self.url + "/healthz")
        self.client = httpx.Client(
            base_url=self.url, headers={"Authorization": f"Bearer {PUBLISHER_KEY}"}
        )

    def publish(self, agent: str, tools: list[str], *, env: str = "pilot", **manifest: Any) -> None:
        """Registered, validated and promoted: what the bundle is built from."""
        self.catalogue("teams/cards", on_call="cards", allowed_scopes=SCOPES)
        model = {"provider": "test", "version": "2026-09", "released_at": "2026-09-01"}
        self.catalogue("models/kurum-ici-llm@2026-09", **model)
        for tool in tools:
            # A later write without kind or production keeps the earlier one.
            self.catalogue(f"tools/{tool}", owner="cards", required_scopes=[], **approval(tool))
        self.register(agent, manifest.pop("criticality", "standard"))
        base = f"/v1/agents/{TENANT}/{agent}"
        body = {
            "agent": agent, "version": "1.0.0", "owner": "cards", "tenant": TENANT,
            "purpose": "a test agent", "tools": tools, "data_scopes": SCOPES,
            "model_policy": {"primary": "kurum-ici-llm@2026-09", "budget_usd_per_task": 1,
                             "max_latency_p95_ms": 5000},
            "evals": {"suite": "test", "min_success_rate": 0.5, "must_pass": []},
            "sla": {"availability": 99.5, "fallback": "a person"},
        } | manifest  # fmt: skip
        made = self.client.post(f"{base}/versions", json={"manifest": body})
        assert made.is_success, made.text
        evidence = {
            "suite": "test", "success_rate": 1.0, "total_cases": 100,
            "dataset_hash": "sha256:" + "a" * 64, "harness_version": "test",
            "started_at": "2026-12-01T00:00:00Z", "finished_at": "2026-12-01T00:01:00Z",
            "suites": {},
        }  # fmt: skip
        self.client.post(f"{base}/versions/1.0.0:validate", json=evidence).raise_for_status()
        promoted = self.client.post(f"{base}/versions/1.0.0:promote", json={"env": env})
        assert promoted.is_success, promoted.text

    def catalogue(self, entry: str, **fields: Any) -> None:
        self.client.put(
            f"/v1/catalogs/{entry}", params={"tenant": TENANT}, json=fields
        ).raise_for_status()

    def register(self, agent: str, criticality: str = "standard") -> None:
        self.client.post(
            "/v1/agents",
            json={
                "name": agent,
                "tenant": TENANT,
                "owner_team": "cards",
                "purpose": "a test agent",
                "criticality": criticality,
            },
        ).raise_for_status()

    def freeze(self, agent: str) -> None:
        self.client.post(
            f"/v1/agents/{TENANT}/{agent}:freeze", json={"reason": "test freeze"}
        ).raise_for_status()

    def freeze_scope(self, agent: str, scope_type: str, scope_value: str | None = None) -> None:
        body = {"tenant": TENANT, "name": agent, "reason": "test freeze"}
        body |= {"scope_type": scope_type} | ({"scope_value": scope_value} if scope_value else {})
        self.client.post("/v1/freezes", json=body).raise_for_status()

    def stop(self) -> None:
        self.client.close()
        self.process.terminate()
        self.process.wait(timeout=10)


class Collector:
    """Receives OTLP/HTTP traces and keeps the spans."""

    def __init__(self) -> None:
        self.spans: list[Any] = []
        self.raw: list[bytes] = []
        self.served = Served(
            Starlette(routes=[Route("/v1/traces", self._traces, methods=["POST"])])
        )

    async def _traces(self, request: Request) -> Response:
        body = await request.body()
        self.raw.append(body)
        export = ExportTraceServiceRequest.FromString(body)
        for resource in export.resource_spans:
            for scope in resource.scope_spans:
                self.spans.extend(scope.spans)
        return Response(media_type="application/x-protobuf")

    def of_trace(self, trace_id: str) -> list[Any]:
        return [s for s in self.spans if s.trace_id.hex() == trace_id]


class PolicyService:
    """`python -m policy_service`, as deployed, so that it can be killed."""

    def __init__(self, env: dict[str, str]) -> None:
        self.port, self.grpc_port = free_port(), free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.env = (
            os.environ
            | env
            | {
                "PYTHONPATH": str(ROOT / "policy-service"),
                "POLICY_PORT": str(self.port),
                "POLICY_GUARDRAIL_PORT": str(self.grpc_port),
            }
        )
        self.process: subprocess.Popen[bytes] | None = None
        self.start()

    def start(self) -> None:
        self.process = subprocess.Popen(
            [sys.executable, "-m", "policy_service"],
            env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )  # fmt: skip
        wait_http(self.url + "/healthz")

    def stop(self) -> None:
        if self.process:
            self.process.kill()
            self.process.wait(timeout=10)
            self.process = None


def policy_env(
    directory: Path, platform_url: str, docket_url: str, grants: Grants, opa_url: str
) -> dict[str, str]:
    (directory / "service-token").write_text(SERVICE_TOKEN)
    return {
        "POLICY_PLATFORM_URL": platform_url,
        "POLICY_PLATFORM_TOKEN_FILE": str(directory / "service-token"),
        "POLICY_DOCKET_URL": docket_url,
        "POLICY_DOCKET_API_KEY": RUNTIME_KEY,
        "POLICY_GRANT_KEYS_DIR": str(grants.keys_dir),
        "POLICY_TOOLS_DIR": str(TOOLS_DIR),
        "POLICY_OPA_URL": opa_url,
        "POLICY_TOOL_LIST_URLS": json.dumps([tool_list_url()]),
    }


AGENTGATEWAY_IMAGE = (
    "cr.agentgateway.dev/agentgateway:v1.8.1"
    "@sha256:d6298255637ec9712b02287d7eb097dc419dd2093b0946567714b51838b9b695"
)
HOST = "host.docker.internal"
PYTHON_IMAGE = (
    "python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"
)


def host_ipv4() -> str:
    """Docker Desktop also gives the host an IPv6 address that does not reach the test servers."""
    return subprocess.run(
        ["docker", "run", "--rm", "--add-host", f"{HOST}:host-gateway",
         "--entrypoint", "getent", PYTHON_IMAGE, "ahostsv4", HOST],
        check=True, capture_output=True, text=True,
    ).stdout.split()[0]  # fmt: skip


class Container:
    """`docker run`, published on localhost only and removed afterwards."""

    def __init__(self, image: str, port: int, *args: str, command: tuple[str, ...] = ()) -> None:
        self.name = f"agent-gateway-test-{uuid.uuid4().hex[:8]}"
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        started = subprocess.run(
            ["docker", "run", "-d", "--name", self.name, "-p", f"127.0.0.1:{self.port}:{port}",
             "--add-host", f"{HOST}:{host_ipv4()}", *args, image, *command],
            capture_output=True, text=True,
        )  # fmt: skip
        if started.returncode:
            self.remove()
            raise RuntimeError(started.stderr)

    def logs(self) -> str:
        done = subprocess.run(["docker", "logs", self.name], capture_output=True, text=True)
        return done.stdout + done.stderr

    def wait(self, url: str, seconds: float) -> None:
        end = time.monotonic() + seconds
        while True:
            try:
                httpx.get(url, timeout=2)
                return
            except httpx.TransportError:
                running = subprocess.run(
                    ["docker", "inspect", "-f", "{{.State.Running}}", self.name],
                    capture_output=True, text=True,
                ).stdout.strip()  # fmt: skip
                if running != "true" or time.monotonic() > end:
                    raise RuntimeError(self.logs()[-3000:]) from None
                time.sleep(0.2)

    def remove(self) -> None:
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)
