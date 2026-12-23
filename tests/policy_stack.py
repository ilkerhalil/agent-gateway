"""The rules as deployed: docket's export -> OPS-10 bundle -> signed -> pulled by a real OPA."""

from __future__ import annotations

import os
import time
from pathlib import Path

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from policy_bundler.bundle import build
from policy_bundler.docket_source import Docket as Published
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from support import HOST, PUBLISHER_KEY, ROOT, TENANT, Container, Docket, Served

OPA_IMAGE = (
    "openpolicyagent/opa:1.10.1"
    "@sha256:4715d0574ca2f8c5ecd65b4e5b0833a53aea0f79c31e52a93972b104bbd614fd"
)


def signing_key(directory: Path, name: str) -> Path:
    """Writes an ES256 pair; returns the private key, the public one is beside it (.pub)."""
    key = ec.generate_private_key(ec.SECP256R1())
    path = directory / f"{name}.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    path.with_suffix(".pub").write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    return path


def bundle_of(docket: Docket, key: Path, agents: dict[str, str]) -> bytes:
    """``agents`` maps a published agent to its env; everything else docket has is left out."""
    source = Published(docket.url, PUBLISHER_KEY)
    try:
        published = [
            p
            for p in source.published(sorted(set(agents.values())))
            if p.tenant == TENANT and agents.get(p.agent) == p.env
        ]
        assert {p.agent for p in published} == set(agents), "an agent is not published"
        rules = source.rules(published)
        tools = source.tool_hashes([TENANT])
    finally:
        source.close()
    # The bundler runs `opa` inside the bundle's folder, so the container starts there too.
    opa = key.parent / f"{key.stem}-opa"
    opa.write_text(
        f'#!/bin/sh\nexec docker run --rm --memory 256m --user {os.getuid()} -w "$PWD" '
        f'-v /tmp:/tmp {OPA_IMAGE} "$@"\n'
    )
    opa.chmod(0o755)
    return build(rules, key, opa=str(opa), tools=tools)[1]


class Store:
    """The package store, as far as OPA sees it."""

    def __init__(self, data: bytes | None = None) -> None:
        self.data = data
        self.served = Served(Starlette(routes=[Route("/policy/bundle.tar.gz", self._get)]))

    async def _get(self, request: Request) -> Response:
        if self.data is None:
            return Response(status_code=404)
        return Response(self.data, media_type="application/gzip")

    def stop(self) -> None:
        self.served.stop()


class Opa:
    """OPA with the shipped tools/opa.yaml."""

    def __init__(self, directory: Path, public_key: Path, store: Store) -> None:
        directory.mkdir(exist_ok=True)
        directory.chmod(0o755)
        (directory / "opa.yaml").write_bytes((ROOT / "tools" / "opa.yaml").read_bytes())
        (directory / "bundle.pub").write_bytes(public_key.read_bytes())
        self.container = Container(
            OPA_IMAGE,
            8181,
            "--memory", "128m",
            "-v", f"{directory}:/etc/opa:ro",
            "-e", f"PACKAGE_STORE_URL=http://{HOST}:{store.served.port}",
            command=(
                "run", "--server", "--addr=0.0.0.0:8181", "--config-file=/etc/opa/opa.yaml",
                "--set-file=keys.policy-bundle.key=/etc/opa/bundle.pub",
            ),
        )  # fmt: skip
        self.url = self.container.url
        self.container.wait(self.url + "/health", 30)

    def activated(self) -> bool:
        return httpx.get(self.url + "/health?bundles", timeout=2).status_code == 200

    def wait_for_bundle(self, seconds: float = 40) -> None:
        end = time.monotonic() + seconds
        while not self.activated():
            logs = self.container.logs().splitlines()
            errors = [line for line in logs if "health" not in line and "Sent resp" not in line]
            assert time.monotonic() < end, "\n".join(errors)[:3000]
            time.sleep(0.5)

    def remove(self) -> None:
        self.container.remove()
