"""A real Git server: git-http-backend over HTTP, with the branch rule as a pre-receive hook."""

from __future__ import annotations

import base64
import os
import subprocess
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from support import Served

GIT_CREDENTIAL = base64.b64encode(b"box:test-only-git-token").decode()
# The condition under which a push needs no approval. It lives on the Git server.
PRE_RECEIVE = """#!/bin/sh
while read -r old new ref; do
  [ "$ref" = "refs/heads/agent/$HTTP_X_RUN_ID" ] || { echo "refused: $ref" >&2; exit 1; }
done
"""


def git(*args: str, cwd: Path | None = None) -> str:
    env = os.environ | {
        "GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "test", "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
    }  # fmt: skip
    done = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(done.stderr)
    return done.stdout


class GitServer:
    """Serves ``acme/widgets.git``; every request's headers are kept."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.seen: list[dict[str, str]] = []
        bare = root / "acme" / "widgets.git"
        git("init", "--bare", "--initial-branch=main", str(bare))
        git("config", "http.receivepack", "true", cwd=bare)
        seed = root / "seed"
        git("init", "--initial-branch=main", str(seed))
        (seed / "README").write_text("synthetic\n")
        git("add", ".", cwd=seed)
        git("commit", "-m", "seed", cwd=seed)
        git("push", str(bare), "main", cwd=seed)
        hook = bare / "hooks" / "pre-receive"
        hook.write_text(PRE_RECEIVE)
        hook.chmod(0o755)
        self.served = Served(
            Starlette(routes=[Route("/{path:path}", self._cgi, methods=["GET", "POST"])])
        )
        self.url = self.served.url

    async def _cgi(self, request: Request) -> Response:
        headers = dict(request.headers)
        self.seen.append(headers | {":path": request.url.path})
        if headers.get("authorization") != f"Basic {GIT_CREDENTIAL}":
            return Response(status_code=401)
        body = await request.body()
        env = {
            "PATH": os.environ["PATH"],
            "GIT_PROJECT_ROOT": str(self.root),
            "GIT_HTTP_EXPORT_ALL": "1",
            "PATH_INFO": request.url.path,
            "REQUEST_METHOD": request.method,
            "QUERY_STRING": request.url.query,
            "CONTENT_TYPE": headers.get("content-type", ""),
            "CONTENT_LENGTH": str(len(body)),
        } | {"HTTP_" + k.upper().replace("-", "_"): v for k, v in headers.items()}
        if "git-protocol" in headers:
            env["GIT_PROTOCOL"] = headers["git-protocol"]
        out = subprocess.run(
            ["git", "http-backend"], input=body, env=env, capture_output=True, check=True
        ).stdout
        head, _, content = out.partition(b"\r\n\r\n")
        fields = dict(line.split(": ", 1) for line in head.decode().split("\r\n"))
        status = int(fields.pop("Status", "200").split()[0])
        return Response(content, status_code=status, headers=fields)

    def branches(self) -> list[str]:
        out = git("for-each-ref", "--format=%(refname)", cwd=self.root / "acme" / "widgets.git")
        return out.split()

    def stop(self) -> None:
        self.served.stop()
