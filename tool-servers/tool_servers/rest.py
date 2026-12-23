"""One upstream REST API with a token that never leaves this process."""

import base64
from pathlib import Path
from typing import Any

import httpx


class ToolError(Exception):
    """What the agent is told. Never the upstream's body or anything secret."""


class Rest:
    def __init__(
        self, name: str, url: str, token_file: Path, timeout: float, user: str | None = None
    ) -> None:
        self.name = name
        self._client = httpx.AsyncClient(base_url=url.rstrip("/"), timeout=timeout)
        self._token_file = token_file
        self._user = user

    def _authorization(self) -> str:
        """Read on every call, so a rotated token needs no restart."""
        token = self._token_file.read_text(encoding="utf-8").strip()
        # The HTTP library quotes a header it cannot send, also into its debug log.
        if not (token.isascii() and token.isprintable()):
            raise ValueError("token file is not a single ASCII line")
        if self._user is None:
            return f"Bearer {token}"
        return "Basic " + base64.b64encode(f"{self._user}:{token}".encode()).decode()

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        accept_status: tuple[int, ...] = (),
    ) -> httpx.Response:
        try:
            response = await self._client.request(
                method,
                path,
                params=params,
                json=json,
                headers={"Authorization": self._authorization(), "Accept": "application/json"},
            )
        except (OSError, ValueError, httpx.HTTPError):
            again = ""
            if method != "GET":
                again = (
                    "; the write may have happened, its outcome is unknown; "
                    "repeating the same call is safe"
                )
            # from None: the cause can quote the Authorization header.
            raise ToolError(f"{self.name} did not answer{again}") from None
        if not response.is_success and response.status_code not in accept_status:
            raise ToolError(f"{self.name} answered {response.status_code}")
        return response

    async def aclose(self) -> None:
        await self._client.aclose()
