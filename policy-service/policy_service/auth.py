"""Who is calling: the run token, checked against platform-api's keys and run state."""

import asyncio
import time
from pathlib import Path
from typing import Any

import httpx
import jwt
from platform_contracts import ContractError, validate

from .errors import Deny

ISSUER = "platform-api"
AUDIENCE = "agent-gateway"
ACTIVE_TTL_SECONDS = 5.0


class RunTokens:
    def __init__(self, platform_url: str) -> None:
        # An unknown kid refetches the key set, at most once a second: a rotation needs no restart.
        self._jwks = jwt.PyJWKClient(
            f"{platform_url}/.well-known/jwks.json", timeout=1.5, cooldown_duration=1
        )

    async def verify(self, authorization: str | None) -> dict[str, Any]:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise Deny(401, "missing_run_token", "a run token is required")
        try:
            key = await asyncio.to_thread(self._jwks.get_signing_key_from_jwt, token)
            claims: dict[str, Any] = jwt.decode(
                token,
                key,
                algorithms=["ES256"],
                audience=AUDIENCE,
                issuer=ISSUER,
                options={"require": ["exp", "iat", "iss", "aud"]},
            )
            validate("run-token", claims)
        except jwt.PyJWKClientConnectionError as exc:
            raise Deny(503, "keys_unavailable", "token keys cannot be read") from exc
        except (jwt.PyJWTError, ContractError) as exc:
            raise Deny(401, "invalid_run_token", "run token is not valid") from exc
        return claims


class RunStates:
    """`GET /v1/runs/{run_id}/active`, remembered for 5 seconds. Unknown is never "active"."""

    def __init__(self, client: httpx.AsyncClient, token_file: Path) -> None:
        self._client = client
        self._token_file = token_file
        self._seen: dict[str, tuple[float, bool]] = {}

    async def require_active(self, run_id: str) -> None:
        now = time.monotonic()
        cached = self._seen.get(run_id)
        if cached and now - cached[0] < ACTIVE_TTL_SECONDS:
            active = cached[1]
        else:
            active = await self._ask(run_id)
            if len(self._seen) >= 10_000:
                self._seen = {
                    k: v for k, v in self._seen.items() if now - v[0] < ACTIVE_TTL_SECONDS
                }
            self._seen[run_id] = (now, active)
        if not active:
            raise Deny(401, "run_finished", "the token belongs to a finished run")

    async def _ask(self, run_id: str) -> bool:
        try:
            token = self._token_file.read_text(encoding="utf-8").strip()
            response = await self._client.get(
                f"/v1/runs/{run_id}/active", headers={"Authorization": f"Bearer {token}"}
            )
            if response.status_code == 404:
                return False
            response.raise_for_status()
            active = response.json()["active"]
        except (OSError, httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise Deny(503, "run_state_unknown", "run state cannot be read") from exc
        return active is True
