"""Who is calling: the run token, checked against platform-api's keys."""

import asyncio
from typing import Any

import jwt
from platform_contracts import ContractError, validate

from .errors import Deny

ISSUER = "platform-api"
AUDIENCE = "agent-gateway"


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
