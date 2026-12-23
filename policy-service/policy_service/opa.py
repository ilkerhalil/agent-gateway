"""The one question to the OPA beside this service (tools/opa.yaml)."""

from typing import Any

import httpx

from .errors import Deny

QUERY = "/v1/data/platform/authz/decision"


class Opa:
    def __init__(self, url: str) -> None:
        self._client = httpx.AsyncClient(base_url=url.rstrip("/"), timeout=0.5)

    async def decide(self, data: dict[str, Any]) -> dict[str, Any]:
        """The bundle's decision. No bundle, or one that does not know the agent, is a denial."""
        try:
            response = await self._client.post(QUERY, json={"input": data})
            result = response.raise_for_status().json().get("result")
        except (httpx.HTTPError, ValueError, AttributeError) as exc:
            raise Deny(503, "policy_unavailable", "the policy cannot be read") from exc
        if not isinstance(result, dict) or result.get("known") is not True:
            raise Deny(503, "policy_unavailable", "there is no policy for this agent")
        return result

    async def aclose(self) -> None:
        await self._client.aclose()
