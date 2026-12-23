"""A frozen agent cannot call a model either. Freeze state comes from the shared docket cache."""

import os
from typing import Any

from docket.revocation import UNKNOWN_SCOPE, RevocationCache
from docket.runtime import AgentFrozen
from fastapi import HTTPException
from litellm.integrations.custom_logger import CustomLogger

# Request fields that would let the caller pick another route than the one its key allows.
CALLER_ROUTING = (
    "fallbacks",
    "context_window_fallbacks",
    "content_policy_fallbacks",
)


class FreezeGate(CustomLogger):  # type: ignore[misc]
    def __init__(self) -> None:
        super().__init__()
        self.revocations = RevocationCache(
            base_url=os.environ["DOCKET_URL"], api_key=os.environ["DOCKET_API_KEY"]
        )

    async def async_pre_call_hook(
        self, user_api_key_dict: Any, cache: Any, data: dict[str, Any], call_type: str
    ) -> dict[str, Any]:
        # Who the agent is comes from the key's metadata, never from the request.
        metadata = user_api_key_dict.metadata or {}
        tenant, agent = metadata.get("tenant"), metadata.get("agent")
        if not tenant or not agent:
            raise HTTPException(403, "model calls need a per-run key with tenant and agent")
        try:
            refused = await self.revocations.check_model_async(tenant, agent, data.get("model"))
        except AgentFrozen:
            raise HTTPException(503, "freeze state cannot be read") from None
        if refused:
            raise HTTPException(503 if refused == UNKNOWN_SCOPE else 423, refused)
        for name in CALLER_ROUTING:
            data.pop(name, None)
        return data


freeze_gate = FreezeGate()
