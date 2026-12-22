"""The fixed order of POST /check (platform-ops/CONTRACTS.md)."""

from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from docket.gateway import AsyncGateCheck
from docket.grants import GrantError, verify_grant
from docket.revocation import RevocationCache
from docket.signers import Ed25519Signer
from platform_contracts.models.tool import Tool

from .auth import RunStates
from .errors import Deny


def grant_verifier(keys_dir: Path) -> Ed25519Signer:
    keys: dict[str, Ed25519PublicKey] = {}
    for path in sorted(keys_dir.glob("*.pub")):
        key = load_pem_public_key(path.read_bytes())
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError(f"{path} is not an Ed25519 public key")
        keys[path.stem] = key
    return Ed25519Signer(verify_keys=keys)


class Policy:
    def __init__(
        self,
        tools: dict[str, Tool],
        runs: RunStates,
        revocations: RevocationCache,
        verifier: Ed25519Signer,
    ) -> None:
        self.tools = tools
        self._runs = runs
        self._revocations = revocations
        self._verifier = verifier
        self._gates: dict[tuple[str, str], AsyncGateCheck] = {}

    def _gate(self, tenant: str, agent: str) -> AsyncGateCheck:
        gate = self._gates.get((tenant, agent))
        if gate is None:
            gate = self._gates[tenant, agent] = AsyncGateCheck(
                tenant=tenant,
                agent=agent,
                grant_verifier=self._verifier,
                revocations=self._revocations,
            )
        return gate

    async def check(self, claims: dict[str, Any], grant_token: str | None, tool: str) -> None:
        """Returns when the call is allowed, raises ``Deny`` otherwise. ``claims`` are verified."""
        if not grant_token:
            raise Deny(403, "missing_grant", "a docket grant is required")
        try:
            grant = verify_grant(grant_token, self._verifier)
        except GrantError as exc:
            raise Deny(403, "invalid_grant", "the grant is not valid") from exc
        if any(grant.get(k) != claims[k] for k in ("tenant", "agent", "version", "env")):
            raise Deny(403, "grant_mismatch", "token and grant are not for the same agent")

        await self._runs.require_active(claims["run_id"])

        definition = self.tools.get(tool)
        decision = await self._gate(claims["tenant"], claims["agent"]).check(
            tool,
            grant_token,
            required_scopes=definition.required_scopes if definition else (),
        )
        if decision.status == 423:
            raise Deny(423, "agent_frozen", "the agent is frozen", rule=6)
        if decision.status == 503:
            raise Deny(503, "freeze_state_unknown", "freeze state cannot be read")
        if not decision.allowed:
            audience = grant.get("audience") or []
            if tool not in audience and "*" not in audience:
                raise Deny(403, "tool_not_allowed", "the grant does not cover this tool", rule=1)
            raise Deny(403, "missing_scope", "the grant lacks a scope this tool needs")
        if definition is None:
            raise Deny(403, "tool_closed", "the tool has no definition", rule=1)
        if definition.kind == "write":
            # Approvals arrive with GTW-07 and GTW-08. Until then nothing may write.
            raise Deny(403, "approval_required", "a write needs a human approval", rule=2)
