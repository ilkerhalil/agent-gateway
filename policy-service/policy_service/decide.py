"""The fixed order of POST /check (platform-ops/CONTRACTS.md)."""

from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from docket.gateway import AsyncGateCheck
from docket.grants import GrantError, verify_grant
from docket.revocation import (
    AGENT_FROZEN,
    TOOL_FROZEN,
    UNKNOWN_SCOPE,
    WRITES_FROZEN,
    RevocationCache,
)
from docket.runtime import AgentFrozen
from docket.signers import Ed25519Signer
from platform_contracts.models.tool import Tool

from .errors import Deny
from .opa import Opa
from .rules import apply_rules
from .runs import Runs
from .schemas import Schemas

# Only the first ends the run: with one tool or the writes closed, the agent can go on.
FREEZES = {
    AGENT_FROZEN: "agent_frozen",
    TOOL_FROZEN: "tool_frozen",
    WRITES_FROZEN: "writes_frozen",
}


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
        runs: Runs,
        opa: Opa,
        revocations: RevocationCache,
        verifier: Ed25519Signer,
        token_exchange: bool,
        schemas: Schemas,
    ) -> None:
        self.tools = tools
        self._token_exchange = token_exchange
        self._runs = runs
        self._schemas = schemas
        self._opa = opa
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

    def _grant(self, claims: dict[str, Any], token: str | None) -> tuple[str, dict[str, Any]]:
        """docket's grant, signed, in time and for the same agent as the run token."""
        if not token:
            raise Deny(403, "missing_grant", "a docket grant is required")
        try:
            grant = verify_grant(token, self._verifier)
        except GrantError as exc:
            raise Deny(403, "invalid_grant", "the grant is not valid") from exc
        if any(grant.get(k) != claims[k] for k in ("tenant", "agent", "version", "env")):
            raise Deny(403, "grant_mismatch", "token and grant are not for the same agent")
        return token, grant

    async def check_git(self, claims: dict[str, Any], grant_token: str | None, repo: str) -> None:
        """The same door for the code workspace: a live run, not frozen, this repository."""
        _, grant = self._grant(claims, grant_token)
        await self._runs.require_active(claims["run_id"], fresh=True)
        try:
            # No kind: the gate cannot tell a clone from a push, so a write freeze closes both.
            frozen = await self._revocations.check_tool_async(
                claims["tenant"], claims["agent"], "git"
            )
        except AgentFrozen as exc:
            raise Deny(503, "freeze_state_unknown", "freeze state cannot be read") from exc
        if frozen == UNKNOWN_SCOPE:
            raise Deny(503, "freeze_state_unknown", frozen)
        if frozen:
            raise Deny(423, FREEZES[frozen], frozen, rule=6)
        # A clone and a push look alike here too, and a called agent may only read.
        if len(claims["chain"]) > 1:
            raise Deny(403, "child_read_only", "an agent called by another one gets no repository")
        if f"repo:{repo}" not in (grant.get("scopes") or []):
            raise Deny(403, "missing_scope", "the grant does not cover this repository")

    async def check(
        self,
        claims: dict[str, Any],
        grant_token: str | None,
        tool: str,
        arguments: dict[str, Any],
    ) -> None:
        """Returns when the call is allowed, raises ``Deny`` otherwise. ``claims`` are verified."""
        grant_token, grant = self._grant(claims, grant_token)
        definition = self.tools.get(tool)
        state = await self._runs.require_active(
            claims["run_id"], fresh=definition is None or definition.kind != "read"
        )

        decision = await self._gate(claims["tenant"], claims["agent"]).check(
            tool,
            grant_token,
            kind=definition.kind if definition else None,
            required_scopes=definition.required_scopes if definition else (),
        )
        if decision.status == 423:
            raise Deny(423, FREEZES[decision.reason], decision.reason, rule=6)
        if decision.status == 503:
            raise Deny(503, "freeze_state_unknown", "freeze state cannot be read")
        if not decision.allowed:
            audience = grant.get("audience") or []
            if tool not in audience and "*" not in audience:
                raise Deny(403, "tool_not_allowed", "the grant does not cover this tool", rule=1)
            raise Deny(403, "missing_scope", "the grant lacks a scope this tool needs")
        if definition is None:
            raise Deny(403, "tool_closed", "the tool has no definition", rule=1)
        await self._schemas.require(claims["tenant"], tool)
        # Without token exchange a tool would write with more than the person's own rights.
        if definition.kind != "read" and definition.acts_as == "user" and not self._token_exchange:
            raise Deny(403, "user_context_unavailable", "this tool cannot act as the person yet")
        await apply_rules(
            self._opa,
            self._runs,
            claims=claims,
            scopes=list(grant.get("scopes") or []),
            tool=definition,
            arguments=arguments,
            state=state,
        )
