"""The seven rules: docket's Rego decides, this fills what it reads and spends the approval.

docket's rules take a missing field for "nothing wrong", so every field is always set here.
"""

from typing import Any

import rfc8785
from platform_contracts import args_digest, validate
from platform_contracts.models.tool import Tool

from .errors import Deny
from .opa import Opa
from .runs import Runs, RunState

APPROVABLE = {2, 3, 4}
PEER_TOOL = "agent.peer_call"


def batch_records(tool: Tool, arguments: dict[str, Any]) -> int:
    if tool.batch_field is None:
        return 1
    value = arguments.get(tool.batch_field)
    if isinstance(value, list):
        return len(value)
    if isinstance(value, int | float) and not isinstance(value, bool):
        number = int(value)  # JSON has no NaN or infinity
        if number >= 0 and number == value:
            return number
    raise Deny(403, "batch_size_unknown", "the number of records cannot be read", rule=4)


def _rule(decision: dict[str, Any]) -> int | None:
    """The rule to name: one that no approval can lift, if there is one."""
    broken = [int(v["rule"]) for v in decision.get("violations") or []]
    return min([r for r in broken if r not in APPROVABLE] or broken, default=None)


async def apply_rules(
    opa: Opa,
    runs: Runs,
    *,
    claims: dict[str, Any],
    scopes: list[str],
    tool: Tool,
    arguments: dict[str, Any],
    state: RunState,
) -> None:
    """Returns when the call may run, raises ``Deny`` otherwise."""
    # A called agent cannot pause for a person, so it only reads.
    if len(claims["chain"]) > 1 and tool.kind != "read":
        raise Deny(403, "child_read_only", "an agent called by another one may only read")
    # And it has no more rights than the agent that called it.
    ceiling = claims.get("scope_ceiling")
    if ceiling is not None:
        scopes = [scope for scope in scopes if scope in ceiling]
        if not set(tool.required_scopes) <= set(scopes):
            raise Deny(403, "missing_scope", "the calling agent does not hold a needed scope")
    context: dict[str, Any] = {
        "tainted": state.tainted,
        "batch_records": batch_records(tool, arguments),
        "pilot_group": claims.get("pilot_group"),
        "approval_ids": [],
    }
    validate("policy-context", context)
    data = {
        "action": {"operation": "invoke_tool", "tool": tool.name},
        "subject": {k: claims[k] for k in ("tenant", "agent", "version")} | {"scopes": scopes},
        "context": context | {"env": claims["env"]},
    }
    decision = await opa.decide(data)
    allowed = decision.get("allow") is True
    if allowed:
        # A write always needs a person. So does sending out of a tainted run, even when docket's
        # catalog lacks the tool's kind and its export therefore says nothing about it.
        needs_approval = tool.kind == "write" or (state.tainted and tool.kind == "egress")
        rule: int | None = 3 if state.tainted else 2
    else:
        # docket says for which other calls only an approval is missing.
        needs_approval = decision.get("needs_approval") is True
        rule = _rule(decision)
    if not allowed and needs_approval:
        # Would an approval of this tool be enough? docket lists approved calls by tool name.
        data["context"] = context | {"env": claims["env"], "approval_ids": [tool.name]}
        decision = await opa.decide(data)
        allowed = decision.get("allow") is True
    if not allowed:
        message = "the policy does not allow this call"
        raise Deny(403, "policy_denied", message, rule=_rule(decision))

    try:
        digest = args_digest(tool.name, arguments) if needs_approval else ""
    except rfc8785.CanonicalizationError as exc:
        raise Deny(403, "invalid_arguments", "the arguments cannot be canonicalised") from exc
    # Marked before the tool runs, so the flag cannot arrive after the external text.
    if tool.untrusted_output and not state.tainted:
        await runs.taint(claims["run_id"])
    # platform-api narrows the called agent to these; without them it starts no child.
    if tool.name == PEER_TOOL:
        await runs.ceiling(claims["run_id"], scopes)
    # Last: everything else has passed, and one approval opens one call.
    if needs_approval and not await runs.use_approval(claims["run_id"], tool.name, digest):
        raise Deny(
            403,
            "approval_required",
            "this call needs a human approval",
            rule=rule,
            details={"tool": tool.name, "args_digest": digest},
        )
