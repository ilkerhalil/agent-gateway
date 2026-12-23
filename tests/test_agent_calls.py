"""An agent calling another one (CONTRACTS.md "Agent calls agent"), at the tool gate."""

from typing import Any

from support import SCOPES
from test_check import Gate, error
from test_check import gate as gate  # the fixture

PEER, READ, WRITE = "agent.peer_call", "card.get_statement", "card.create_installment"
ALL = [*SCOPES, "agent:call"]
ASK = {"agent": "claim-triage", "input": "soru"}


def call(
    gate: Gate,
    claims: dict[str, Any],
    tool: str,
    arguments: dict[str, Any] | None = None,
    scopes: list[str] = ALL,
) -> Any:
    grant = gate.grants.issue(claims, tools=[PEER, READ, WRITE], scopes=scopes)
    return gate.check(tool, claims, grant, arguments=arguments or {})


def child(gate: Gate, ceiling: list[str]) -> dict[str, Any]:
    return gate.platform.claims(chain=["claim-triage", "statement-summary"], scope_ceiling=ceiling)


def test_the_callers_scopes_are_stored_before_the_call_is_allowed(gate: Gate) -> None:
    claims = gate.platform.claims()
    response = call(gate, claims, PEER, ASK)
    assert response.status_code == 200, response.text
    assert gate.platform.ceilings[claims["run_id"]] == sorted(ALL)


def test_without_the_stored_scopes_no_other_agent_is_called(gate: Gate) -> None:
    gate.platform.broken.add("ceiling")
    try:
        response = call(gate, gate.platform.claims(), PEER, ASK)
    finally:
        gate.platform.broken.discard("ceiling")
    assert (response.status_code, error(response)["code"]) == (503, "ceiling_failed")


def test_a_called_agent_only_reads(gate: Gate) -> None:
    claims = child(gate, ALL)
    arguments = {"amount": 100, "installments": 3}
    gate.platform.approve(claims["run_id"], WRITE, arguments)
    response = call(gate, claims, WRITE, arguments)
    assert (response.status_code, error(response)["code"]) == (403, "child_read_only")
    response = call(gate, claims, READ)
    assert response.status_code == 200, response.text


def test_a_called_agent_has_no_more_scopes_than_its_caller(gate: Gate) -> None:
    narrow = [scope for scope in ALL if scope != "cards:read"]
    response = call(gate, child(gate, narrow), READ)
    assert (response.status_code, error(response)["code"]) == (403, "missing_scope")
    # And the caller cannot add to what the child's own grant holds.
    response = call(gate, child(gate, ALL), READ, scopes=narrow)
    assert response.status_code == 403, response.text
