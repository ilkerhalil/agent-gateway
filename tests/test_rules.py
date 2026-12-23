"""The seven rules and the approvals: POST /check, docket's export, the OPS-10 bundle, real OPA."""

from __future__ import annotations

import shutil
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
import yaml
from catalog_kit.mock.server import create_app as create_app_of_tools
from catalog_kit.tools import load_tools
from docket.revocation import RevocationCache
from docket_runner.mcp import McpTool
from fastapi.testclient import TestClient
from platform_contracts import args_digest

from policy_service.app import create_app
from policy_stack import Opa, Store, bundle_of, signing_key
from support import (
    RUNTIME_KEY,
    TENANT,
    TOOLS_DIR,
    Docket,
    Grants,
    Platform,
    Served,
    free_port,
)
from test_check import Gate, error, settings

READ, WRITE, EGRESS = "card.get_statement", "card.create_installment", "web.fetch"
BULK_READ, BULK_WRITE, KB = "kb.bulk_read", "card.send_statements", "kb.search"
PAY = {"amount": 100, "installments": 3}
PAGE = {"url": "https://example.com/"}
AGENTS: dict[str, dict[str, Any]] = {
    "rules-agent": {"tools": [READ, WRITE, EGRESS, BULK_READ, BULK_WRITE, KB]},
    "level2-agent": {"tools": [READ, WRITE], "criticality": "level2"},
    "pilot-agent": {"tools": [READ, WRITE], "pilot_groups": ["early-adopters"]},
    "sandbox-agent": {"tools": [READ, KB], "env": "sandbox"},
    "rule6-agent": {"tools": [READ, WRITE]},
}
# kind and production in docket's catalog are what rules 2 to 5 of its export are built from.
CATALOG = {
    READ: ("read", True),
    WRITE: ("write", True),
    EGRESS: ("egress", True),
    BULK_READ: ("read", True),
    BULK_WRITE: ("write", True),
    KB: ("read", False),
}


def extra_tool(name: str, kind: str, field: str, scope: str) -> dict[str, Any]:
    tool = {
        "name": name, "description": "test tool with a batch field", "kind": kind,
        "data_class": "internal", "required_scopes": [scope], "untrusted_output": False,
        "reversible": True, "response_fields": ["ok"], "batch_field": field,
        "input_schema": {"type": "object"},
    }  # fmt: skip
    if kind == "write":
        tool |= {"summary_template": "batch", "acts_as": "service"}
    return tool


EXTRA_TOOLS = (
    extra_tool(BULK_READ, "read", "count", "kb:read"),
    extra_tool(BULK_WRITE, "write", "customers", "cards:write"),
)


@pytest.fixture(scope="module")
def listing() -> Iterator[str]:
    """The tool server of the catalog's tools and the two above."""
    extra = {tool["name"]: tool for tool in EXTRA_TOOLS}
    served = Served(create_app_of_tools(load_tools(TOOLS_DIR) | extra))
    yield served.url + "/mcp"
    served.stop()


@pytest.fixture(scope="module")
def published(docket: Docket) -> None:
    for name, (kind, production) in CATALOG.items():
        docket.client.put(
            f"/v1/catalogs/tools/{name}",
            params={"tenant": TENANT},
            json={"owner": "cards", "kind": kind, "production": production},
        ).raise_for_status()
    for tool in EXTRA_TOOLS:
        listed = McpTool(tool["name"], tool["description"], tool["input_schema"])
        docket.catalogue(
            f"tools/{tool['name']}", owner="cards", required_scopes=[],
            schema_hash=listed.schema_hash,
        )  # fmt: skip
    for agent, spec in AGENTS.items():
        docket.publish(agent, **spec)


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return signing_key(tmp_path_factory.mktemp("bundle-key"), "bundle")


@pytest.fixture(scope="module")
def bundle(docket: Docket, published: None, keys: Path) -> bytes:
    return bundle_of(docket, keys, {a: s.get("env", "pilot") for a, s in AGENTS.items()})


@pytest.fixture(scope="module")
def opa_url(bundle: bytes, keys: Path, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    store = Store(bundle)
    opa = Opa(tmp_path_factory.mktemp("opa"), keys.with_suffix(".pub"), store)
    opa.wait_for_bundle()
    yield opa.url
    opa.remove()
    store.stop()


class Run:
    """One run of one agent at the gate."""

    def __init__(self, gate: Gate, agent: str = "rules-agent", **claims: Any) -> None:
        self.gate = gate
        self.claims = gate.platform.claims(agent, **claims)
        self.id: str = self.claims["run_id"]
        self.tools = AGENTS[agent]["tools"]

    def call(self, tool: str, arguments: dict[str, Any] | None = None, **grant: Any) -> Any:
        fields = {"tools": list(CATALOG)} | grant
        signed = self.gate.grants.issue(self.claims, **fields)
        return self.gate.check(tool, self.claims, signed, arguments=arguments or {})

    def approve(self, tool: str, arguments: dict[str, Any], **over: Any) -> str:
        return self.gate.platform.approve(self.id, tool, arguments, **over)

    def spends(self) -> int:
        return self.gate.platform.spent.count(self.id)


@pytest.fixture
def gate(
    tmp_path: Path,
    platform: Platform,
    docket: Docket,
    grants: Grants,
    opa_url: str,
    listing: str,
) -> Iterator[Gate]:
    tools = tmp_path / "tools"
    shutil.copytree(TOOLS_DIR, tools)
    for tool in EXTRA_TOOLS:
        (tools / f"{tool['name']}.yaml").write_text(yaml.safe_dump(tool))
    config = settings(tmp_path, platform, docket.url, grants, opa_url)
    config.tools_dir = tools
    config.tool_list_urls = [listing]
    cache = RevocationCache(base_url=docket.url, api_key=RUNTIME_KEY, ttl_seconds=0.3)
    app = create_app(config, revocations=cache)
    app.state.settings = config
    with TestClient(app) as client:
        yield Gate(client, platform, grants)


def allowed(response: Any) -> None:
    assert response.status_code == 200, response.text


def denied(response: Any, rule: int | None, code: str = "policy_denied", status: int = 403) -> None:
    assert response.status_code == status, response.text
    body = error(response)
    assert (body["code"], body.get("rule")) == (code, rule), body


def needs_approval(response: Any, rule: int, tool: str, arguments: dict[str, Any]) -> None:
    denied(response, rule, "approval_required")
    assert error(response)["details"] == {
        "tool": tool,
        "args_digest": args_digest(tool, arguments),
    }


def test_rule_1_only_the_manifests_tools(gate: Gate) -> None:
    run = Run(gate, "level2-agent")
    allowed(run.call(READ))
    # The grant covers it, the published manifest does not.
    run.approve(BULK_WRITE, {"customers": []})
    denied(run.call(BULK_WRITE, {"customers": []}), 1)
    assert run.spends() == 0


def test_rule_2_a_write_needs_a_person(gate: Gate) -> None:
    for agent in ("level2-agent", "rules-agent"):
        run = Run(gate, agent)
        allowed(run.call(READ))
        needs_approval(run.call(WRITE, PAY), 2, WRITE, PAY)
        run.approve(WRITE, PAY)
        allowed(run.call(WRITE, PAY))


def test_rule_3_after_external_text_writing_and_sending_need_approval(gate: Gate) -> None:
    run = Run(gate)
    allowed(run.call(EGRESS, PAGE))  # nothing external has been read yet
    assert run.id in gate.platform.tainted
    needs_approval(run.call(EGRESS, PAGE), 3, EGRESS, PAGE)
    needs_approval(run.call(WRITE, PAY), 3, WRITE, PAY)
    allowed(run.call(READ))
    run.approve(EGRESS, PAGE)
    allowed(run.call(EGRESS, PAGE))
    run.approve(WRITE, PAY)
    allowed(run.call(WRITE, PAY))


def test_rule_4_many_records_need_approval(gate: Gate) -> None:
    run = Run(gate)
    allowed(run.call(BULK_READ, {"count": 1000}))
    many = {"count": 1001}
    needs_approval(run.call(BULK_READ, many), 4, BULK_READ, many)
    run.approve(BULK_READ, many)
    allowed(run.call(BULK_READ, many))
    listed = {"customers": [f"c{n}" for n in range(1001)]}
    needs_approval(run.call(BULK_WRITE, listed), 4, BULK_WRITE, listed)
    run.approve(BULK_WRITE, listed)
    allowed(run.call(BULK_WRITE, listed))


@pytest.mark.parametrize("value", ["5000", -1, 2.5, True, None, {"n": 1}])
def test_rule_4_an_unreadable_record_count_is_a_denial(gate: Gate, value: Any) -> None:
    run = Run(gate)
    for arguments in ({} if value is None else {"count": value}, {"other": 1}):
        run.approve(BULK_READ, arguments)
        denied(run.call(BULK_READ, arguments), 4, "batch_size_unknown")
    assert run.spends() == 0


def test_rule_5_a_sandbox_cannot_call_a_production_tool(gate: Gate) -> None:
    run = Run(gate, "sandbox-agent", env="sandbox")
    allowed(run.call(KB, {"query": "x"}))
    run.approve(READ, {})
    denied(run.call(READ), 5)
    assert run.spends() == 0


def test_rule_6_a_frozen_agent_stays_closed_with_an_approval(gate: Gate, docket: Docket) -> None:
    run = Run(gate, "rule6-agent")
    allowed(run.call(READ))
    run.approve(WRITE, PAY)
    docket.freeze("rule6-agent")
    time.sleep(0.4)
    denied(run.call(WRITE, PAY), 6, "agent_frozen", 423)
    assert run.spends() == 0


def test_rule_7_only_the_pilot_group(gate: Gate) -> None:
    allowed(Run(gate, "pilot-agent", pilot_group="early-adopters").call(READ))
    member = Run(gate, "pilot-agent", pilot_group="early-adopters")
    member.approve(WRITE, PAY)
    allowed(member.call(WRITE, PAY))
    for group in ("someone-else", None):
        run = Run(gate, "pilot-agent", pilot_group=group)
        run.approve(WRITE, PAY)
        denied(run.call(READ), 7)
        denied(run.call(WRITE, PAY), 7)
        assert run.spends() == 0


def test_changed_arguments_second_use_expiry_and_another_run_are_refused(gate: Gate) -> None:
    run = Run(gate)
    run.approve(WRITE, PAY)
    for changed in ({**PAY, "amount": 10000}, {**PAY, "extra": 1}, {"amount": 100}):
        needs_approval(run.call(WRITE, changed), 2, WRITE, changed)
    needs_approval(Run(gate).call(WRITE, PAY), 2, WRITE, PAY)
    # RFC 8785: key order and the way a number is written do not change the call.
    allowed(run.call(WRITE, {"installments": 3, "amount": 100.0}))
    needs_approval(run.call(WRITE, PAY), 2, WRITE, PAY)
    run.approve(WRITE, PAY, seconds=-1)
    needs_approval(run.call(WRITE, PAY), 2, WRITE, PAY)


def test_one_of_concurrent_calls_wins_the_approval(gate: Gate) -> None:
    for _ in range(5):
        run = Run(gate)
        run.approve(WRITE, PAY)
        with ThreadPoolExecutor(8) as pool:
            codes = list(pool.map(lambda _, run=run: run.call(WRITE, PAY).status_code, range(8)))
        assert sorted(codes) == [200] + [403] * 7


def test_the_approval_is_spent_last(gate: Gate) -> None:
    run = Run(gate)
    run.approve(WRITE, PAY)
    denied(run.call(WRITE, PAY, scopes=["cards:read"]), None, "missing_scope")
    denied(run.call(WRITE, PAY, tools=[READ]), 1, "tool_not_allowed")
    assert run.spends() == 0
    allowed(run.call(WRITE, PAY))


def test_an_approval_that_cannot_be_spent_or_a_taint_that_cannot_be_set_denies(
    gate: Gate, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = Run(gate)
    run.approve(WRITE, PAY)
    monkeypatch.setattr(gate.platform, "broken", {"use", "taint"})
    denied(run.call(WRITE, PAY), None, "approval_state_unknown", 503)
    denied(run.call(EGRESS, PAGE), None, "taint_failed", 503)


def test_run_state_is_never_cached_for_a_write_or_egress(gate: Gate) -> None:
    run = Run(gate)
    allowed(run.call(EGRESS, PAGE))
    other = Run(gate)
    allowed(other.call(READ))
    gate.platform.tainted.add(other.id)  # another replica marked it
    needs_approval(other.call(EGRESS, PAGE), 3, EGRESS, PAGE)
    spent = other.spends()
    gate.platform.finished.add(other.id)
    other.approve(WRITE, PAY)
    denied(other.call(WRITE, PAY), None, "run_finished", 401)
    assert other.spends() == spent


def test_an_agent_the_bundle_does_not_know_is_503(gate: Gate, docket: Docket) -> None:
    claims = gate.platform.claims("unpublished-" + uuid.uuid4().hex[:6])
    grant = gate.grants.issue(claims, tools=[READ])
    denied(gate.check(READ, claims, grant), None, "policy_unavailable", 503)


def test_opa_down_is_503(
    tmp_path: Path, platform: Platform, docket: Docket, grants: Grants
) -> None:
    down = f"http://127.0.0.1:{free_port()}"
    with TestClient(create_app(settings(tmp_path, platform, docket.url, grants, down))) as client:
        response = Gate(client, platform, grants).check()
    denied(response, None, "policy_unavailable", 503)


def test_a_missing_bundle_denies_and_a_broken_new_one_leaves_the_old_active(
    tmp_path: Path,
    platform: Platform,
    docket: Docket,
    grants: Grants,
    bundle: bytes,
    keys: Path,
) -> None:
    forged = bundle_of(docket, signing_key(tmp_path, "forger"), {"level2-agent": "pilot"})
    store = Store()
    opa = Opa(tmp_path / "opa", keys.with_suffix(".pub"), store)
    try:
        with TestClient(
            create_app(settings(tmp_path, platform, docket.url, grants, opa.url))
        ) as client:
            gate = Gate(client, platform, grants)

            def read() -> Any:
                return Run(gate).call(READ)

            for store.data in (None, b"not a bundle", forged):
                time.sleep(11)  # longer than the longest polling delay
                assert not opa.activated()
                denied(read(), None, "policy_unavailable", 503)
            store.data = bundle
            opa.wait_for_bundle()
            allowed(read())
            for store.data in (b"not a bundle", forged):
                time.sleep(11)
                allowed(read())
    finally:
        opa.remove()
        store.stop()


def test_without_token_exchange_a_write_as_the_person_stays_closed(
    gate: Gate, tmp_path: Path
) -> None:
    path = tmp_path / "tools" / f"{WRITE}.yaml"
    definition = yaml.safe_load(path.read_text()) | {"acts_as": "user"}
    path.write_text(yaml.safe_dump(definition))
    settings_ = gate.client.app.state.settings
    for exchange in (False, True):
        config = settings_.model_copy(update={"token_exchange": exchange})
        with TestClient(create_app(config)) as client:
            run = Run(Gate(client, gate.platform, gate.grants))
            run.approve(WRITE, PAY)
            allowed(run.call(READ))
            if exchange:
                allowed(run.call(WRITE, PAY))
            else:
                denied(run.call(WRITE, PAY), None, "user_context_unavailable")
                assert run.spends() == 0
