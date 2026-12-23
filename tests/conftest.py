from collections.abc import Iterator

import pytest

from gateway_stack import Stack
from policy_stack import Opa, Store, bundle_of, signing_key
from support import Docket, Grants, Platform, Served

# Tools of agent-catalog; card.delete_all has no definition anywhere.
TOOLS = [
    "card.get_statement", "card.create_installment", "kb.search", "web.fetch",
    "agent.peer_call", "card.delete_all", "jira.get_issue",
]  # fmt: skip


@pytest.fixture(scope="session")
def docket(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Docket]:
    server = Docket(tmp_path_factory.mktemp("docket"))
    yield server
    server.stop()


@pytest.fixture(scope="session")
def platform() -> Iterator[Platform]:
    fake = Platform()
    served = Served(fake.app)
    fake.url = served.url  # type: ignore[attr-defined]
    yield fake
    served.stop()


@pytest.fixture(scope="session")
def grants(tmp_path_factory: pytest.TempPathFactory) -> Grants:
    return Grants(tmp_path_factory.mktemp("grants"))


@pytest.fixture(scope="session")
def rules(docket: Docket, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """URL of an OPA holding the bundle of the agents the gate tests use."""
    directory = tmp_path_factory.mktemp("rules")
    agents = ("statement-summary", "claim-triage", "gate-frozen", "gate-scoped", "e2e-frozen")
    for agent in agents:
        docket.publish(agent, TOOLS)
    key = signing_key(directory, "bundle")
    store = Store(bundle_of(docket, key, dict.fromkeys(agents, "pilot")))
    opa = Opa(directory / "opa", key.with_suffix(".pub"), store)
    opa.wait_for_bundle()
    yield opa.url
    opa.remove()
    store.stop()


@pytest.fixture(scope="session")
def stack(
    tmp_path_factory: pytest.TempPathFactory,
    platform: Platform,
    docket: Docket,
    grants: Grants,
    rules: str,
) -> Iterator[Stack]:
    """The tool gate as deployed, shared by the gateway tests."""
    result = Stack(tmp_path_factory.mktemp("gateway"), platform, docket, grants, rules)
    yield result
    result.stop()
