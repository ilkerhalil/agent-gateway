"""Through the real agentgateway: two tool servers, approvals, and the box's other paths."""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any

import httpx
import pytest
from platform_contracts import args_digest

from gateway_stack import DEVTOOLS_KEY, READ, TOOL_KEY, Stack, rpc_body
from git_server import GIT_CREDENTIAL, git
from support import SCOPES

WRITE = "card.create_installment"
JIRA = "jira.get_issue"


def test_both_tool_servers_behind_one_list_with_catalog_names_and_own_keys(stack: Stack) -> None:
    claims = stack.platform.claims()
    listed = httpx.post(
        f"{stack.gateway.url}/mcp",
        headers=stack.headers(claims, tools=[READ, JIRA]),
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        timeout=20,
    )
    names = [t["name"] for t in rpc_body(listed)["result"]["tools"]]
    assert {READ, WRITE, JIRA} <= set(names) and len(names) == len(set(names))

    before = (len(stack.upstream.seen), len(stack.devtools.seen))
    received = len(stack.received())
    trace_id = uuid.uuid4().hex
    response = stack.call(
        JIRA,
        {"key": "ABC-1"},
        claims=claims,
        tools=[JIRA],
        traceparent=f"00-{trace_id}-{'1' * 16}-01",
    )
    assert response.status_code == 200, response.text
    result = rpc_body(response)["result"]
    assert json.loads(result["content"][0]["text"]) == {"key": "ABC-1", "summary": "from devtools"}
    assert stack.received()[received:] == []  # the card server ran nothing
    assert claims["run_id"] in stack.platform.tainted  # external text
    card = stack.call(READ)
    assert card.status_code == 200 and "period_debt" in card.text

    cards = [h for h in stack.upstream.seen[before[0] :] if h[":path"] == "/mcp"]
    dev = stack.devtools.seen[before[1] :]
    assert cards and dev
    assert {h["authorization"] for h in cards} == {f"Bearer {TOOL_KEY}"}
    assert {h["authorization"] for h in dev} == {f"Bearer {DEVTOOLS_KEY}"}
    assert all("x-agent-grant" not in h for h in cards + dev)
    assert any(h.get("x-run-id") == claims["run_id"] for h in dev)


def test_approval_required_reaches_the_caller_and_one_approval_opens_one_call(
    stack: Stack,
) -> None:
    claims = stack.platform.claims()
    arguments = {"amount": 1250.5, "installments": 3}

    def pay(values: dict[str, Any]) -> httpx.Response:
        return stack.call(WRITE, values, claims=claims, tools=[WRITE])

    def refused(values: dict[str, Any]) -> None:
        response = pay(values)
        assert response.status_code == 403, response.text
        error = response.json()["error"]
        assert (error["code"], error["rule"]) == ("approval_required", 2)
        assert error["run_id"] == claims["run_id"]
        # The digest the gateway computed is the one platform-api will compute.
        assert error["details"] == {"tool": WRITE, "args_digest": args_digest(WRITE, values)}

    refused(arguments)
    refused({"amount": 100, "installments": 12})
    stack.platform.approve(claims["run_id"], WRITE, arguments)
    refused({"amount": 9999.5, "installments": 3})
    before = stack.received().count(WRITE)
    assert pay(arguments).status_code == 200
    assert stack.received().count(WRITE) == before + 1
    refused(arguments)
    assert stack.received().count(WRITE) == before + 1


def test_box_platform_paths_are_the_own_run_only(stack: Stack) -> None:
    claims = stack.platform.claims()
    auth = {"authorization": f"Bearer {stack.platform.token(claims)}"}
    base = f"{stack.gateway.url}/platform/v1/runs"
    own, other = f"{base}/{claims['run_id']}", f"{base}/run_{'0' * 32}"
    step = uuid.uuid4().hex
    opened = [
        ("POST", ":suspend"),
        ("PUT", f"/checkpoints/{step}?ns="),
        ("PUT", f"/checkpoints/{step}/writes/{uuid.uuid4()}?ns="),
        ("GET", "/checkpoints?ns=&checkpoint_id="),
    ]
    for method, path in opened:
        assert httpx.request(method, own + path, headers=auth).status_code == 200, path
        assert httpx.request(method, other + path, headers=auth).status_code == 403, path
    big = httpx.put(own + f"/checkpoints/{step}", headers=auth, content=b"x" * 5_900_000)
    assert big.status_code == 200 and big.json() == {"bytes": 5_900_000}
    reached = len(stack.platform.box_calls)
    huge = httpx.put(own + f"/checkpoints/{step}", headers=auth, content=b"x" * 7_000_000)
    assert huge.status_code >= 400
    for method, path in (
        ("POST", ":taint"),
        ("POST", "/approvals:use"),
        ("GET", ":suspend"),
        ("GET", "/active"),
        ("POST", "/checkpoints"),
        ("DELETE", f"/checkpoints/{step}"),
        ("PUT", "/checkpoints/a/writes/b/c"),
        ("PUT", "/checkpoints/..%2F..%2Fapprovals:use"),
        ("GET", "/checkpoints/../approvals:use"),
    ):
        assert httpx.request(method, own + path, headers=auth).status_code in (403, 404), path
    approvals = f"{stack.gateway.url}/platform/v1/approvals"
    assert httpx.get(approvals, headers=auth).status_code == 403
    assert len(stack.platform.box_calls) == reached
    assert claims["run_id"] not in stack.platform.tainted


def test_content_is_write_only_and_the_own_run_only(stack: Stack) -> None:
    claims = stack.platform.claims()
    auth = {
        "authorization": f"Bearer {stack.platform.token(claims)}",
        "x-agent-grant": "not-for-the-store",
    }
    base = f"{stack.gateway.url}/content/v1/runs"
    own = f"{base}/{claims['run_id']}/steps"
    before = len(stack.content.seen)
    for part in ("input", "tools", "output", "arguments", "result"):
        response = httpx.put(f"{own}/s-1.a:b_c/{part}", headers=auth, content=b"{}")
        assert response.status_code == 200, (part, response.text)
    sent = stack.content.seen[before:]
    assert sent[0][":path"] == f"/v1/runs/{claims['run_id']}/steps/s-1.a:b_c/input"
    assert all("x-agent-grant" not in h for h in sent)
    assert all(h["authorization"] == auth["authorization"] for h in sent)
    for method, url in (
        ("GET", f"{own}/s1/input"),
        ("GET", own),
        ("POST", f"{own}/s1/input"),
        ("DELETE", f"{own}/s1/input"),
        ("PUT", f"{own}/s1/other"),
        ("PUT", f"{own}/{'s' * 129}/input"),
        ("PUT", f"{base}/run_{'0' * 32}/steps/s1/input"),
    ):
        assert httpx.request(method, url, headers=auth).status_code == 403, (method, url)
    big = httpx.put(f"{own}/s2/input", headers=auth, content=b"x" * 7_900_000)
    assert big.status_code == 200 and big.json() == {"bytes": 7_900_000}
    assert httpx.put(f"{own}/s3/input", headers=auth, content=b"x" * 9_000_000).status_code >= 400
    assert httpx.put(f"{own}/s1/input", content=b"{}").status_code == 401
    assert len(stack.content.seen) == before + 6


def test_git_clone_fetch_and_push_of_the_granted_repository(
    stack: Stack, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    claims = stack.platform.claims()
    grant = stack.grants.issue(claims, tools=[READ], scopes=["repo:acme/widgets"])
    token = stack.platform.token(claims)
    url = f"{stack.gateway.url}/git/acme/widgets.git"
    with_box = (
        "-c", f"http.extraHeader=Authorization: Bearer {token}",
        "-c", f"http.extraHeader=x-agent-grant: {grant}",
        "-c", "http.extraHeader=x-run-id: run_forged",
    )  # fmt: skip
    work = tmp_path / "work"
    before = len(stack.git.seen)
    git(*with_box, "clone", url, str(work))
    assert (work / "README").read_text() == "synthetic\n"

    # Large enough for git to stream it in chunks.
    (work / "blob").write_bytes(os.urandom(3_000_000))
    git("add", ".", cwd=work)
    git("commit", "-m", "change", cwd=work)
    with pytest.raises(RuntimeError, match="refused: refs/heads/main"):
        git(*with_box, "push", "origin", "HEAD:main", cwd=work)
    git(*with_box, "push", "origin", f"HEAD:agent/{claims['run_id']}", cwd=work)
    git(*with_box, "fetch", "origin", cwd=work)
    assert f"refs/heads/agent/{claims['run_id']}" in stack.git.branches()

    for headers in stack.git.seen[before:]:
        assert headers["authorization"] == f"Basic {GIT_CREDENTIAL}"
        assert headers["x-run-id"] == claims["run_id"]
        assert "x-agent-grant" not in headers and token not in json.dumps(headers)


def test_git_refusals(stack: Stack, monkeypatch: pytest.MonkeyPatch) -> None:
    claims = stack.platform.claims()
    scopes = ["repo:acme/widgets"]
    good = stack.headers(claims, grant=stack.grants.issue(claims, tools=[READ], scopes=scopes))
    refs = "info/refs?service=git-upload-pack"
    base = f"{stack.gateway.url}/git"
    url = f"{base}/acme/widgets.git/{refs}"
    assert httpx.get(url, headers=good).status_code == 200
    reached = len(stack.git.seen)

    def status(target: str, headers: dict[str, str], method: str = "GET") -> int:
        return httpx.request(method, target, headers=headers, timeout=20).status_code

    bare = {k: v for k, v in good.items() if k != "x-agent-grant"}
    assert status(url, {}) == 401
    assert status(url, bare) == 403
    assert status(f"{base}/acme/other.git/{refs}", good) == 403
    # Through the gateway: a repository whose name contains ".git" is not mistaken for another.
    for name, granted in (("site.github.io", "org/sitehub.io"), ("a.gitb", "org/ab")):
        narrow = stack.grants.issue(claims, tools=[READ], scopes=[f"repo:{granted}"])
        headers = stack.headers(claims, grant=narrow)
        assert status(f"{base}/org/{name}.git/{refs}", headers) == 403, name
    assert status(f"{base}/acme/widgets.git/HEAD", good) == 403
    assert status(f"{base}/acme/widgets.git/objects/info/packs", good) == 403
    assert status(f"{base}/acme/widgets.git/git-upload-archive", good, "POST") == 403
    assert status(f"{base}/acme/widgets.git/git-receive-pack", good) == 403
    assert status(f"{base}/../widgets.git/{refs}", good) in (403, 404)
    finished = stack.platform.claims()
    stack.platform.finished.add(finished["run_id"])
    grant = stack.grants.issue(finished, tools=[READ], scopes=scopes)
    assert status(url, stack.headers(finished, grant=grant)) == 401
    monkeypatch.setattr(stack.platform, "down", True)
    assert status(url, good) == 503
    assert len(stack.git.seen) == reached


def test_one_agent_calls_another(stack: Stack) -> None:
    claims = stack.platform.claims("claim-triage")
    scopes = [*SCOPES, "agent:call"]
    grant = stack.grants.issue(claims, tools=["agent.peer_call"], scopes=scopes)
    arguments = {"agent": "statement-summary", "input": "Son ekstre ne kadar?"}
    response = stack.call("agent.peer_call", arguments, claims=claims, grant=grant)
    assert response.status_code == 200 and "cevap" in response.text, response.text
    run = claims["run_id"]
    # The caller's scopes are stored before the child is asked for; the answer is untrusted.
    assert stack.platform.ceilings[run] == sorted(scopes)
    asked = [(r, body["agent"]) for r, body in stack.platform.children]
    assert asked == [(run, "statement-summary")]
    assert run in stack.platform.tainted
