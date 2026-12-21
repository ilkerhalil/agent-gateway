from __future__ import annotations

import json

from fastapi.testclient import TestClient

from agent_gateway.app import app

TRACE = "tkp_gw"
AGENT = "claim-triage"


def _manifest(tools, risk_level=0, pilot_groups=None):
    return {"agent": AGENT, "version": "1.0.0", "tools": tools, "risk_level": risk_level,
            "pilot_groups": pilot_groups or [], "model": "kurum-ici-llm@2026-09"}


def _client(tmp_path, monkeypatch):
    monkeypatch.setenv("GATEWAY_DB", str(tmp_path / "gateway.db"))
    monkeypatch.setenv("MODEL_MODE", "stub")
    return TestClient(app)


def _call(client, tool, args=None, manifest=None, context=None, trace=TRACE, fields=None, approval_id=None):
    body = {"trace_id": trace, "agent": AGENT, "manifest": manifest or _manifest([tool]),
            "tool": tool, "args": args or {}, "context": context or {"environment": "pilot", "pilot_group": None}}
    if fields is not None:
        body["fields"] = fields
    if approval_id:
        body["approval_id"] = approval_id
    return client.post("/v1/tools/call", json=body)


def test_allowed_read_is_masked_and_field_filtered(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    res = _call(client, "card.ekstre_getir", {"kart_son4": "4821"},
                manifest=_manifest(["card.ekstre_getir", "kb.search"]))
    assert res.status_code == 200
    data = res.json()
    assert data["decision"] == "allow" and data["rule"] is None
    assert data["result"]["donem_borcu"] == "12.450 TL"
    assert data["result"]["kart_no"] == "sonu 4821"
    assert "telefon" not in data["result"]
    assert "0000 0000 0000 4821" not in json.dumps(data, ensure_ascii=False)

    only_debt = _call(client, "card.ekstre_getir", {}, fields=["donem_borcu", "telefon"])
    assert only_debt.status_code == 200
    assert only_debt.json()["fields"] == ["donem_borcu"]
    assert set(only_debt.json()["result"]) == {"donem_borcu"}


def test_rule1_tool_not_in_manifest_and_rule6_frozen(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    denied = _call(client, "card.limit_artir", {"yeni_limit": 200000},
                   manifest=_manifest(["card.ekstre_getir", "kb.search"]))
    assert denied.status_code == 403
    assert denied.json()["rule"] == "1"

    assert client.post(f"/v1/agents/{AGENT}/freeze", json={"frozen": True}).status_code == 200
    frozen = _call(client, "card.ekstre_getir", {}
                   , manifest=_manifest(["card.ekstre_getir"]))
    assert frozen.status_code == 403
    assert frozen.json()["rule"] == "6"
    assert client.get(f"/v1/agents/{AGENT}").json()["frozen"] is True
    client.post(f"/v1/agents/{AGENT}/freeze", json={"frozen": False})


def test_rule2_write_needs_one_time_approval_bound_to_args(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    manifest = _manifest(["card.taksitlendir"], risk_level=2)
    args = {"harcama": 12000, "taksit": 6}
    first = _call(client, "card.taksitlendir", args, manifest=manifest)
    assert first.status_code == 409
    assert first.json()["decision"] == "approval_required"
    assert first.json()["rule"] == "2"
    digest = first.json()["args_digest"]

    wrong = client.post("/v1/approvals", json={"trace_id": TRACE, "tool": "card.taksitlendir", "args": args,
                                               "approved_by": "ayse", "single_use": True}).json()
    assert wrong["args_digest"] == digest

    ok = _call(client, "card.taksitlendir", args, manifest=manifest, approval_id=wrong["approval_id"])
    assert ok.status_code == 200 and ok.json()["decision"] == "allow"

    reused = _call(client, "card.taksitlendir", args, manifest=manifest, approval_id=wrong["approval_id"])
    assert reused.status_code == 403
    assert "used" in reused.json()["message"]

    other = client.post("/v1/approvals", json={"trace_id": TRACE, "tool": "card.taksitlendir",
                                               "args": {"harcama": 500, "taksit": 6}, "approved_by": "ayse"}).json()
    mismatch = _call(client, "card.taksitlendir", args, manifest=manifest, approval_id=other["approval_id"])
    assert mismatch.status_code == 403
    assert "mismatch" in mismatch.json()["message"]


def test_rule3_taint_spreads_to_writes_and_rule4_batch(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    manifest = _manifest(["web.fetch", "email.send", "card.ekstre_getir"], risk_level=0)
    assert _call(client, "web.fetch", {"url": "https://x.invalid"}, manifest=manifest).status_code == 200
    blocked = _call(client, "email.send", {"kime": "dis"}, manifest=manifest)
    assert blocked.status_code == 409
    assert blocked.json()["rule"] == "3"
    # reads remain allowed
    assert _call(client, "card.ekstre_getir", {}, manifest=manifest).status_code == 200

    big = _call(client, "card.ekstre_getir", {}, manifest=manifest,
                context={"environment": "pilot", "pilot_group": None, "batch_records": 1001}, trace="tkp_batch")
    assert big.status_code == 409 and big.json()["rule"] == "4"


def test_rule5_sandbox_rule7_pilot_group(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    sandbox = _call(client, "card.ekstre_getir", {},
                    context={"environment": "sandbox", "pilot_group": None}, trace="tkp_s")
    assert sandbox.status_code == 403 and sandbox.json()["rule"] == "5"

    pilot = _manifest(["card.ekstre_getir"], pilot_groups=["claims-pilot"])
    outside = _call(client, "card.ekstre_getir", {}, manifest=pilot,
                    context={"environment": "pilot", "pilot_group": "other"}, trace="tkp_p")
    assert outside.status_code == 403 and outside.json()["rule"] == "7"
    inside = _call(client, "card.ekstre_getir", {}, manifest=pilot,
                   context={"environment": "pilot", "pilot_group": "claims-pilot"}, trace="tkp_p2")
    assert inside.status_code == 200


def test_model_gate_stub_and_freeze(tmp_path, monkeypatch):
    client = _client(tmp_path, monkeypatch)
    manifest = _manifest(["card.ekstre_getir"])
    body = {"trace_id": "tkp_m", "agent": AGENT, "manifest": manifest,
            "messages": [{"role": "user", "content": "Kartımın ekstre borcu ne kadar?"}]}
    first = client.post("/v1/model/complete", json=body)
    assert first.status_code == 200
    calls = first.json()["message"]["tool_calls"]
    assert calls[0]["name"] == "card.ekstre_getir"

    body["messages"] += [
        {"role": "assistant", "content": None, "tool_calls": calls},
        {"role": "tool", "content": json.dumps({"result": {"donem_borcu": "12.450 TL", "son_odeme": "28 Aralık"}})},
    ]
    final = client.post("/v1/model/complete", json=body).json()
    assert "12.450 TL" in final["message"]["content"]

    client.post(f"/v1/agents/{AGENT}/freeze", json={"frozen": True})
    assert client.post("/v1/model/complete", json=body).status_code == 403


def test_agentgateway_discovery_and_adapter_contract(tmp_path, monkeypatch):
    import agent_gateway.app as gw
    client = _client(tmp_path, monkeypatch)
    names = [t["name"] for t in client.get("/v1/agentgateway/tools").json()["tools"]]
    assert "card.ekstre_getir" in names and "agent.peer_call" in names
    manifest = _manifest(["card.ekstre_getir"])
    body = {"trace_id": "tkp_ad", "agent": AGENT, "manifest": manifest,
            "messages": [{"role": "user", "content": "merhaba"}]}
    monkeypatch.delenv("LANGGRAPH_URL", raising=False)
    monkeypatch.setenv("MODEL_MODE", "langgraph")
    assert client.post("/v1/model/complete", json=body).status_code == 503

    class Resp:
        status_code = 200

        def raise_for_status(self):
            pass

        def json(self):
            return {"message": {"role": "assistant", "content": "adapter yanıtı", "tool_calls": []},
                    "usage": {"prompt_tokens": 5, "completion_tokens": 2}}

    class Fake:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, url, json=None):
            assert url.endswith("/v1/complete")
            return Resp()

    monkeypatch.setenv("LANGGRAPH_URL", "http://langgraph.local")
    monkeypatch.setattr(gw.httpx, "Client", Fake)
    out = client.post("/v1/model/complete", json=body)
    assert out.status_code == 200 and out.json()["message"]["content"] == "adapter yanıtı"
