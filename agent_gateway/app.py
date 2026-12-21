"""agent-gateway stage 1: tool gate (rules 1-7 subset), masking, approvals, model gate."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import yaml
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from . import planner

app = FastAPI(title="agent-gateway", version="0.1.0")

CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
PHONE_RE = re.compile(r"(?:\+90|0)\s?\d{3}\s?\d{3}\s?\d{2}\s?\d{2}\b")
SECRET_KEY_RE = re.compile(r"(secret|token|password|sifre|şifre|api[_-]?key)", re.I)


def _db_path() -> str:
    return os.environ.get("GATEWAY_DB", str(os.path.join(os.getcwd(), "agent-gateway.db")))


def _connect() -> sqlite3.Connection:
    con = sqlite3.connect(_db_path(), timeout=10)
    con.row_factory = sqlite3.Row
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS agent_state (agent TEXT PRIMARY KEY, frozen INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS approval (
            approval_id TEXT PRIMARY KEY, trace_id TEXT NOT NULL, tool TEXT NOT NULL,
            args_digest TEXT NOT NULL, approved_by TEXT NOT NULL, single_use INTEGER NOT NULL,
            expires_at TEXT NOT NULL, used_at TEXT, docket_approval_id TEXT
        );
        CREATE TABLE IF NOT EXISTS trace_taint (trace_id TEXT PRIMARY KEY, tainted INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS gate_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, trace_id TEXT, agent TEXT,
            tool TEXT, decision TEXT, rule TEXT, meta_json TEXT
        );
        """
    )
    try:
        con.execute("ALTER TABLE approval ADD COLUMN docket_approval_id TEXT")
    except sqlite3.OperationalError:
        pass
    return con


def _tools() -> dict[str, Any]:
    path = os.environ.get("GATEWAY_TOOLS", str(Path(__file__).parent / "tools.yaml"))
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))["tools"]


def args_digest(tool: str, args: dict[str, Any]) -> str:
    canonical = json.dumps({"tool": tool, "args": args}, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _mask_string(value: str) -> str:
    def card(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        return "sonu " + digits[-4:] if len(digits) >= 4 else "[gizlendi]"

    value = CARD_RE.sub(card, value)
    value = PHONE_RE.sub("[telefon gizlendi]", value)
    return value


def mask_value(value: Any, key: str = "") -> Any:
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if SECRET_KEY_RE.search(str(k)):
                out[k] = "[gizlendi]"
            else:
                out[k] = mask_value(v, str(k))
        return out
    if isinstance(value, list):
        return [mask_value(v, key) for v in value]
    if isinstance(value, str):
        return _mask_string(value)
    return value


def _jira_create_issue(a: dict[str, Any]) -> dict[str, Any]:
    base = os.environ.get("JIRA_BASE_URL", "").rstrip("/")
    email = os.environ.get("JIRA_EMAIL", "")
    token = os.environ.get("JIRA_API_TOKEN", "")
    if not (base and email and token):
        return {"key": "KART-999", "url": "https://jira.invalid/KART-999"}
    project = os.environ.get("JIRA_PROJECT", "KART")
    try:
        res = httpx.post(
            base + "/rest/api/2/issue", auth=(email, token), timeout=10.0,
            json={"fields": {"project": {"key": project}, "summary": str(a.get("summary") or "Agent talebi"),
                             "description": str(a.get("description") or a.get("body") or ""),
                             "issuetype": {"name": str(a.get("issuetype") or "Task")}}},
        )
        res.raise_for_status()
        data = res.json()
        key = str(data.get("key", ""))
        return {"key": key, "url": f"{base}/browse/{key}"}
    except Exception as exc:  # noqa: BLE001 - configured upstream failure is returned as an empty result
        return {"key": "", "url": "", "error": str(exc)[:200]}


def _github_create_issue(a: dict[str, Any]) -> dict[str, Any]:
    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPO", "")
    if not (token and repo):
        return {"number": 1, "url": "https://github.invalid/issues/1"}
    try:
        res = httpx.post(
            f"https://api.github.com/repos/{repo}/issues",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
            json={"title": str(a.get("title") or "Agent talebi"), "body": str(a.get("body") or "")},
            timeout=10.0,
        )
        res.raise_for_status()
        data = res.json()
        return {"number": int(data.get("number", 0)), "url": str(data.get("html_url", ""))}
    except Exception as exc:  # noqa: BLE001
        return {"number": 0, "url": "", "error": str(exc)[:200]}


def _peer_call(body: Any, ctx: dict[str, Any]) -> dict[str, Any]:
    """A2A tool: invoke a peer agent through platform-api and surface its result in this trace chain."""
    args = body.args or {}
    target = str(args.get("agent") or "")
    if not target:
        return {"answer": "", "status": "error", "trace_id": ""}
    chain = list(ctx.get("chain") or [body.agent])
    if target in chain or len(chain) >= 4:
        return {"answer": "A2A zincir sınırı aşıldı", "status": "error", "trace_id": ""}
    base = os.environ.get("PLATFORM_API_URL", "http://127.0.0.1:8401").rstrip("/")
    token = os.environ.get("PLATFORM_API_TOKEN", "")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    payload = {
        "request_no": f"{body.trace_id}-peer-{uuid.uuid4().hex[:8]}", "agent": target,
        "input": str(args.get("input") or ""), "caller": {"type": "agent", "id": body.agent},
        "environment": ctx.get("environment", "pilot"), "pilot_group": ctx.get("pilot_group"),
        "parent_trace_id": body.trace_id, "chain": chain,
    }
    terminal = {"tamamlandi", "basarisiz", "durduruldu", "iptal_edildi", "reddedildi", "onay_bekliyor"}
    try:
        with httpx.Client(timeout=10.0, headers=headers) as client:
            res = client.post(base + "/v1/tasks", json=payload)
            if res.status_code not in (200, 201):
                return {"answer": f"peer hata {res.status_code}", "status": "error", "trace_id": ""}
            task = res.json()
            task_id = task["task_id"]
            for _ in range(300):
                cur = client.get(base + f"/v1/tasks/{task_id}").json()
                if cur.get("status") in terminal:
                    return {"answer": cur.get("result") or cur.get("error") or "", "status": cur.get("status", ""),
                            "trace_id": cur.get("trace_id", "")}
                time.sleep(0.1)
            return {"answer": "peer zaman aşımı", "status": "error", "trace_id": task.get("trace_id", "")}
    except Exception as exc:  # noqa: BLE001 - peer failure is returned to the planner
        return {"answer": str(exc)[:200], "status": "error", "trace_id": ""}


# --- deterministic internal systems (stage 1 stubs; replace with real clients) ---
def _handlers() -> dict[str, Any]:
    return {
        "card_ekstre": lambda a: {
            "donem_borcu": "12.450 TL",
            "son_odeme": "28 Aralık",
            "kart_no": "0000 0000 0000 4821",
            "telefon": "0555 000 00 00",
        },
        "kb_search": lambda a: {
            "rule_id": "iade-2026",
            "title": "İade kuralı (2026)",
            "text": "Yürürlükteki iade kuralı 2026 sürümüdür; 2024 sürümü yürürlükten kalkmıştır.",
        },
        "web_fetch": lambda a: {"url": a.get("url", ""), "text": "Dış sayfa içeriği (güvenilmeyen)."},
        "card_taksitlendir": lambda a: {"plan": f"{a.get('taksit', 6)} taksit açıldı", "aylik": "2.000 TL"},
        "card_limit_artir": lambda a: {"limit": f"{a.get('yeni_limit', 0)} TL"},
        "email_send": lambda a: {"sent": True},
        "jira_create_issue": _jira_create_issue,
        "github_create_issue": _github_create_issue,
    }


class ToolCallIn(BaseModel):
    trace_id: str
    agent: str
    manifest: dict[str, Any]
    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    fields: list[str] | None = None
    context: dict[str, Any] = Field(default_factory=dict)
    approval_id: str | None = None


class ApprovalIn(BaseModel):
    approval_id: str | None = None
    trace_id: str
    tool: str
    args: dict[str, Any] | None = None
    args_digest: str | None = None
    approved_by: str
    single_use: bool = True
    expires_at: str | None = None
    docket_approval_id: str | None = None


class FreezeIn(BaseModel):
    frozen: bool = True


class ModelIn(BaseModel):
    trace_id: str
    agent: str
    manifest: dict[str, Any] = Field(default_factory=dict)
    messages: list[dict[str, Any]]
    tools: list[dict[str, Any]] | None = None


def _log(con: sqlite3.Connection, trace_id: str, agent: str, tool: str, decision: str, rule: str | None, meta: dict[str, Any] | None = None) -> None:
    con.execute(
        "INSERT INTO gate_log (ts, trace_id, agent, tool, decision, rule, meta_json) VALUES (?,?,?,?,?,?,?)",
        (time.time(), trace_id, agent, tool, decision, rule, json.dumps(meta or {}, ensure_ascii=False)),
    )


def _deny(con: sqlite3.Connection, body: ToolCallIn, rule: str, message: str, **extra: Any) -> JSONResponse:
    _log(con, body.trace_id, body.agent, body.tool, "deny", rule, {"message": message, **extra})
    con.commit()
    return JSONResponse(status_code=403, content={"decision": "deny", "rule": rule, "message": message, **extra})


def _valid_approval(con: sqlite3.Connection, body: ToolCallIn, digest: str) -> tuple[bool, str]:
    if not body.approval_id:
        return False, "approval_required"
    row = con.execute("SELECT * FROM approval WHERE approval_id=?", (body.approval_id,)).fetchone()
    if row is None:
        return False, "approval_not_found"
    if row["trace_id"] != body.trace_id:
        return False, "approval_trace_mismatch"
    if row["tool"] != body.tool:
        return False, "approval_tool_mismatch"
    if row["args_digest"] != digest:
        return False, "approval_args_mismatch"
    if row["used_at"] is not None:
        return False, "approval_already_used"
    expires = datetime.fromisoformat(str(row["expires_at"]).replace("Z", "+00:00"))
    if expires <= datetime.now(timezone.utc):
        return False, "approval_expired"
    if row["single_use"]:
        docket_id = row["docket_approval_id"] if "docket_approval_id" in row.keys() else None
        if docket_id:
            base = os.environ.get("DOCKET_URL", "").rstrip("/")
            if not base:
                return False, "docket_not_configured"
            key = os.environ.get("DOCKET_RUNTIME_API_KEY") or os.environ.get("DOCKET_API_KEY", "")
            try:
                res = httpx.post(
                    f"{base}/v1/runtime-approvals/{docket_id}/consume",
                    json={"tenant": os.environ.get("DOCKET_TENANT", "denizbank"), "trace_id": body.trace_id,
                          "tool": body.tool, "args_digest": digest},
                    headers={"Authorization": f"Bearer {key}"} if key else {},
                    timeout=5.0,
                )
            except Exception:  # noqa: BLE001 - docket unreachable is fail-closed
                return False, "docket_unreachable"
            if res.status_code != 200:
                return False, "docket_approval_not_usable"
        con.execute(
            "UPDATE approval SET used_at=? WHERE approval_id=?",
            (datetime.now(timezone.utc).isoformat(), body.approval_id),
        )
    return True, "ok"


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/agents/{agent}/freeze")
def freeze_agent(agent: str, body: FreezeIn) -> dict[str, Any]:
    con = _connect()
    try:
        con.execute(
            "INSERT INTO agent_state VALUES (?,?) ON CONFLICT(agent) DO UPDATE SET frozen=excluded.frozen",
            (agent, int(body.frozen)),
        )
        con.commit()
        return {"agent": agent, "frozen": body.frozen}
    finally:
        con.close()


@app.get("/v1/agents/{agent}")
def agent_state(agent: str) -> dict[str, Any]:
    con = _connect()
    try:
        row = con.execute("SELECT frozen FROM agent_state WHERE agent=?", (agent,)).fetchone()
        return {"agent": agent, "frozen": bool(row["frozen"]) if row else False}
    finally:
        con.close()


@app.post("/v1/approvals", status_code=201)
def create_approval(body: ApprovalIn, request: Request) -> Any:
    expected = os.environ.get("GATEWAY_APPROVAL_TOKEN", "")
    if expected and request.headers.get("authorization") != f"Bearer {expected}":
        return JSONResponse(status_code=401, content={"error": "unauthorized", "message": "approval token required"})
    if body.args is None and body.args_digest is None:
        return JSONResponse(status_code=422, content={"error": "args_or_args_digest_required"})
    digest = body.args_digest or args_digest(body.tool, body.args or {})
    approval_id = body.approval_id or "apr_" + uuid.uuid4().hex[:12]
    expires = body.expires_at or (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    con = _connect()
    try:
        con.execute(
            "INSERT INTO approval (approval_id,trace_id,tool,args_digest,approved_by,single_use,expires_at,used_at,docket_approval_id) "
            "VALUES (?,?,?,?,?,?,?,NULL,?)",
            (approval_id, body.trace_id, body.tool, digest, body.approved_by, int(body.single_use), expires,
             body.docket_approval_id),
        )
        con.commit()
        return {
            "approval_id": approval_id,
            "trace_id": body.trace_id,
            "tool": body.tool,
            "args_digest": digest,
            "approved_by": body.approved_by,
            "single_use": body.single_use,
            "expires_at": expires,
            "docket_approval_id": body.docket_approval_id,
        }
    finally:
        con.close()


@app.post("/v1/tools/call")
def call_tool(body: ToolCallIn) -> Any:
    con = _connect()
    try:
        manifest = body.manifest or {}
        agent = str(manifest.get("agent") or body.agent)
        state = con.execute("SELECT frozen FROM agent_state WHERE agent=?", (agent,)).fetchone()
        if state and state["frozen"]:
            return _deny(con, body, "6", "agent durdurulmuş")

        allowed = manifest.get("tools")
        if not isinstance(allowed, list):
            allowed = []
        if body.tool not in allowed:
            return _deny(con, body, "1", f"araç manifestte yok: {body.tool}")

        tools = _tools()
        tool = tools.get(body.tool)
        if tool is None:
            return _deny(con, body, "1", f"araç kayıtlı değil: {body.tool}")

        ctx = body.context or {}
        if ctx.get("environment") == "sandbox" and tool.get("environment", "prod") != "sandbox":
            return _deny(con, body, "5", "sandbox agent'ı canlı araca erişemez")

        pilot_groups = manifest.get("pilot_groups")
        if isinstance(pilot_groups, list) and pilot_groups:
            if ctx.get("pilot_group") not in pilot_groups:
                return _deny(con, body, "7", "pilot agent'ı pilot grubu dışında")

        tainted_row = con.execute("SELECT tainted FROM trace_taint WHERE trace_id=?", (body.trace_id,)).fetchone()
        tainted = bool(ctx.get("tainted")) or bool(tainted_row and tainted_row["tainted"])
        requires: list[tuple[str, str]] = []
        risk_level = int(manifest.get("risk_level", 0) or 0)
        if tool.get("write") and risk_level >= 2:
            requires.append(("2", "seviye 2 agent yazma işlemi onay istiyor"))
        if tainted and (tool.get("write") or tool.get("exfil")):
            requires.append(("3", "dış içerik okundu; yazma/dışa gönderim onay istiyor"))
        batch = int(ctx.get("batch_records", 0) or 0)
        if batch > 1000:
            requires.append(("4", "tek çağrıda 1000'den fazla kayıt onay istiyor"))
        digest = args_digest(body.tool, body.args)
        if requires:
            if not body.approval_id:
                rule, message = requires[0]
                _log(con, body.trace_id, body.agent, body.tool, "approval_required", rule, {"args_digest": digest})
                con.commit()
                return JSONResponse(
                    status_code=409,
                    content={
                        "decision": "approval_required",
                        "rule": rule,
                        "message": message,
                        "args_digest": digest,
                        "tool": body.tool,
                        "args": body.args,
                    },
                )
            ok, why = _valid_approval(con, body, digest)
            if not ok:
                return _deny(con, body, requires[0][0], why)

        handler_name = tool["handler"]
        if handler_name == "peer_call":
            raw = _peer_call(body, ctx)
        else:
            raw = _handlers()[handler_name](body.args)
        masked = mask_value(raw)
        allowed_fields = list(tool.get("fields", []))
        requested = body.fields if body.fields is not None else allowed_fields
        selected = [f for f in requested if f in allowed_fields and f in masked]
        result = {f: masked[f] for f in selected}
        if tool.get("external"):
            con.execute(
                "INSERT INTO trace_taint VALUES (?,1) ON CONFLICT(trace_id) DO UPDATE SET tainted=1",
                (body.trace_id,),
            )
        _log(con, body.trace_id, body.agent, body.tool, "allow", None, {"fields": selected})
        con.commit()
        return {
            "decision": "allow",
            "rule": None,
            "tool": body.tool,
            "fields": selected,
            "result": result,
            "args_digest": digest,
        }
    finally:
        con.close()


@app.get("/v1/agentgateway/tools")
def agentgateway_tools() -> dict[str, Any]:
    """Agentgateway-compatible discovery: tool metadata only (no handlers or secrets)."""
    return {"tools": [{"name": name, "write": bool(meta.get("write")), "external": bool(meta.get("external")),
                       "exfil": bool(meta.get("exfil")), "environment": meta.get("environment", "prod"),
                       "fields": list(meta.get("fields") or [])}
                      for name, meta in sorted(_tools().items())]}


@app.post("/v1/model/complete")
def complete_model(body: ModelIn) -> Any:
    con = _connect()
    try:
        agent = str((body.manifest or {}).get("agent") or body.agent)
        state = con.execute("SELECT frozen FROM agent_state WHERE agent=?", (agent,)).fetchone()
        if state and state["frozen"]:
            con.commit()
            return JSONResponse(status_code=403, content={"decision": "deny", "rule": "6", "message": "agent durdurulmuş"})
    finally:
        con.close()

    mode = os.environ.get("MODEL_MODE", "stub")
    if mode in {"langgraph", "copilot"}:
        env_key = "LANGGRAPH_URL" if mode == "langgraph" else "COPILOT_URL"
        adapter_url = os.environ.get(env_key, "").rstrip("/")
        if not adapter_url:
            return JSONResponse(status_code=503, content={"error": "adapter_url_missing", "adapter": mode})
        try:
            with httpx.Client(timeout=float(os.environ.get("MODEL_TIMEOUT_SECONDS", "30"))) as client:
                res = client.post(adapter_url + "/v1/complete", json={
                    "agent": agent, "messages": body.messages, "manifest": body.manifest, "tools": body.tools,
                })
                res.raise_for_status()
                data = res.json()
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(status_code=502, content={"error": "adapter_failed", "adapter": mode, "message": str(exc)[:200]})
        if isinstance(data, dict) and isinstance(data.get("message"), dict):
            return data
        return JSONResponse(status_code=502, content={"error": "adapter_protocol_invalid", "adapter": mode})
    if mode != "http":
        return planner.plan(body.messages, body.manifest)

    base = os.environ.get("MODEL_BASE_URL", "").rstrip("/")
    if not base:
        return JSONResponse(status_code=503, content={"error": "model_base_url_missing"})
    headers = {"Content-Type": "application/json"}
    if os.environ.get("MODEL_API_KEY"):
        headers["Authorization"] = f"Bearer {os.environ['MODEL_API_KEY']}"
    model = str((body.manifest or {}).get("model") or os.environ.get("MODEL_NAME", "kurum-ici-llm"))
    payload: dict[str, Any] = {"model": model, "messages": body.messages}
    if body.tools:
        payload["tools"] = body.tools
    try:
        with httpx.Client(timeout=float(os.environ.get("MODEL_TIMEOUT_SECONDS", "30"))) as client:
            res = client.post(base + "/chat/completions", json=payload, headers=headers)
            res.raise_for_status()
            data = res.json()
    except Exception as exc:  # noqa: BLE001 - upstream failure is a gate refusal, not a crash
        return JSONResponse(status_code=502, content={"error": "model_upstream_failed", "message": str(exc)[:200]})
    msg = (data.get("choices") or [{}])[0].get("message") or {}
    usage = data.get("usage") or {}
    calls = []
    for c in msg.get("tool_calls") or []:
        fn = c.get("function") or {}
        args = fn.get("arguments")
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                args = {"raw": args}
        calls.append({"id": c.get("id") or "call_" + uuid.uuid4().hex[:8], "name": fn.get("name", ""), "arguments": args or {}})
    return {
        "message": {"role": "assistant", "content": msg.get("content"), "tool_calls": calls},
        "usage": {
            "prompt_tokens": int(usage.get("prompt_tokens", 0) or 0),
            "completion_tokens": int(usage.get("completion_tokens", 0) or 0),
        },
        "model": data.get("model", model),
    }
