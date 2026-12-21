"""Deterministic model planner for local demos and tests (MODEL_MODE=stub).

It behaves like a tiny tool-calling model: first turn returns a tool call for
recognised intents, then turns the tool result into a short Turkish answer.
It is intentionally not an LLM; set MODEL_MODE=http and MODEL_BASE_URL to use
an OpenAI-compatible endpoint (LiteLLM/vLLM) through the same gate.
"""

from __future__ import annotations

import json
import uuid
from typing import Any


def _final(content: str) -> dict[str, Any]:
    return {
        "message": {"role": "assistant", "content": content, "tool_calls": []},
        "usage": {"prompt_tokens": 120, "completion_tokens": 40},
    }


def _tool_call(name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {
        "message": {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {"id": "call_" + uuid.uuid4().hex[:8], "name": name, "arguments": args}
            ],
        },
        "usage": {"prompt_tokens": 140, "completion_tokens": 20},
    }


def _parse_tool_content(content: str) -> dict[str, Any]:
    try:
        data = json.loads(content)
        return data if isinstance(data, dict) else {}
    except (ValueError, TypeError):
        return {}


def plan(messages: list[dict[str, Any]], manifest: dict[str, Any]) -> dict[str, Any]:
    user_text = ""
    for m in reversed(messages):
        if m.get("role") == "user":
            user_text = str(m.get("content", ""))
            break
    last = messages[-1] if messages else {}
    if last.get("role") == "tool":
        payload = _parse_tool_content(str(last.get("content", "")))
        if payload.get("decision") == "deny":
            return _final(f"Bu işlemi yapamam: {payload.get('message', 'izin yok')}")
        result = payload.get("result") or {}
        if isinstance(result, dict) and "answer" in result:
            return _final(f"Uzman yanıtı: {result['answer']}")
        if isinstance(result, dict) and "donem_borcu" in result:
            return _final(f"Ekstre borcunuz {result['donem_borcu']}, son ödeme {result['son_odeme']}.")
        if isinstance(result, dict) and "text" in result:
            return _final(f"Kural: {result['text']}")
        if isinstance(result, dict) and "plan" in result:
            return _final(f"Taksit planı açıldı: aylık {result.get('aylik', result['plan'])}.")
        if isinstance(result, dict) and "sent" in result:
            return _final("E-posta gönderildi.")
        if isinstance(result, dict) and "key" in result:
            return _final(f"Jira işi açıldı: {result['key']}")
        return _final("İşlem tamamlandı.")

    lowered = user_text.lower()
    if "danış" in lowered or "danis" in lowered or "uzman" in lowered:
        child_text = user_text.replace("uzmana danış", "").replace("uzmana danis", "").replace("danış", "").replace("uzman", "").strip()
        return _tool_call("agent.peer_call", {"agent": "claim-triage", "input": child_text or user_text})
    if "ekstre" in lowered or "borç" in lowered or "borc" in lowered:
        return _tool_call("card.ekstre_getir", {"kart_son4": "4821"})
    if "limit" in lowered:
        return _tool_call("card.limit_artir", {"kart_son4": "4821", "yeni_limit": 200000})
    if "taksit" in lowered:
        return _tool_call("card.taksitlendir", {"harcama": 12000, "taksit": 6})
    if "iade" in lowered or "kural" in lowered:
        return _tool_call("kb.search", {"query": user_text})
    if "dış" in lowered or "web" in lowered:
        return _tool_call("web.fetch", {"url": "https://example.invalid/page"})
    return _final("Merhaba. Size nasıl yardımcı olabilirim?")
