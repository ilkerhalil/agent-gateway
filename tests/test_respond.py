"""Field filtering, masking and truncation of tool results, with the real tool definitions."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from policy_service.catalog import load_tools
from policy_service.respond import filter_result
from support import TOOLS_DIR

TOOLS = load_tools(TOOLS_DIR)
# Synthetic values with valid checksums.
TCKN = "10000000146"
IBAN = "TR33 0006 1005 1978 6457 8413 26"
CARD = "4111 1111 1111 1111"


def result(data: Any, **over: Any) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": json.dumps(data)}]} | over


def test_only_the_allowed_fields_of_twenty_remain() -> None:
    data = {f"extra_{n}": f"value {n}" for n in range(15)} | {
        "period_debt": 12450, "minimum_payment": 100, "due_date": "2026-12-28",
        "currency": "TRY", "card_last4": "4821",
    }  # fmt: skip
    for over in ({}, {"structuredContent": data}):
        out = filter_result(TOOLS["card.get_statement"], result(data, **over))
        assert set(out["structuredContent"]) == set(TOOLS["card.get_statement"].response_fields)
        assert "extra_" not in json.dumps(out)


def test_tckn_iban_and_card_are_masked_everywhere() -> None:
    """Prototype bug: TCKN and IBAN were not masked."""
    data = {"results": [{"text": f"TCKN {TCKN}, IBAN {IBAN}, kart {CARD}", "id": int(TCKN)}]}
    out = json.dumps(filter_result(TOOLS["kb.search"], result(data, structuredContent=data)))
    for secret in (TCKN, IBAN, CARD, IBAN.replace(" ", "")):
        assert secret not in out
    assert "[TCKN]" in out and "[IBAN]" in out and "[CARD *1111]" in out


def test_errors_are_masked() -> None:
    out = filter_result(
        TOOLS["kb.search"],
        {"content": [{"type": "text", "text": f"no customer {TCKN}"}], "isError": True},
    )
    assert out == {"content": [{"type": "text", "text": "no customer [TCKN]"}], "isError": True}


def test_what_cannot_be_filtered_is_withheld() -> None:
    for content in (
        [{"type": "text", "text": f"free text {TCKN}"}],
        [{"type": "image", "data": "aaaa", "mimeType": "image/png"}],
        [{"type": "resource", "resource": {"uri": "x://1", "text": TCKN}}],
    ):
        out = filter_result(TOOLS["kb.search"], {"content": content})
        assert out["isError"] and TCKN not in json.dumps(out) and "aaaa" not in json.dumps(out)


def test_long_answers_are_cut_and_say_so() -> None:
    tool = TOOLS["kb.search"].model_copy(update={"max_response_chars": 100})
    out = filter_result(tool, result({"results": ["x" * 500]}))
    text = out["content"][0]["text"]
    assert text.startswith('{"results"') and "[truncated" in text and len(text) < 200
    assert "structuredContent" not in out


def test_a_broken_tool_file_stops_the_start(tmp_path: Path) -> None:
    good = (TOOLS_DIR / "kb.search.yaml").read_text()
    for content in (good.replace("kind: read", "kind: anything"), good.replace("kb.search", "x.y")):
        (tmp_path / "kb.search.yaml").write_text(content)
        with pytest.raises(ValueError):
            load_tools(tmp_path)
    with pytest.raises(ValueError):
        load_tools(tmp_path / "missing")
