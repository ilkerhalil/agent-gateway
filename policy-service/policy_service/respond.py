"""What the agent gets to see of a tool result: allowed fields, masked, bounded."""

import json
from typing import Any

from platform_contracts import mask_text, mask_value
from platform_contracts.models.tool import Tool


def filter_result(tool: Tool, result: dict[str, Any]) -> dict[str, Any]:
    """Rebuild a CallToolResult. Anything that cannot be filtered is dropped, not passed."""
    limit = tool.max_response_chars or 20000
    texts = [c["text"] for c in result.get("content") or [] if c.get("type") == "text"]
    if result.get("isError"):
        return _text(mask_text("\n".join(texts))[:limit], error=True)
    data = result.get("structuredContent")
    if data is None:
        try:
            data = json.loads("".join(texts))
        except ValueError:
            data = None
    if not isinstance(data, dict):
        return _text("the tool response is not a JSON object and was withheld", error=True)
    data = mask_value({k: v for k, v in data.items() if k in tool.response_fields})
    text = json.dumps(data, ensure_ascii=False)
    if len(text) > limit:
        # Structured content would carry the full data past the limit.
        return _text(f"{text[:limit]}\n[truncated: the response was {len(text)} characters]")
    return _text(text) | {"structuredContent": data}


def _text(text: str, *, error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": error}
