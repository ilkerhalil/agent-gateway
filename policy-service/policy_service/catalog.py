"""Tool definitions from agent-catalog/tools. A tool without a valid file is closed."""

from pathlib import Path
from typing import Any

import yaml
from platform_contracts import validate
from platform_contracts.models.tool import Tool


def load_tools(tools_dir: Path) -> dict[str, Tool]:
    """One bad file fails the start: a half-loaded catalog is not something to run with."""
    if not tools_dir.is_dir():
        raise ValueError(f"tools directory not found: {tools_dir}")
    tools: dict[str, Tool] = {}
    for path in sorted(tools_dir.glob("*.yaml")):
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
        validate("tool", raw)
        if raw["name"] != path.stem:
            raise ValueError(f"{path.name}: name must equal the file name")
        tools[raw["name"]] = Tool.model_validate(raw)
    return tools
