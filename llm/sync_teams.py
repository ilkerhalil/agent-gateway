"""Create or update the LiteLLM teams of teams.yaml: warn at 80 percent, refuse at 120.

The 100 percent alarm belongs to the platform's monitoring (OPS-07).
"""

import os
import sys
from pathlib import Path

import httpx
import yaml


def sync(client: httpx.Client, teams_file: Path) -> None:
    teams = yaml.safe_load(teams_file.read_text(encoding="utf-8"))["teams"]
    for name, team in teams.items():
        monthly = float(team["monthly_budget_usd"])
        body = {
            "team_id": name,
            "team_alias": name,
            "soft_budget": round(monthly * 0.8, 10),
            "max_budget": round(monthly * 1.2, 10),
            "budget_duration": "1mo",
        }
        exists = client.get("/team/info", params={"team_id": name}).is_success
        client.post("/team/update" if exists else "/team/new", json=body).raise_for_status()


if __name__ == "__main__":
    with httpx.Client(
        base_url=os.environ["LITELLM_URL"],
        headers={"Authorization": f"Bearer {os.environ['LITELLM_MASTER_KEY']}"},
    ) as http:
        sync(http, Path(sys.argv[1]) if sys.argv[1:] else Path(__file__).parent / "teams.yaml")
