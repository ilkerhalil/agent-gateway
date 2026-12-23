"""github.get_pr and github.create_draft_pr over the GitHub REST API. Nothing merges or deletes."""

from typing import Any

from .rest import Rest, ToolError


class GitHub:
    def __init__(self, rest: Rest) -> None:
        self.rest = rest

    async def get_pr(self, owner: str, repo: str, number: int) -> dict[str, Any]:
        pr = (await self.rest.request("GET", f"/repos/{owner}/{repo}/pulls/{int(number)}")).json()
        return {
            "number": pr["number"],
            "title": pr["title"],
            "body": pr.get("body") or "",
            "state": pr["state"],
            "draft": pr["draft"],
            "merged": pr.get("merged", False),
            "author": (pr.get("user") or {}).get("login", ""),
            "head": pr["head"]["ref"],
            "base": pr["base"]["ref"],
            "url": pr["html_url"],
            "changed_files": pr.get("changed_files", 0),
            "additions": pr.get("additions", 0),
            "deletions": pr.get("deletions", 0),
        }

    async def create_draft_pr(
        self, mark: str, owner: str, repo: str, head: str, base: str, title: str, body: str = ""
    ) -> dict[str, Any]:
        """The body names this call, so a repeat finds its PR even after it was closed or merged.

        GitHub allows one open PR per head and base, which orders concurrent calls.
        """
        line = f"<!-- agent-call: {mark} -->"
        existing = await self._existing(owner, repo, head, base, line)
        if existing:
            return existing
        response = await self.rest.request(
            "POST",
            f"/repos/{owner}/{repo}/pulls",
            json={
                "head": head,
                "base": base,
                "title": title,
                "body": f"{body}\n\n{line}".lstrip(),
                "draft": True,
            },
            accept_status=(422,),
        )
        if response.status_code == 422:
            # Another call opened it between the look and the request.
            existing = await self._existing(owner, repo, head, base, line)
            if existing:
                return existing
            raise ToolError("github refused the pull request")
        return _summary(response.json()) | {"created": True}

    async def _existing(
        self, owner: str, repo: str, head: str, base: str, line: str
    ) -> dict[str, Any] | None:
        """This call's PR in any state, else the open one that would block a new one."""
        response = await self.rest.request(
            "GET",
            f"/repos/{owner}/{repo}/pulls",
            params={"state": "all", "head": f"{owner}:{head}", "base": base, "per_page": 100},
        )
        found = response.json()
        pr = next((p for p in found if line in (p.get("body") or "")), None) or next(
            (p for p in found if p["state"] == "open"), None
        )
        return _summary(pr) | {"created": False} if pr else None


def _summary(pr: dict[str, Any]) -> dict[str, Any]:
    return {"number": pr["number"], "url": pr["html_url"], "draft": pr["draft"]}
