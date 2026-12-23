"""jira.get_issue and jira.add_comment over the Jira REST API v2 (Data Center and Cloud)."""

import asyncio
import weakref
from typing import Any

from .rest import Rest

SHOWN_COMMENTS = 20


class Jira:
    def __init__(self, rest: Rest) -> None:
        self.rest = rest
        self._writing: weakref.WeakValueDictionary[str, asyncio.Lock] = (
            weakref.WeakValueDictionary()
        )

    async def get_issue(self, key: str) -> dict[str, Any]:
        issue = (
            await self.rest.request(
                "GET",
                f"/rest/api/2/issue/{key}",
                params={"fields": "summary,status,issuetype,description"},
            )
        ).json()
        # The comments inside an issue are its oldest ones when there are many.
        newest = (
            await self.rest.request(
                "GET",
                f"/rest/api/2/issue/{key}/comment",
                params={"orderBy": "-created", "maxResults": SHOWN_COMMENTS},
            )
        ).json()["comments"]
        fields = issue["fields"]
        return {
            "key": issue["key"],
            "summary": fields["summary"],
            "status": fields["status"]["name"],
            "issue_type": fields["issuetype"]["name"],
            "description": fields.get("description") or "",
            "comments": [
                {
                    "author": (c.get("author") or {}).get("displayName", ""),
                    "created": c["created"],
                    "body": c["body"],
                }
                for c in reversed(newest)
            ],
        }

    async def add_comment(self, mark: str, key: str, body: str) -> dict[str, Any]:
        """The comment ends with a line naming this call; if the issue has it, nothing is added."""
        line = f"ref: agent-call {mark}"
        # Jira has no unique constraint, so this lock is what orders concurrent calls: one replica.
        lock = self._writing.setdefault(mark, asyncio.Lock())
        async with lock:
            found = await self._comment_ending_with(key, line)
            if found is not None:
                return {"key": key, "comment_id": found, "created": False}
            path = f"/rest/api/2/issue/{key}/comment"
            text = f"{body}\n\n{line}"
            made = (await self.rest.request("POST", path, json={"body": text})).json()
            return {"key": key, "comment_id": str(made["id"]), "created": True}

    async def _comment_ending_with(self, key: str, line: str) -> str | None:
        start = 0
        while True:
            page = (
                await self.rest.request(
                    "GET",
                    f"/rest/api/2/issue/{key}/comment",
                    params={"startAt": start, "maxResults": 100, "orderBy": "-created"},
                )
            ).json()
            for comment in page["comments"]:
                if comment["body"].rstrip().endswith(line):
                    return str(comment["id"])
            start += len(page["comments"])
            if not page["comments"] or start >= page["total"]:
                return None
