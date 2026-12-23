"""What platform-api knows about a run: active, tainted, its approvals and its scope ceiling."""

import time
from dataclasses import dataclass
from pathlib import Path

import httpx

from .errors import Deny

CACHE_SECONDS = 5.0


@dataclass(frozen=True)
class RunState:
    active: bool
    tainted: bool


class Runs:
    """platform-api calls of policy-service. Anything it cannot say is a denial."""

    def __init__(self, client: httpx.AsyncClient, token_file: Path) -> None:
        self._client = client
        self._token_file = token_file
        self._seen: dict[str, tuple[float, RunState]] = {}

    async def require_active(self, run_id: str, *, fresh: bool) -> RunState:
        """``fresh`` skips the 5 second memory: nothing cached may decide a write."""
        now = time.monotonic()
        cached = None if fresh else self._seen.get(run_id)
        if cached and now - cached[0] < CACHE_SECONDS:
            state = cached[1]
        else:
            state = await self._ask(run_id)
            self._remember(run_id, now, state)
        if not state.active:
            raise Deny(401, "run_finished", "the token belongs to a finished run")
        return state

    async def taint(self, run_id: str) -> None:
        response = await self._call("POST", f"/v1/runs/{run_id}:taint", "taint_failed")
        if response.status_code != 204:
            raise Deny(503, "taint_failed", "the run cannot be marked as tainted")
        self._remember(run_id, time.monotonic(), RunState(active=True, tainted=True))

    async def ceiling(self, run_id: str, scopes: list[str]) -> None:
        """The scopes of the calling run, stored before it calls another agent."""
        path = f"/v1/runs/{run_id}:ceiling"
        response = await self._call("POST", path, "ceiling_failed", {"scopes": scopes})
        if response.status_code != 204:
            raise Deny(503, "ceiling_failed", "the caller's scopes cannot be stored")

    async def use_approval(self, run_id: str, tool: str, args_digest: str) -> bool:
        """Spend the approval of exactly this call. False when there is none to spend."""
        response = await self._call(
            "POST",
            f"/v1/runs/{run_id}/approvals:use",
            "approval_state_unknown",
            {"tool": tool, "args_digest": args_digest},
        )
        if response.status_code == 409:
            return False
        try:
            spent = response.status_code == 200 and bool(response.json()["approval_id"])
        except (ValueError, KeyError, TypeError):
            spent = False
        if not spent:
            raise Deny(503, "approval_state_unknown", "the approval cannot be spent")
        return True

    async def _ask(self, run_id: str) -> RunState:
        response = await self._call("GET", f"/v1/runs/{run_id}/active", "run_state_unknown")
        if response.status_code == 404:
            return RunState(active=False, tainted=False)
        try:
            body = response.raise_for_status().json()
            active, tainted = body["active"], body["tainted"]
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise Deny(503, "run_state_unknown", "run state cannot be read") from exc
        if not isinstance(active, bool) or not isinstance(tainted, bool):
            raise Deny(503, "run_state_unknown", "run state cannot be read")
        return RunState(active, tainted)

    async def _call(
        self, method: str, path: str, code: str, body: dict[str, object] | None = None
    ) -> httpx.Response:
        try:
            token = self._token_file.read_text(encoding="utf-8").strip()
            return await self._client.request(
                method, path, json=body, headers={"Authorization": f"Bearer {token}"}
            )
        except (OSError, httpx.HTTPError) as exc:
            raise Deny(503, code, "platform-api cannot be reached") from exc

    def _remember(self, run_id: str, now: float, state: RunState) -> None:
        if len(self._seen) >= 10_000:
            self._seen = {k: v for k, v in self._seen.items() if now - v[0] < CACHE_SECONDS}
        self._seen[run_id] = (now, state)
