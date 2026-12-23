"""A tool runs only while its live schema is the one docket approved (GTW-10).

The box cannot be relied on to look: hostile code calls a tool without ever listing it. So this
service lists every tool server itself, through the gateway's listing port (which holds their
keys). The approved `schema_hash` per tenant and tool is in the signed bundle of policy-bundler,
read from the OPA beside this service. Hashing, listing and the report to docket are
docket_runner's own.
"""

import asyncio
import contextlib
import logging
import time

import httpx
from docket_runner.catalog import report_observation
from docket_runner.mcp import McpSession
from docket_runner.mcp_http import HttpTransport

from .errors import Deny

logger = logging.getLogger(__name__)

APPROVED = "/v1/data/platform_data/tools"
TIMEOUT = 1.5
RETRY_SECONDS = 1.0


class Schemas:
    def __init__(
        self, tool_list_urls: list[str], opa_url: str, docket_url: str, api_key: str,
        interval: float, max_age: float,
    ) -> None:  # fmt: skip
        self._urls = tool_list_urls
        self._opa = httpx.AsyncClient(base_url=opa_url.rstrip("/"), timeout=0.5)
        self._docket = docket_url
        self._key = api_key
        self._interval = interval
        self._max_age = max_age
        # Per tool server: the hashes it last listed, and when.
        self._live: dict[str, tuple[float, dict[str, str]]] = {}
        self._reported: dict[tuple[str, str], str] = {}
        self._task: asyncio.Task[None] | None = None

    async def start(self) -> None:
        await self._try_refresh()
        self._task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
        await self._opa.aclose()

    async def _run(self) -> None:
        while True:
            # A server not heard from yet is asked again soon: its tools are closed until then.
            missing = len(self._live) < len(self._urls)
            await asyncio.sleep(min(RETRY_SECONDS, self._interval) if missing else self._interval)
            await self._try_refresh()

    async def _try_refresh(self) -> None:
        """What goes wrong here leaves tools closed; it must not end the task or the service."""
        try:
            await self.refresh()
        except Exception:
            logger.exception("tool schema refresh failed")

    async def refresh(self) -> None:
        await asyncio.gather(*(self._list(url) for url in self._urls))
        await self._report()

    async def _list(self, url: str) -> None:
        def ask() -> dict[str, str]:
            session = McpSession(HttpTransport(url, timeout=TIMEOUT))
            session.initialize()
            return {tool.name: tool.schema_hash for tool in session.list_tools()}

        started = time.monotonic()
        try:
            self._live[url] = (started, await asyncio.to_thread(ask))
        except Exception as exc:  # the last answer stands until it is too old
            logger.warning("tools of %s cannot be listed: %s", url, type(exc).__name__)

    async def _approved(self) -> dict[str, dict[str, str | None]]:
        """tenant -> tool -> approved hash, from the bundle OPA holds now."""
        try:
            response = await self._opa.get(APPROVED)
            approved = response.raise_for_status().json().get("result")
        except (httpx.HTTPError, ValueError, AttributeError) as exc:
            raise Deny(503, "policy_unavailable", "the policy cannot be read") from exc
        if not isinstance(approved, dict):
            raise Deny(503, "policy_unavailable", "there is no policy bundle")
        return approved

    async def _report(self) -> None:
        """Tell docket what is served, when that changes: its drift alarm lives there."""
        served = {name: h for _, tools in self._live.values() for name, h in tools.items()}
        try:
            catalogued = await self._approved()
        except Deny:
            return
        for tenant, approved in catalogued.items():
            for tool in approved.keys() & served.keys():
                if self._reported.get((tenant, tool)) == served[tool]:
                    continue
                try:
                    await asyncio.to_thread(
                        report_observation, self._docket, self._key, tool, served[tool],
                        tenant=tenant, timeout=TIMEOUT,
                    )  # fmt: skip
                except Exception as exc:  # tried again at the next refresh
                    logger.warning("%s was not reported to docket: %s", tool, type(exc).__name__)
                    continue
                self._reported[tenant, tool] = served[tool]

    def _fresh(self, at: float) -> bool:
        return time.monotonic() - at <= self._max_age

    async def require(self, tenant: str, tool: str) -> None:
        """Returns when the tool is served with its approved schema, raises ``Deny`` otherwise."""
        approved = (await self._approved()).get(tenant, {}).get(tool)
        if not approved:
            raise Deny(403, "tool_not_approved", "the tool has no approved schema", rule=1)
        lists = [tools for at, tools in self._live.values() if self._fresh(at)]
        served = {tools[tool] for tools in lists if tool in tools}
        if served - {approved}:
            raise Deny(403, "tool_schema_changed", "the tool is not the approved one", rule=1)
        if served:
            return
        if len(lists) < len(self._urls):
            raise Deny(503, "schema_state_unknown", "a tool server has not been heard from")
        # No server lists it any more: whatever answers that name was not approved.
        raise Deny(403, "tool_schema_changed", "the tool is not the approved one", rule=1)
