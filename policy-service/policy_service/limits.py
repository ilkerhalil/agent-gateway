"""Tool calls per run and tool in a minute. Counted here, because agentgateway answers its own
limit with HTTP 200 and an error result (docs/gtw-01-agentgateway.md). Per replica, in memory."""

import math
import time

WINDOW = 60.0


class CallLimit:
    def __init__(self, per_minute: int) -> None:
        self._per_minute = per_minute
        # (run, tool) -> when its minute began, and the calls in it.
        self._counts: dict[tuple[str, str], tuple[float, int]] = {}

    def take(self, run_id: str, tool: str) -> int:
        """Counts one call. 0 when it may go on, else the seconds until the next one may."""
        now = time.monotonic()
        began, count = self._counts.get((run_id, tool), (now, 0))
        if now - began >= WINDOW:
            began, count = now, 0
        if count >= self._per_minute:
            return math.ceil(began + WINDOW - now)
        if len(self._counts) >= 10_000:
            self._counts = {k: v for k, v in self._counts.items() if now - v[0] < WINDOW}
        self._counts[run_id, tool] = (began, count + 1)
        return 0
