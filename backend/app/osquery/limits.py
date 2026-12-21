"""
Limits of the agent gateway, kept in the process's memory: the gateway has
no access to Redis (whoever writes to Redis runs code in the workers), and
counting per process is enough against a flood.
"""
from __future__ import annotations

from collections import OrderedDict, deque
from collections.abc import Callable
from threading import Lock


class SlidingWindow:
    """At most ``limit`` events per ``window`` seconds for each key. Only the
    ``max_keys`` most recently used keys are remembered: a flood of new keys
    cannot exhaust the memory (a forgotten key starts again from zero)."""

    def __init__(self, limit: int, window: float, clock: Callable[[], float], max_keys: int = 100_000) -> None:
        if limit < 1 or window <= 0:
            raise ValueError("a window needs a positive limit and duration")
        self._limit = limit
        self._window = window
        self._clock = clock
        self._max_keys = max_keys
        self._events: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = Lock()

    def allow(self, key: str) -> bool:
        now = self._clock()
        with self._lock:
            events = self._events.pop(key, None) or deque()
            while events and now - events[0] >= self._window:
                events.popleft()
            allowed = len(events) < self._limit
            if allowed:
                events.append(now)
            self._events[key] = events
            while len(self._events) > self._max_keys:
                self._events.popitem(last=False)
            return allowed


    def exceeded(self, key: str) -> bool:
        """Whether ``key`` has used up its window, without counting an event."""
        now = self._clock()
        with self._lock:
            events = self._events.get(key)
            return bool(events) and sum(1 for at in events if now - at < self._window) >= self._limit


class BodyTooLarge(Exception):
    pass


class BodyLimit:
    """ASGI middleware: refuses a request body over ``max_bytes`` (413),
    declared or not (chunked bodies are counted as they arrive)."""

    def __init__(self, app, max_bytes: int) -> None:
        self._app = app
        self._max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self._app(scope, receive, send)
        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self._max_bytes):
            return await _too_large(send)
        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self._max_bytes:
                    raise BodyTooLarge
            return message

        try:
            await self._app(scope, limited_receive, send)
        except BodyTooLarge:
            await _too_large(send)


async def _too_large(send) -> None:
    await send({"type": "http.response.start", "status": 413,
                "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": b'{"node_invalid": false, "error": "request too large"}'})
