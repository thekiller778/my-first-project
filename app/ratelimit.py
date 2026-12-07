"""Sliding-window rate limiter (in memory: valid for a single server process).

For several workers or machines, swap the storage for Redis; the interface stays the same.
"""
from __future__ import annotations

import threading
import time
from collections import deque

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from .db import get_db
from .events import log_event
from .util import client_ip, user_agent


class RateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}
        self._logged: dict[str, float] = {}
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window: int) -> tuple[bool, int, bool]:
        """Returns (allowed, retry_after_seconds, first_block_in_window)."""
        now = time.monotonic()
        with self._lock:
            if len(self._hits) > 20_000:
                self._sweep(now)
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - window:
                hits.popleft()
            if len(hits) >= limit:
                retry = max(1, int(hits[0] + window - now) + 1)
                first = self._logged.get(key, 0) <= now
                if first:
                    self._logged[key] = now + window
                return False, retry, first
            hits.append(now)
            return True, 0, False

    def _sweep(self, now: float) -> None:
        for key in [k for k, v in self._hits.items() if not v or v[-1] < now - 3600]:
            self._hits.pop(key, None)
            self._logged.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
            self._logged.clear()


limiter = RateLimiter()


def rate_limit(name: str, limit: int, window: int):
    """FastAPI dependency: `limit` requests per `window` seconds per client address."""

    def dependency(request: Request, db: Session = Depends(get_db)) -> None:
        ip = client_ip(request)
        allowed, retry, first = limiter.check(f"{name}:{ip}", limit, window)
        if not allowed:
            if first:
                log_event(db, "rate_limited", "warning", ip=ip, user_agent=user_agent(request),
                          detail={"bucket": name, "path": request.url.path})
            raise HTTPException(status_code=429, detail="Too many requests. Try again later.",
                                headers={"Retry-After": str(retry)})

    return dependency
