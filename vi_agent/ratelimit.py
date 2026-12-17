# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""Per-key sliding-window rate limiter (60-second window). A limit of 0 means
unlimited. `limit` may be changed on a live limiter (an edited token)."""
import time
from collections import deque
from typing import Callable

WINDOW = 60.0


class RateLimiter:
    def __init__(self, limit_per_min: int, clock: Callable[[], float] = time.monotonic):
        self.limit = limit_per_min
        self.clock = clock
        self._hits: "dict[str, deque[float]]" = {}

    def allow(self, key: str) -> bool:
        if self.limit == 0:
            return True  # unlimited
        now = self.clock()
        hits = self._hits.setdefault(key, deque())
        while hits and now - hits[0] >= WINDOW:
            hits.popleft()
        if len(hits) >= self.limit:
            return False
        hits.append(now)
        return True
