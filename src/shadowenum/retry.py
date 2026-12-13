"""Async retry with exponential backoff, jitter, and per-source rate limiting."""

from __future__ import annotations

import asyncio
import random
import time
from collections.abc import Awaitable, Callable
from typing import TypeVar

T = TypeVar("T")


class RetryableHTTPError(Exception):
    """Raised when an HTTP endpoint returns a transient status (e.g. 429, 502, 503, 504)."""

    def __init__(self, status: int, message: str = "") -> None:
        super().__init__(message or f"Transient HTTP error {status}")
        self.status = status


class RateLimiter:
    """Simple async token-bucket rate limiter using only the Python standard library."""

    def __init__(self, rate_per_second: float = 1.0, burst: int = 1) -> None:
        if rate_per_second <= 0:
            raise ValueError("rate_per_second must be positive.")
        if burst < 1:
            raise ValueError("burst must be at least 1.")
        self._rate = float(rate_per_second)
        self._capacity = float(burst)
        self._tokens = float(burst)
        self._last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Wait until one request token is available."""
        while True:
            async with self._lock:
                now = time.monotonic()
                elapsed = now - self._last_refill
                self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
                self._last_refill = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                wait_seconds = (1.0 - self._tokens) / self._rate
            await asyncio.sleep(wait_seconds)


async def with_retry(
    fn: Callable[[], Awaitable[T]],
    attempts: int = 3,
    base: float = 0.5,
    max_delay: float = 10.0,
    retry_on: tuple[type[BaseException], ...] = (RetryableHTTPError, asyncio.TimeoutError),
    jitter: bool = True,
) -> T:
    """Execute async callable `fn` with exponential backoff and optional jitter.

    Retries only exceptions matching `retry_on`. Raises the last exception if all
    attempts fail.
    """
    if attempts < 1:
        raise ValueError("attempts must be at least 1.")

    last_exc: BaseException | None = None
    for attempt in range(1, attempts + 1):
        try:
            return await fn()
        except retry_on as exc:
            last_exc = exc
            if attempt == attempts:
                raise
            delay = min(max_delay, base * (2 ** (attempt - 1)))
            if jitter:
                # Full jitter in [0.5 * delay, 1.0 * delay] avoids thundering herds.
                delay = delay * random.uniform(0.5, 1.0)
            await asyncio.sleep(delay)

    assert last_exc is not None  # pragma: no cover - loop always returns or raises
    raise last_exc
