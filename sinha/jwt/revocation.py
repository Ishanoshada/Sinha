"""Thread-safe in-memory revocation list / one-time-use (replay) guard.

For multi-process deployments, back the same interface with Redis/DB:
anything with ``revoke / is_revoked / consume`` works wherever a
:class:`RevocationList` is accepted.
"""

from __future__ import annotations

import threading
import time
from typing import Callable


class RevocationList:
    """Revoked ids (``jti`` or family ids) with optional automatic expiry."""

    def __init__(self, *, clock: Callable[[], float] = time.time, max_entries: int = 1_000_000) -> None:
        self._items: dict[str, float | None] = {}
        self._lock = threading.Lock()
        self._clock = clock
        self._max = max_entries
        self._ops = 0

    def _purge_locked(self, now: float) -> None:
        dead = [k for k, until in self._items.items() if until is not None and until <= now]
        for key in dead:
            del self._items[key]

    def revoke(self, ident: str, until: float | None = None) -> None:
        """Revoke ``ident``; ``until`` (epoch secs, e.g. the token's ``exp``) lets it be forgotten."""
        now = self._clock()
        with self._lock:
            self._ops += 1
            if self._ops % 256 == 0 or len(self._items) >= self._max:
                self._purge_locked(now)
            if ident in self._items:
                cur = self._items[ident]
                self._items[ident] = None if (cur is None or until is None) else max(cur, until)
                return
            if len(self._items) >= self._max:
                raise MemoryError("revocation list is full")
            self._items[ident] = until

    def consume(self, ident: str, until: float | None = None) -> bool:
        """Atomically mark ``ident`` used. ``True`` the first time, ``False`` on replay."""
        now = self._clock()
        with self._lock:
            self._ops += 1
            if self._ops % 256 == 0:
                self._purge_locked(now)
            if ident in self._items:
                cur = self._items[ident]
                if cur is None or cur > now:
                    return False
            elif len(self._items) >= self._max:
                self._purge_locked(now)
                if len(self._items) >= self._max:
                    raise MemoryError("revocation list is full")
            self._items[ident] = until
            return True

    def is_revoked(self, ident: str) -> bool:
        now = self._clock()
        with self._lock:
            if ident not in self._items:
                return False
            until = self._items[ident]
            if until is not None and until <= now:
                del self._items[ident]
                return False
            return True

    def purge(self) -> int:
        with self._lock:
            before = len(self._items)
            self._purge_locked(self._clock())
            return before - len(self._items)

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)

    def __contains__(self, ident: object) -> bool:
        return isinstance(ident, str) and self.is_revoked(ident)
