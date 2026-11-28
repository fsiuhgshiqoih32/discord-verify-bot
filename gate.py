"""Captcha bookkeeping and raid detection, kept free of Discord so it can be tested."""
from __future__ import annotations

import enum
import hmac
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Callable, Hashable

import captcha


class Outcome(enum.Enum):
    PASSED = "passed"
    WRONG = "wrong"
    LOCKED = "locked"      # this answer used up the last try
    EXPIRED = "expired"    # no live code for this user


@dataclass
class CheckResult:
    outcome: Outcome
    tries_left: int = 0
    locked_for: float = 0.0


class Gate:
    """One live code per user, a limited number of wrong answers, then a lockout."""

    def __init__(
        self,
        ttl: float = 120,
        max_fails: int = 3,
        lockout: float = 600,
        code_length: int = 6,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ttl = ttl
        self.max_fails = max_fails
        self.lockout = lockout
        self.code_length = code_length
        self._clock = clock
        self._pending: dict[Hashable, tuple[str, float]] = {}
        self._fails: dict[Hashable, list[float]] = defaultdict(list)
        self._locked_until: dict[Hashable, float] = {}

    def locked_for(self, key: Hashable) -> float:
        until = self._locked_until.get(key)
        if until is None:
            return 0.0
        left = until - self._clock()
        if left <= 0:
            del self._locked_until[key]
            self._fails.pop(key, None)
            return 0.0
        return left

    def issue(self, key: Hashable) -> str:
        code = captcha.generate_code(self.code_length)
        self._pending[key] = (code, self._clock() + self.ttl)
        return code

    def check(self, key: Hashable, answer: str) -> CheckResult:
        left = self.locked_for(key)
        if left:
            return CheckResult(Outcome.LOCKED, 0, left)

        entry = self._pending.pop(key, None)
        now = self._clock()
        if entry is None or entry[1] < now:
            return CheckResult(Outcome.EXPIRED, self._tries_left(key, now))

        # compare_digest only accepts ASCII str, so compare bytes: any typed character is safe.
        if hmac.compare_digest(captcha.normalize(answer).encode("utf-8"), entry[0].encode("utf-8")):
            self._fails.pop(key, None)
            return CheckResult(Outcome.PASSED)

        fails = self._fails[key]
        fails.append(now)
        fails[:] = [t for t in fails if now - t < self.lockout]
        if len(fails) >= self.max_fails:
            self._locked_until[key] = now + self.lockout
            return CheckResult(Outcome.LOCKED, 0, self.lockout)
        return CheckResult(Outcome.WRONG, self.max_fails - len(fails))

    def _tries_left(self, key: Hashable, now: float) -> int:
        recent = [t for t in self._fails.get(key, []) if now - t < self.lockout]
        return self.max_fails - len(recent)

    def forget(self, key: Hashable) -> None:
        self._pending.pop(key, None)
        self._fails.pop(key, None)
        self._locked_until.pop(key, None)

    def sweep(self) -> None:
        """Drop expired codes and finished lockouts so memory stays flat."""
        now = self._clock()
        for key in [k for k, (_, exp) in self._pending.items() if exp < now]:
            del self._pending[key]
        for key in [k for k, until in self._locked_until.items() if until <= now]:
            del self._locked_until[key]
            self._fails.pop(key, None)
        for key in [k for k, ts in self._fails.items() if not ts or now - ts[-1] >= self.lockout]:
            del self._fails[key]


class RaidDetector:
    """Counts joins per guild in a sliding window."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._joins: dict[int, deque[float]] = defaultdict(deque)

    def record_join(self, guild_id: int, threshold: int, window: float) -> bool:
        """Record a join; True when the window now holds at least `threshold` joins."""
        now = self._clock()
        joins = self._joins[guild_id]
        joins.append(now)
        while joins and now - joins[0] > window:
            joins.popleft()
        return threshold > 0 and len(joins) >= threshold

    def count(self, guild_id: int) -> int:
        return len(self._joins.get(guild_id, ()))

    def reset(self, guild_id: int) -> None:
        self._joins.pop(guild_id, None)
