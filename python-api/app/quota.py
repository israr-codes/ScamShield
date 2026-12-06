from collections import deque
from datetime import datetime, timezone
from threading import Lock
from time import monotonic


class ScanQuota:
    def __init__(self) -> None:
        self._lock = Lock()
        self._minute_requests: deque[float] = deque()
        self._current_day = datetime.now(timezone.utc).date()
        self._daily_requests = 0

    def reserve(self, per_minute: int, per_day: int) -> str | None:
        now = monotonic()
        today = datetime.now(timezone.utc).date()
        with self._lock:
            while self._minute_requests and now - self._minute_requests[0] >= 60:
                self._minute_requests.popleft()
            if len(self._minute_requests) >= per_minute:
                return "rate_limited"
            if today != self._current_day:
                self._current_day = today
                self._daily_requests = 0
            if self._daily_requests >= per_day:
                return "daily_quota_exceeded"
            self._minute_requests.append(now)
            self._daily_requests += 1
        return None


scan_quota = ScanQuota()
