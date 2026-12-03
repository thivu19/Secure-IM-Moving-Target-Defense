
import time
from collections import deque


class RiskMonitor:
    """
    Tracks suspicious activity using a rolling time window.

    Event weights:
        connection     = 1
        non_peer       = 2
        unparseable    = 3
        integrity_fail = 4
    """

    EVENT_WEIGHTS = {
        "connection": 1,
        "non_peer": 2,
        "unparseable": 3,
        "integrity_fail": 4,
    }

    def __init__(
        self,
        threshold=5,
        window_sec=10,
        cooldown_sec=10,
        max_moves=5
    ):
        self.threshold = threshold
        self.window_sec = window_sec
        self.cooldown_sec = cooldown_sec
        self.max_moves = max_moves

        self.events = deque()
        self.migration_count = 0
        self.last_migration = 0.0

    def record(self, event_type):
        """Record a security event."""
        if event_type not in self.EVENT_WEIGHTS:
            raise ValueError(f"Unknown risk event: {event_type}")

        now = time.monotonic()
        self._remove_expired(now)

        weight = self.EVENT_WEIGHTS[event_type]
        self.events.append((now, weight, event_type))

    def _remove_expired(self, now=None):
        """Remove events outside the rolling time window."""
        if now is None:
            now = time.monotonic()

        while self.events and now - self.events[0][0] > self.window_sec:
            self.events.popleft()

    def current_score(self):
        """Return the current rolling risk score."""
        self._remove_expired()
        return sum(weight for _, weight, _ in self.events)

    def should_migrate(self):
        """Determine whether the current risk level warrants migration."""
        self._remove_expired()

        if self.migration_count >= self.max_moves:
            return False

        if time.monotonic() - self.last_migration < self.cooldown_sec:
            return False

        return self.current_score() >= self.threshold

    def mark_migrated(self):
        """Record a successful migration and start the cooldown."""
        self.migration_count += 1
        self.last_migration = time.monotonic()
        self.events.clear()
