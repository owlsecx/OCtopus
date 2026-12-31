from __future__ import annotations

import threading
import time
from typing import Dict

class Deduplicator:
    def __init__(self, ttl: int = 300):
        self._ttl   = ttl
        self._seen: Dict[str, float] = {}
        self._lock  = threading.Lock()

    def is_new(self, fingerprint: str) -> bool:
        now = time.time()
        with self._lock:
            if fingerprint in self._seen:
                if now - self._seen[fingerprint] < self._ttl:
                    return False
            self._seen[fingerprint] = now
            # Purge expired
            expired = [k for k, v in self._seen.items() if now - v >= self._ttl]
            for k in expired:
                del self._seen[k]
        return True
