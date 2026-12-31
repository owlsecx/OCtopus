from __future__ import annotations

import threading
import time
from typing import Dict

from .data_models import FlowBuffer, FlowKey
from .statistics import STATS

class FlowTracker:
    def __init__(self, max_bytes: int = 65536, timeout: int = 60):
        self._flows: Dict[FlowKey, FlowBuffer] = {}
        self._max   = max_bytes
        self._tout  = timeout
        self._lock  = threading.Lock()
        self._cleaner = threading.Thread(target=self._gc, daemon=True)
        self._cleaner.start()

    def feed(self, key: FlowKey, payload: bytes) -> bytes:
        with self._lock:
            if key not in self._flows:
                self._flows[key] = FlowBuffer(key=key)
                STATS.flows += 1
            buf = self._flows[key]
            buf.append(payload, self._max)
            return bytes(buf.data)

    def get(self, key: FlowKey) -> bytes:
        with self._lock:
            return bytes(self._flows[key].data) if key in self._flows else b""

    def reset(self, key: FlowKey) -> None:
        with self._lock:
            self._flows.pop(key, None)

    def _gc(self):
        while True:
            time.sleep(30)
            cutoff = time.time() - self._tout
            with self._lock:
                stale = [k for k, v in self._flows.items() if v.updated < cutoff]
                for k in stale:
                    del self._flows[k]
