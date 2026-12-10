from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Dict

class Stats:
    def __init__(self):
        self._lock   = threading.Lock()
        self.start   = time.time()
        self.packets = 0
        self.creds   = 0
        self.events  = 0
        self.by_proto: Dict[str, int] = defaultdict(int)
        self.by_src:   Dict[str, int] = defaultdict(int)
        self.alerts    = 0
        self.flows     = 0
        self.recent: deque = deque(maxlen=5)

    def pkt(self):
        with self._lock:
            self.packets += 1

    def cred(self, proto: str, src: str):
        with self._lock:
            self.creds         += 1
            self.events        += 1
            self.by_proto[proto] += 1
            self.by_src[src]     += 1
            if self.by_src[src] > 10:
                self.alerts += 1

    def add_recent(self, tag: str, src: str):
        with self._lock:
            self.recent.appendleft(f"{tag} ← {src}")

    def uptime(self) -> str:
        secs = int(time.time() - self.start)
        h, rem = divmod(secs, 3600)
        m, s   = divmod(rem, 60)
        return f"{h:02d}:{m:02d}:{s:02d}"

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "packets": self.packets,
                "creds":   self.creds,
                "events":  self.events,
                "alerts":  self.alerts,
                "uptime":  self.uptime(),
                "by_proto": dict(self.by_proto),
                "top_src":  sorted(self.by_src.items(), key=lambda x: -x[1])[:5],
            }


STATS = Stats()
