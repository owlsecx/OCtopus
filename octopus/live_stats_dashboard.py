from __future__ import annotations

import sys
import threading
import time
from typing import Optional

from .color_engine import C, clr
from .statistics import STATS

class Dashboard:
    def __init__(self, refresh: float = 2.0):
        self._refresh  = refresh
        self._running  = False
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._running = True
        self._thread  = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread:
            self._thread.join(timeout=3)

    def _loop(self) -> None:
        while self._running:
            self._render()
            time.sleep(self._refresh)

    @staticmethod
    def _render() -> None:
        snap = STATS.snapshot()
        # Move cursor up and overwrite dashboard lines
        lines = [
            clr("─" * 70, C.GREY),
            (
                clr("  STATS", C.BOLD + C.CYAN) + "  " +
                clr(f"Pkts:{snap['packets']}", C.WHITE) + "  " +
                clr(f"Creds:{snap['creds']}", C.RED + C.BOLD) + "  " +
                clr(f"Alerts:{snap['alerts']}", C.YELLOW) + "  " +
                clr(f"Up:{snap['uptime']}", C.DIM + C.WHITE)
            ),
        ]
        if snap["by_proto"]:
            proto_str = "  ".join(
                clr(f"{p}:{n}", C.TEAL)
                for p, n in sorted(snap["by_proto"].items(), key=lambda x: -x[1])[:6]
            )
            lines.append(f"  {clr('Proto:', C.DIM)}  {proto_str}")
        if snap["top_src"]:
            src_str = "  ".join(
                clr(f"{ip}({n})", C.ORANGE)
                for ip, n in snap["top_src"][:4]
            )
            lines.append(f"  {clr('TopSrc:', C.DIM)} {src_str}")
        lines.append(clr("─" * 70, C.GREY))

        sys.stdout.write("\n".join(lines) + "\n")
        sys.stdout.flush()
