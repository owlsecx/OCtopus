from __future__ import annotations

import json
import logging
import queue
import threading
from pathlib import Path
from typing import List

from .data_models import CredEvent

class Logger:
    def __init__(self, log_file: str, json_file: str, quiet: bool = False):
        self.log_file  = Path(log_file)
        self.json_file = Path(json_file)
        self.quiet     = quiet
        self._lock     = threading.Lock()
        self._queue: queue.Queue = queue.Queue()
        self._running  = True
        self._worker   = threading.Thread(target=self._flush_loop, daemon=True)
        self._worker.start()

        # Python stdlib logger for structured text
        self._logger = logging.getLogger("octopus")
        self._logger.setLevel(logging.DEBUG)
        fh = logging.FileHandler(str(self.log_file), encoding="utf-8")
        fh.setFormatter(logging.Formatter("[%(asctime)s] %(message)s", "%Y-%m-%d %H:%M:%S"))
        self._logger.addHandler(fh)

    def log(self, msg: str) -> None:
        self._logger.info(msg)

    def event(self, ev: CredEvent) -> None:
        self._queue.put(ev)

    def _flush_loop(self) -> None:
        buf: List[dict] = []
        while self._running or not self._queue.empty():
            try:
                ev = self._queue.get(timeout=0.5)
                buf.append({**ev.to_dict(), "data": {"details": "[REDACTED]"}})
                self._logger.info(f"[{ev.tag}] {ev.src_ip}:{ev.src_port} → {ev.dst_ip}:{ev.dst_port} | [REDACTED]")
                if len(buf) >= 20:
                    self._write_json(buf)
                    buf.clear()
            except queue.Empty:
                if buf:
                    self._write_json(buf)
                    buf.clear()
        if buf:
            self._write_json(buf)

    def _write_json(self, records: List[dict]) -> None:
        existing: List[dict] = []
        if self.json_file.exists():
            try:
                with open(self.json_file, "r", encoding="utf-8") as f:
                    existing = json.load(f)
            except Exception:
                existing = []
        existing.extend(records)
        with open(self.json_file, "w", encoding="utf-8") as f:
            json.dump(existing, f, indent=2, default=str)

    def stop(self) -> None:
        self._running = False
        self._worker.join(timeout=3)
