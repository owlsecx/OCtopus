from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Optional

@dataclass
class CredEvent:
    timestamp:  str
    proto:      str
    tag:        str
    src_ip:     str
    src_port:   int
    dst_ip:     str
    dst_port:   int
    data:       Dict[str, Any]
    geo_src:    Optional[str] = None
    geo_dst:    Optional[str] = None
    flow_id:    Optional[str] = None
    severity:   str = "MEDIUM"   # LOW | MEDIUM | HIGH | CRITICAL

    def fingerprint(self) -> str:
        raw = f"{self.proto}{self.src_ip}{self.dst_ip}{json.dumps(self.data, sort_keys=True)}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class FlowKey:
    src_ip:   str
    dst_ip:   str
    src_port: int
    dst_port: int
    proto:    str

    def __hash__(self):
        return hash((self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.proto))

    def __eq__(self, other):
        return (isinstance(other, FlowKey) and
                self.src_ip == other.src_ip and
                self.dst_ip == other.dst_ip and
                self.src_port == other.src_port and
                self.dst_port == other.dst_port and
                self.proto == other.proto)


@dataclass
class FlowBuffer:
    key:      FlowKey
    data:     bytearray = field(default_factory=bytearray)
    created:  float     = field(default_factory=time.time)
    updated:  float     = field(default_factory=time.time)
    pkts:     int       = 0

    def append(self, payload: bytes, max_bytes: int) -> None:
        remaining = max_bytes - len(self.data)
        if remaining > 0:
            self.data.extend(payload[:remaining])
        self.updated = time.time()
        self.pkts   += 1
