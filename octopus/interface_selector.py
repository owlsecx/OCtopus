from __future__ import annotations

from .optional_deps import get_if_addr, get_if_list

import sys
from typing import List

from .banner_ui import err, section
from .color_engine import C, clr
from .constants_configuration import PROTO_PORTS

def select_interface() -> str:
    section("Available Interfaces")
    ifaces = get_if_list()
    for i, iface in enumerate(ifaces, 1):
        try:
            ip = get_if_addr(iface)
        except Exception:
            ip = "?"
        print(f"  {clr(f'[{i}]', C.GREEN)}  {clr(iface.ljust(18), C.WHITE)}  {clr(ip, C.DIM)}")
    print()
    while True:
        try:
            choice = int(input(clr("  [»] Select interface number → ", C.CYAN)).strip())
            if 1 <= choice <= len(ifaces):
                return ifaces[choice - 1]
            err(f"Choose between 1 and {len(ifaces)}.")
        except ValueError:
            err("Enter a valid number.")
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(0)


def select_protocols() -> List[str]:
    section("Protocol Selection")
    all_p = list(PROTO_PORTS.keys())
    for i, p in enumerate(all_p, 1):
        ports = ",".join(str(x) for x in PROTO_PORTS[p][:4])
        print(f"  {clr(f'[{i:2d}]', C.GREEN)}  {clr(p.ljust(12), C.WHITE)}  {clr(f'port {ports}', C.DIM)}")
    print(f"  {clr('[A]', C.CYAN)}   All protocols (default)")
    print()
    raw = input(clr("  [»] Enter numbers (comma-sep) or A for all: ", C.CYAN)).strip()
    if not raw or raw.upper() == "A":
        return all_p
    selected = []
    for tok in raw.split(","):
        tok = tok.strip()
        if tok.isdigit():
            idx = int(tok) - 1
            if 0 <= idx < len(all_p):
                selected.append(all_p[idx])
    return selected if selected else all_p
