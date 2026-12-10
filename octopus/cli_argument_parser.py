from __future__ import annotations

import argparse

from .color_engine import C
from .constants_configuration import DEFAULT_CONFIG, PROTO_PORTS, VERSION

def build_config(args: argparse.Namespace) -> dict:
    cfg = dict(DEFAULT_CONFIG)
    cfg["log_file"]  = args.log     if args.log     else DEFAULT_CONFIG["log_file"]
    cfg["json_log"]  = args.json    if args.json    else DEFAULT_CONFIG["json_log"]
    cfg["pcap_out"]  = args.write_pcap
    cfg["geoip_db"]  = args.geoip
    cfg["verbose"]   = args.verbose
    cfg["quiet"]     = args.quiet
    cfg["dedup_ttl"] = args.dedup_ttl
    if not args.color:
        C.disable()
    if args.protocols:
        requested = [p.strip().upper() for p in args.protocols.split(",")]
        cfg["protocols"] = [p for p in requested if p in PROTO_PORTS]
        if not cfg["protocols"]:
            cfg["protocols"] = list(PROTO_PORTS.keys())
    return cfg


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="octopus",
        description=f"OCTOPUS v{VERSION} — Tactical Traffic Dissector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-i", "--interface",  metavar="IFACE")
    p.add_argument("-l", "--log",        metavar="FILE",    default=None)
    p.add_argument(      "--json",       metavar="FILE",    default=None)
    p.add_argument(      "--pcap",       metavar="FILE",    default=None)
    p.add_argument(      "--write-pcap", metavar="FILE",    default=None, dest="write_pcap")
    p.add_argument(      "--protocols",  metavar="PROTOS",  default=None)
    p.add_argument(      "--geoip",      metavar="DB",      default=None)
    p.add_argument(      "--export",     metavar="FORMAT",  choices=["json","csv","html"], default=None)
    p.add_argument(      "--out",        metavar="FILE",    default=None)
    p.add_argument(      "--dedup-ttl",  metavar="SECS",    type=int, default=300, dest="dedup_ttl")
    p.add_argument(      "--no-color",   action="store_false", dest="color", default=True)
    p.add_argument(      "--quiet",      action="store_true", default=False)
    p.add_argument(      "--verbose",    action="store_true", default=False)
    p.add_argument(      "--version",    action="version", version=f"OCtopus {VERSION}")
    return p.parse_args()
