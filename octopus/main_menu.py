from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from .banner_ui import banner, clear_screen, err, hr, info, pause, section
from .cli_argument_parser import build_config
from .color_engine import C, clr
from .constants_configuration import DEFAULT_CONFIG, WEBSITE
from .decode_lab import decode_lab
from .engine import OctopusEngine
from .export_engine import Exporter
from .help import show_help
from .interface_selector import select_interface, select_protocols
from .statistics import STATS

MENU_ITEMS = [
    ("1", C.GREEN,  "Live Capture",       "Sniff on a network interface"),
    ("2", C.BLUE,   "Analyze PCAP",       "Offline analysis of a .pcap file"),
    ("3", C.CYAN,   "Export Report",      "Convert events to CSV / HTML / JSON"),
    ("4", C.YELLOW, "View Statistics",    "Show session / log statistics"),
    ("5", C.MAGENTA,"Decode Lab",         "Offline base64/hex/url/gzip decoder"),
    ("H", C.YELLOW, "Help",               "Protocols, tags, and usage guide"),
    ("0", C.RED,    "Exit",               "Quit OCTOPUS"),
]


def draw_menu() -> None:
    for key, clr_code, label, desc in MENU_ITEMS:
        print(
            f"  {clr(f'[{key}]', clr_code)}"
            f"  {clr(label.ljust(20), C.WHITE)}"
            f"  {clr(desc, C.DIM)}"
        )


def main_menu(args: argparse.Namespace) -> None:
    # Non-interactive fast-path: interface provided via CLI
    if args.interface or args.pcap:
        cfg = build_config(args)
        engine = OctopusEngine(cfg)
        if args.pcap:
            engine.run_pcap(args.pcap)
        else:
            engine.run_live(args.interface)
        if args.export:
            out = args.out or f"octopus_report.{args.export}"
            Exporter.export(args.export, cfg["json_log"], out)
        return

    # Interactive TUI loop
    while True:
        clear_screen()
        banner("Interactive Mode")
        draw_menu()
        print()
        hr()

        try:
            choice = input(clr("\n  [»] Select option: ", C.CYAN)).strip().upper()
        except (EOFError, KeyboardInterrupt):
            choice = "0"

        if choice == "0":
            print(clr(f"\n  [✔] Goodbye! — {WEBSITE}\n", C.GREEN))
            sys.exit(0)

        elif choice == "H":
            clear_screen()
            banner()
            show_help()
            pause()

        elif choice == "1":
            clear_screen()
            banner("Live Capture")
            if os.getuid() != 0:
                err("Live capture requires root privileges.")
                pause()
                continue
            iface     = select_interface()
            protocols = select_protocols()
            log_file  = input(clr("\n  [»] Log file (Enter=octopus.log): ", C.CYAN)).strip() or "octopus.log"
            json_file = input(clr("  [»] JSON file (Enter=octopus_events.json): ", C.CYAN)).strip() or "octopus_events.json"
            pcap_out  = input(clr("  [»] Write PCAP to (Enter=skip): ", C.CYAN)).strip() or None

            cfg = {**DEFAULT_CONFIG,
                   "log_file": log_file, "json_log": json_file,
                   "protocols": protocols, "pcap_out": pcap_out}
            section("Starting Capture")
            engine = OctopusEngine(cfg)
            try:
                engine.run_live(iface)
            except KeyboardInterrupt:
                pass

            exp = input(clr("\n  [»] Export report? (json/csv/html/skip): ", C.CYAN)).strip().lower()
            if exp in ("json", "csv", "html"):
                out_path = input(clr(f"  [»] Output path (Enter=octopus_report.{exp}): ", C.CYAN)).strip()
                if not out_path:
                    out_path = f"octopus_report.{exp}"
                Exporter.export(exp, json_file, out_path)
            pause()

        elif choice == "2":
            clear_screen()
            banner("PCAP Analysis")
            pcap_path = input(clr("  [»] PCAP file path: ", C.CYAN)).strip()
            if not Path(pcap_path).exists():
                err(f"File not found: {pcap_path}")
                pause()
                continue
            protocols = select_protocols()
            cfg = {**DEFAULT_CONFIG, "protocols": protocols}
            engine = OctopusEngine(cfg)
            engine.run_pcap(pcap_path)

            exp = input(clr("\n  [»] Export? (json/csv/html/skip): ", C.CYAN)).strip().lower()
            if exp in ("json", "csv", "html"):
                out_path = input(clr(f"  [»] Output path: ", C.CYAN)).strip() or f"octopus_report.{exp}"
                Exporter.export(exp, cfg["json_log"], out_path)
            pause()

        elif choice == "3":
            clear_screen()
            banner("Export Report")
            json_src = input(clr("  [»] Source JSON events file (Enter=octopus_events.json): ", C.CYAN)).strip() or "octopus_events.json"
            fmt      = input(clr("  [»] Format (json/csv/html): ", C.CYAN)).strip().lower()
            if fmt not in ("json", "csv", "html"):
                err("Unknown format. Use json, csv, or html.")
                pause()
                continue
            out_path = input(clr(f"  [»] Output file: ", C.CYAN)).strip() or f"octopus_report.{fmt}"
            Exporter.export(fmt, json_src, out_path)
            pause()

        elif choice == "4":
            clear_screen()
            banner("Statistics")
            snap = STATS.snapshot()
            info(f"Packets captured : {clr(str(snap['packets']), C.WHITE)}")
            info(f"Credentials found: {clr(str(snap['creds']), C.RED + C.BOLD)}")
            info(f"Total events     : {clr(str(snap['events']), C.YELLOW)}")
            info(f"Alerts fired     : {clr(str(snap['alerts']), C.ORANGE)}")
            info(f"Uptime           : {clr(snap['uptime'], C.CYAN)}")
            if snap["by_proto"]:
                section("Hits by Protocol")
                for p, n in sorted(snap["by_proto"].items(), key=lambda x: -x[1]):
                    print(f"    {clr(p.ljust(14), C.CYAN)}  {clr(str(n), C.WHITE)}")
            pause()

        elif choice == "5":
            clear_screen()
            banner("Decode Lab")
            decode_lab()
            pause()

        else:
            err("Invalid option. Press H for help.")
            pause()
