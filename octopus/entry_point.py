from __future__ import annotations

from .optional_deps import scapy_conf

import os
import sys

from .banner_ui import banner, clear_screen, err
from .cli_argument_parser import parse_args
from .color_engine import C, clr
from .constants_configuration import WEBSITE
from .main_menu import main_menu
from .optional_deps import SCAPY_OK

def main() -> None:
    args = parse_args()

    if not args.color:
        C.disable()

    if not SCAPY_OK:
        print("ERROR: scapy is not installed. Install with: pip install scapy")
        sys.exit(1)

    # Silence scapy noise
    import logging as _logging
    _logging.getLogger("scapy.runtime").setLevel(_logging.ERROR)
    scapy_conf.verb = 0

    clear_screen()
    banner()

    # Root check for live capture
    if args.interface and os.getuid() != 0:
        err("Live capture requires root / sudo.")
        sys.exit(1)

    try:
        main_menu(args)
    except KeyboardInterrupt:
        print(clr(f"\n\n  [✔] OCTOPUS stopped. — {WEBSITE}\n", C.YELLOW))
    except Exception as e:
        err(f"Fatal error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)
