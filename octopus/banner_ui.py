from __future__ import annotations

import os

from .color_engine import C, clr
from .constants_configuration import AUTHOR, VERSION, WEBSITE

BANNER_ART = r"""
   ██████╗  ██████╗████████╗ ██████╗ ██████╗ ██╗   ██╗███████╗
  ██╔═══██╗██╔════╝╚══██╔══╝██╔═══██╗██╔══██╗██║   ██║██╔════╝
  ██║   ██║██║        ██║   ██║   ██║██████╔╝██║   ██║███████╗
  ██║   ██║██║        ██║   ██║   ██║██╔═══╝ ██║   ██║╚════██║
  ╚██████╔╝╚██████╗   ██║   ╚██████╔╝██║     ╚██████╔╝███████║
   ╚═════╝  ╚═════╝   ╚═╝    ╚═════╝ ╚═╝      ╚═════╝ ╚══════╝"""


def banner(sub: str = "") -> None:
    print(clr(BANNER_ART, C.MAGENTA))
    print(clr(f"  Tactical Traffic Dissector & Credential Hunter  v{VERSION}", C.CYAN))
    print(clr("  HTTP·DNS·FTP·Telnet·SMTP·POP3·IMAP·SSH·RDP·LDAP·MySQL·Redis·SIP·MQTT", C.WHITE))
    if sub:
        print(clr(f"  {sub}", C.GREY))
    print()
    print(clr("  " + clr("Author : ", C.DIM + C.WHITE) + clr(AUTHOR, C.CYAN) +
          clr("   |   Website : ", C.DIM + C.WHITE) + clr(WEBSITE, C.CYAN), ""))
    print(clr("─" * 70, C.MAGENTA))
    print()


def section(title: str) -> None:
    print()
    print(clr(f"  ┌─ {title}", C.YELLOW + C.BOLD))


def info(msg: str) -> None:
    print(clr(f"  {clr('[i]', C.CYAN)}  {msg}", C.WHITE))


def ok(msg: str) -> None:
    print(clr(f"  {clr('[✔]', C.GREEN)}  {msg}", C.WHITE))


def warn(msg: str) -> None:
    print(clr(f"  {clr('[!]', C.YELLOW)}  {msg}", C.YELLOW))


def err(msg: str) -> None:
    print(clr(f"  {clr('[✘]', C.RED)}  {msg}", C.RED))


def clear_screen() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def pause() -> None:
    input(clr("\n  [↩] Press Enter to continue...", C.YELLOW))


def hr(char: str = "─", width: int = 70, color: str = C.MAGENTA) -> None:
    print(clr(char * width, color))
