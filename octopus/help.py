from __future__ import annotations

from .color_engine import C, clr
from .constants_configuration import TOOL_NAME, VERSION

HELP_SECTIONS = [
    ("DESCRIPTION", [
        "OCTOPUS captures and dissects network traffic in real-time,",
        "hunting for credentials transmitted in plaintext over unencrypted",
        "protocols. It also supports offline PCAP analysis and rich exports.",
    ]),
    ("USAGE", [
        "sudo python3 octopus.py",
        "sudo python3 octopus.py -i eth0",
        "sudo python3 octopus.py -i eth0 -l session.log --json events.json",
        "sudo python3 octopus.py --pcap capture.pcap",
        "sudo python3 octopus.py -i eth0 --protocols HTTP,FTP,DNS",
        "sudo python3 octopus.py -i eth0 --export html --out report.html",
    ]),
    ("ARGUMENTS", [
        "-i / --interface    Network interface (e.g. eth0, wlan0)",
        "-l / --log          Text log file  (default: octopus.log)",
        "--json              JSON events file (default: octopus_events.json)",
        "--pcap              Analyze existing PCAP file (offline mode)",
        "--write-pcap        Write captured packets to PCAP file",
        "--protocols         Comma-separated protocol filter (e.g. HTTP,FTP)",
        "--geoip             Path to GeoIP2 City DB (.mmdb)",
        "--export            Export format after capture: json|csv|html",
        "--out               Output file for export",
        "--no-color          Disable ANSI colors (for piping / logging)",
        "--quiet             Suppress terminal output (log only)",
        "--verbose           Show all packets, not just credential hits",
        "--dedup-ttl         Seconds before re-alerting same cred (default 300)",
        "-h / --help         Show this help message",
    ]),
    ("SUPPORTED PROTOCOLS", [
        "DNS       : Query logging (UDP 53)",
        "HTTP      : Method, URL, headers, Basic Auth decode (80,8080,8000)",
        "HTTPS     : SNI hostname extraction (443,8443)",
        "FTP       : USER / PASS / PORT capture (21)",
        "SSH       : Version banner detection (22)",
        "Telnet    : Cleartext keyword detection with flow reconstruction (23)",
        "SMTP      : AUTH LOGIN / PLAIN / Base64 (25,465,587)",
        "POP3      : USER / PASS / APOP (110)",
        "IMAP      : LOGIN / AUTHENTICATE commands (143,993)",
        "LDAP      : Bind request credential extraction (389,636)",
        "MySQL     : Login request / handshake auth (3306)",
        "Redis     : AUTH command detection (6379)",
        "RDP       : Connection request detection (3389)",
        "SSH       : Banner & version grab (22)",
        "SIP       : Authentication headers (5060,5061)",
        "MQTT      : CONNECT packet credential extraction (1883,8883)",
        "Modbus    : Function code logging (502)",
        "Kerberos  : AS-REQ / TGS-REQ detection (88)",
        "NTLM      : Challenge / Response detection (any port)",
        "Generic   : Keyword-based credential hunting (all ports)",
    ]),
    ("OUTPUT SEVERITY TAGS", [
        "CRITICAL  : Clear-text credentials fully extracted (user + pass)",
        "HIGH      : Partial credentials or encoded auth detected",
        "MEDIUM    : Possible credentials via keyword match",
        "LOW       : Protocol metadata (DNS query, SSH banner, etc.)",
    ]),
    ("NOTES", [
        "Requires root / Administrator privileges for live capture.",
        "Offline PCAP mode (--pcap) does NOT require root.",
        "All events are timestamped and written to log + JSON.",
        "Press Ctrl+C to stop capture and view final statistics.",
        "Use --export html for a full HTML report with charts.",
    ]),
    ("DISCLAIMER", [
        "Use OCTOPUS only on networks you own or are explicitly",
        "authorized to test. Unauthorized packet interception is",
        "illegal under the CFAA, GDPR, and equivalent legislation.",
        "The author assumes no responsibility for misuse.",
    ]),
]


def show_help() -> None:
    W = 68
    print()
    print(clr("╔" + "═" * W + "╗", C.MAGENTA))
    title = f"  {TOOL_NAME} v{VERSION} — Help & Usage  "
    print(clr("║", C.MAGENTA) +
          clr(title.center(W), C.BOLD + C.WHITE) +
          clr("║", C.MAGENTA))
    print(clr("╠" + "═" * W + "╣", C.MAGENTA))

    for sec_title, lines in HELP_SECTIONS:
        hdr = f"  ┌─ {sec_title}"
        pad = W - len(hdr)
        print(clr("║", C.MAGENTA) + clr(hdr, C.YELLOW) + " " * max(pad, 0) + clr("║", C.MAGENTA))
        for line in lines:
            inner = f"  │  {line}"
            p = W - len(inner)
            print(clr("║", C.MAGENTA) + clr(inner, C.WHITE) + " " * max(p, 0) + clr("║", C.MAGENTA))
        print(clr("║", C.MAGENTA) + " " * W + clr("║", C.MAGENTA))

    print(clr("╚" + "═" * W + "╝", C.MAGENTA))
    print()
