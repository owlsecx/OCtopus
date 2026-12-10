from __future__ import annotations

from .optional_deps import rdpcap, sniff, wrpcap

from typing import List

from .banner_ui import err, hr, info, ok
from .color_engine import C, clr
from .constants_configuration import PROTO_PORTS
from .deduplication import Deduplicator
from .flow_tracker import FlowTracker
from .geo_enrichment import GeoLookup
from .live_stats_dashboard import Dashboard
from .logging_engine import Logger
from .protocol_dissectors import DNSDissector, Dissector, FTPDissector, GenericCredHunter, HTTPDissector, HTTPSDissector, IMAPDissector, KerberosDissector, LDAPDissector, MQTTDissector, ModbusDissector, MySQLDissector, NTLMDissector, POP3Dissector, RDPDissector, RedisDissector, SIPDissector, SMTPDissector, SSHDissector, TelnetDissector
from .statistics import STATS

class OctopusEngine:
    def __init__(self, cfg: dict):
        self.cfg    = cfg
        self.logger = Logger(cfg["log_file"], cfg["json_log"], cfg.get("quiet", False))
        self.geo    = GeoLookup(cfg.get("geoip_db"))
        self.dedup  = Deduplicator(cfg.get("dedup_ttl", 300))
        self.flows  = FlowTracker(cfg.get("max_flow_bytes", 65536))
        self.dash   = Dashboard()
        self._captured_pkts: List = []
        self._pcap_out = cfg.get("pcap_out")

        args = (self.logger, self.geo, self.dedup, self.flows, cfg)
        enabled = set(cfg.get("protocols", list(PROTO_PORTS.keys())))

        self.dissectors: List[Dissector] = []
        mapping = {
            "DNS":      DNSDissector,
            "HTTP":     HTTPDissector,
            "HTTPS":    HTTPSDissector,
            "FTP":      FTPDissector,
            "SSH":      SSHDissector,
            "TELNET":   TelnetDissector,
            "SMTP":     SMTPDissector,
            "POP3":     POP3Dissector,
            "IMAP":     IMAPDissector,
            "LDAP":     LDAPDissector,
            "MYSQL":    MySQLDissector,
            "REDIS":    RedisDissector,
            "RDP":      RDPDissector,
            "SIP":      SIPDissector,
            "MQTT":     MQTTDissector,
            "KERBEROS": KerberosDissector,
            "MODBUS":   ModbusDissector,
        }
        for name, cls in mapping.items():
            if name in enabled:
                self.dissectors.append(cls(*args))

        # NTLM and Generic run always
        self.dissectors.append(NTLMDissector(*args))
        self.dissectors.append(GenericCredHunter(*args))

    def handle(self, pkt) -> None:
        STATS.pkt()
        if self._pcap_out:
            self._captured_pkts.append(pkt)
        for d in self.dissectors:
            d.process(pkt)

    def _build_bpf(self) -> str:
        parts = []
        enabled = set(self.cfg.get("protocols", list(PROTO_PORTS.keys())))
        for proto in enabled:
            ports = PROTO_PORTS.get(proto, [])
            for p in ports:
                layer = "udp" if proto == "DNS" else "tcp"
                parts.append(f"{layer} port {p}")
        return " or ".join(parts) if parts else ""

    def run_live(self, iface: str) -> None:
        bpf = self._build_bpf()
        ok(f"Interface : {clr(iface, C.CYAN)}")
        ok(f"Log file  : {clr(self.cfg['log_file'], C.CYAN)}")
        ok(f"JSON log  : {clr(self.cfg['json_log'], C.CYAN)}")
        ok(f"Protocols : {clr(', '.join(self.cfg.get('protocols', [])), C.CYAN)}")
        if self._pcap_out:
            ok(f"PCAP out  : {clr(self._pcap_out, C.CYAN)}")
        info(clr("Press Ctrl+C to stop capture", C.YELLOW))
        print()
        hr()
        print()

        self.dash.start()
        try:
            sniff(iface=iface, prn=self.handle, filter=bpf, store=False)
        except PermissionError:
            err("Permission denied — run as root.")
        finally:
            self._shutdown()

    def run_pcap(self, pcap_path: str) -> None:
        ok(f"Analyzing PCAP : {clr(pcap_path, C.CYAN)}")
        info("Offline mode — no root required")
        print()
        hr()
        print()
        try:
            pkts = rdpcap(pcap_path)
            info(f"Loaded {len(pkts)} packets from {pcap_path}")
            for pkt in pkts:
                self.handle(pkt)
        except Exception as e:
            err(f"Failed to read PCAP: {e}")
        finally:
            self._shutdown()

    def _shutdown(self) -> None:
        self.dash.stop()
        self.logger.stop()
        if self._pcap_out and self._captured_pkts:
            try:
                wrpcap(self._pcap_out, self._captured_pkts)
                ok(f"PCAP saved → {self._pcap_out}")
            except Exception as e:
                err(f"Failed to write PCAP: {e}")
        self._print_summary()

    def _print_summary(self) -> None:
        snap = STATS.snapshot()
        print()
        hr("═")
        print(clr(f"  SESSION SUMMARY — {snap['uptime']}", C.BOLD + C.CYAN))
        hr()
        print(f"  {clr('Total Packets :', C.DIM)}  {clr(str(snap['packets']), C.WHITE)}")
        print(f"  {clr('Credentials   :', C.DIM)}  {clr(str(snap['creds']), C.RED + C.BOLD)}")
        print(f"  {clr('Events Logged :', C.DIM)}  {clr(str(snap['events']), C.YELLOW)}")
        print(f"  {clr('Alerts Fired  :', C.DIM)}  {clr(str(snap['alerts']), C.ORANGE)}")
        if snap["by_proto"]:
            print()
            print(f"  {clr('Hits by Protocol:', C.DIM)}")
            for proto, count in sorted(snap["by_proto"].items(), key=lambda x: -x[1]):
                bar = "█" * min(count, 40)
                print(f"    {clr(proto.ljust(16), C.CYAN)} {clr(bar, C.MAGENTA)} {clr(str(count), C.WHITE)}")
        if snap["top_src"]:
            print()
            print(f"  {clr('Top Sources:', C.DIM)}")
            for ip, count in snap["top_src"]:
                print(f"    {clr(ip.ljust(18), C.ORANGE)}  {clr(str(count), C.WHITE)} hits")
        hr("═")
        print()
