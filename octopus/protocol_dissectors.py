from __future__ import annotations

from .optional_deps import DNS, IP, Raw, TCP, UDP

import base64
import datetime
import re
import struct
from typing import Callable, Optional

from .color_engine import C, clr
from .constants_configuration import CRED_KEYWORDS, PROTO_PORTS
from .data_models import CredEvent, FlowKey
from .deduplication import Deduplicator
from .flow_tracker import FlowTracker
from .geo_enrichment import GeoLookup
from .logging_engine import Logger
from .statistics import STATS
from .optional_deps import HTTPRequest, HTTP_LAYER_OK

class Dissector:
    """Base class for all protocol dissectors."""

    def __init__(self, logger: Logger, geo: GeoLookup, dedup: Deduplicator,
                 flows: FlowTracker, cfg: dict):
        self.logger = logger
        self.geo    = geo
        self.dedup  = dedup
        self.flows  = flows
        self.cfg    = cfg

    def _make_event(self, proto: str, tag: str, src: str, sport: int,
                    dst: str, dport: int, data: dict,
                    severity: str = "MEDIUM") -> Optional[CredEvent]:
        ev = CredEvent(
            timestamp = datetime.datetime.now().isoformat(),
            proto     = proto,
            tag       = tag,
            src_ip    = src,
            src_port  = sport,
            dst_ip    = dst,
            dst_port  = dport,
            data      = data,
            geo_src   = self.geo.lookup(src),
            geo_dst   = self.geo.lookup(dst),
            severity  = severity,
        )
        fp = ev.fingerprint()
        if not self.dedup.is_new(fp):
            return None
        return ev

    def _emit(self, ev: CredEvent, display_fn: Callable) -> None:
        if ev is None:
            return
        STATS.cred(ev.proto, ev.src_ip)
        STATS.add_recent(ev.tag, ev.src_ip)
        self.logger.event(ev)
        if not self.cfg.get("quiet"):
            display_fn(ev)

    def process(self, pkt) -> None:
        raise NotImplementedError


def _tag_line(tag: str, color_code: str, src: str, sport: int,
              dst: str, dport: int, extra: str = "") -> None:
    geo = ""
    ts  = datetime.datetime.now().strftime("%H:%M:%S")
    print(
        f"  {clr(ts, C.GREY)}  "
        f"{clr(f'[{tag}]', color_code):<28}"
        f"  {clr(src, C.WHITE)}:{clr(str(sport), C.DIM)}"
        f" → {clr(dst, C.WHITE)}:{clr(str(dport), C.DIM)}"
        + (f"\n  {clr('│', C.DIM)}  {clr(extra, C.YELLOW)}" if extra else "")
    )


class DNSDissector(Dissector):
    def process(self, pkt) -> None:
        if not (pkt.haslayer(DNS) and pkt[DNS].qr == 0):
            return
        try:
            qname = pkt[DNS].qd.qname.decode("utf-8", errors="ignore").rstrip(".")
            src   = pkt[IP].src if pkt.haslayer(IP) else "?"
            ev    = self._make_event("DNS", "DNS QUERY", src, 0, "0.0.0.0", 53,
                                     {"query": qname}, severity="LOW")
            if ev:
                self._emit(ev, lambda e: _tag_line("DNS", C.CYAN, e.src_ip, e.src_port,
                                                   e.dst_ip, e.dst_port, qname))
        except Exception:
            pass


class HTTPDissector(Dissector):
    def process(self, pkt) -> None:
        if not (HTTP_LAYER_OK and pkt.haslayer(HTTPRequest)):
            return
        try:
            src    = pkt[IP].src if pkt.haslayer(IP) else "?"
            sport  = pkt[TCP].sport if pkt.haslayer(TCP) else 0
            dport  = pkt[TCP].dport if pkt.haslayer(TCP) else 80
            dst    = pkt[IP].dst   if pkt.haslayer(IP) else "?"
            req    = pkt[HTTPRequest]
            host   = (req.Host   or b"").decode(errors="ignore")
            path   = (req.Path   or b"/").decode(errors="ignore")
            method = (req.Method or b"?").decode(errors="ignore")
            url    = f"http://{host}{path}"

            ev = self._make_event("HTTP", "HTTP REQUEST", src, sport, dst, dport,
                                  {"method": method, "url": url}, severity="LOW")
            if ev:
                self._emit(ev, lambda e: _tag_line("HTTP", C.GREEN, e.src_ip, e.src_port,
                                                   e.dst_ip, e.dst_port, f"{method} {url}"))

            # Authorization header
            auth_val = None
            if hasattr(req, "Authorization") and req.Authorization:
                auth_val = req.Authorization.decode(errors="ignore").strip()
            # Cookie
            cookie_val = None
            if hasattr(req, "Cookie") and req.Cookie:
                cookie_val = req.Cookie.decode(errors="ignore")[:200]

            if auth_val and auth_val.lower().startswith("basic "):
                try:
                    decoded = base64.b64decode(auth_val[6:]).decode("utf-8", errors="ignore")
                    parts   = decoded.split(":", 1)
                    data    = {"user": parts[0], "pass": parts[1] if len(parts) > 1 else ""}
                    ev2     = self._make_event("HTTP", "BASIC AUTH", src, sport, dst, dport,
                                              data, severity="CRITICAL")
                    if ev2:
                        self._emit(ev2, lambda e: _tag_line("BASIC AUTH", C.RED + C.BOLD,
                                                            e.src_ip, e.src_port,
                                                            e.dst_ip, e.dst_port,
                                                            f"{data['user']} : {data['pass']}"))
                except Exception:
                    pass

            elif auth_val and auth_val.lower().startswith("bearer "):
                token = auth_val[7:].strip()
                ev2   = self._make_event("HTTP", "BEARER TOKEN", src, sport, dst, dport,
                                        {"token": token[:80]}, severity="HIGH")
                if ev2:
                    self._emit(ev2, lambda e: _tag_line("BEARER TOKEN", C.RED,
                                                        e.src_ip, e.src_port,
                                                        e.dst_ip, e.dst_port, token[:60]))
            if cookie_val:
                ev3 = self._make_event("HTTP", "COOKIE", src, sport, dst, dport,
                                       {"cookie": cookie_val}, severity="MEDIUM")
                if ev3:
                    self._emit(ev3, lambda e: _tag_line("COOKIE", C.ORANGE,
                                                        e.src_ip, e.src_port,
                                                        e.dst_ip, e.dst_port, cookie_val[:80]))
        except Exception:
            pass


class HTTPSDissector(Dissector):
    """Extracts SNI from TLS ClientHello."""
    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        dport = pkt[TCP].dport
        if dport not in (443, 8443):
            return
        try:
            raw = pkt[Raw].load
            sni = self._extract_sni(raw)
            if sni:
                src   = pkt[IP].src if pkt.haslayer(IP) else "?"
                dst   = pkt[IP].dst if pkt.haslayer(IP) else "?"
                sport = pkt[TCP].sport
                ev    = self._make_event("HTTPS", "TLS SNI", src, sport, dst, dport,
                                        {"sni": sni}, severity="LOW")
                if ev:
                    self._emit(ev, lambda e: _tag_line("TLS SNI", C.TEAL,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port, sni))
        except Exception:
            pass

    @staticmethod
    def _extract_sni(data: bytes) -> Optional[str]:
        try:
            if data[0] != 0x16:   # TLS Handshake
                return None
            if data[5] != 0x01:   # ClientHello
                return None
            idx = 43
            idx += data[idx] + 1          # session id
            cs_len = struct.unpack("!H", data[idx:idx+2])[0]
            idx += 2 + cs_len
            cm_len = data[idx]
            idx += 1 + cm_len
            ext_len = struct.unpack("!H", data[idx:idx+2])[0]
            idx += 2
            end = idx + ext_len
            while idx < end:
                ext_type = struct.unpack("!H", data[idx:idx+2])[0]
                ext_data_len = struct.unpack("!H", data[idx+2:idx+4])[0]
                if ext_type == 0:  # SNI
                    sni_list_len = struct.unpack("!H", data[idx+4:idx+6])[0]
                    name_type    = data[idx+6]
                    name_len     = struct.unpack("!H", data[idx+7:idx+9])[0]
                    sni          = data[idx+9:idx+9+name_len].decode("utf-8", errors="ignore")
                    return sni
                idx += 4 + ext_data_len
        except Exception:
            pass
        return None


class FTPDissector(Dissector):
    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        if dport != 21 and sport != 21:
            return
        try:
            src     = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst     = pkt[IP].dst if pkt.haslayer(IP) else "?"
            payload = pkt[Raw].load.decode("utf-8", errors="ignore").strip()
            up      = payload.upper()

            if up.startswith("USER "):
                user = payload[5:].strip()
                ev   = self._make_event("FTP", "FTP USER", src, sport, dst, dport,
                                       {"user": user}, severity="MEDIUM")
                if ev:
                    self._emit(ev, lambda e: _tag_line("FTP USER", C.YELLOW,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port, user))
            elif up.startswith("PASS "):
                pw  = payload[5:].strip()
                ev  = self._make_event("FTP", "FTP PASS", src, sport, dst, dport,
                                      {"pass": pw}, severity="CRITICAL")
                if ev:
                    self._emit(ev, lambda e: _tag_line("FTP PASS", C.RED + C.BOLD,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port, pw))
            elif up.startswith("PORT "):
                ev = self._make_event("FTP", "FTP PORT", src, sport, dst, dport,
                                      {"cmd": payload}, severity="LOW")
                if ev:
                    self._emit(ev, lambda e: _tag_line("FTP PORT", C.DIM + C.WHITE,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port, payload))
        except Exception:
            pass


class SSHDissector(Dissector):
    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
        if 22 not in (sport, dport):
            return
        try:
            src     = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst     = pkt[IP].dst if pkt.haslayer(IP) else "?"
            payload = pkt[Raw].load.decode("utf-8", errors="ignore")
            if payload.startswith("SSH-"):
                banner_line = payload.splitlines()[0].strip()
                ev = self._make_event("SSH", "SSH BANNER", src, sport, dst, dport,
                                      {"banner": banner_line}, severity="LOW")
                if ev:
                    self._emit(ev, lambda e: _tag_line("SSH BANNER", C.BLUE,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port, banner_line))
        except Exception:
            pass


class TelnetDissector(Dissector):
    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        if dport != 23 and sport != 23:
            return
        try:
            src = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst = pkt[IP].dst if pkt.haslayer(IP) else "?"
            fkey = FlowKey(src, dst, sport, dport, "TCP")
            full = self.flows.feed(fkey, pkt[Raw].load)
            text = full.decode("utf-8", errors="ignore")
            text_clean = re.sub(r"\xff[\xfa-\xff][\x00-\xff]*?\xff\xf0|[\x00-\x08\x0b-\x1f\x7f]", "", text)

            kws = ["password", "passwd", "login", "username"]
            if any(kw in text_clean.lower() for kw in kws):
                snippet = text_clean.strip()[:150]
                ev = self._make_event("TELNET", "TELNET CREDS?", src, sport, dst, dport,
                                      {"snippet": snippet}, severity="HIGH")
                if ev:
                    self._emit(ev, lambda e: _tag_line("TELNET CREDS?", C.RED,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port, snippet[:100]))
        except Exception:
            pass


class SMTPDissector(Dissector):
    PORTS = frozenset([25, 465, 587])

    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        if dport not in self.PORTS:
            return
        try:
            src     = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst     = pkt[IP].dst if pkt.haslayer(IP) else "?"
            payload = pkt[Raw].load.decode("utf-8", errors="ignore").strip()
            up      = payload.upper()

            if "AUTH LOGIN" in up:
                ev = self._make_event("SMTP", "SMTP AUTH LOGIN", src, sport, dst, dport,
                                      {"detail": "AUTH LOGIN sequence started"}, severity="HIGH")
                if ev:
                    self._emit(ev, lambda e: _tag_line("SMTP AUTH LOGIN", C.YELLOW,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port,
                                                       "AUTH LOGIN initiated"))

            if "AUTH PLAIN" in up:
                parts = payload.split()
                if len(parts) > 2:
                    try:
                        raw_b64 = parts[-1]
                        decoded = base64.b64decode(raw_b64).decode("utf-8", errors="ignore")
                        creds   = decoded.split("\x00")
                        if len(creds) >= 3:
                            user = creds[1]
                            pw   = creds[2]
                            ev   = self._make_event("SMTP", "SMTP AUTH PLAIN",
                                                    src, sport, dst, dport,
                                                    {"user": user, "pass": pw},
                                                    severity="CRITICAL")
                            if ev:
                                self._emit(ev, lambda e: _tag_line("SMTP AUTH PLAIN",
                                                                   C.RED + C.BOLD,
                                                                   e.src_ip, e.src_port,
                                                                   e.dst_ip, e.dst_port,
                                                                   f"{user} : {pw}"))
                    except Exception:
                        pass

            # Base64 blob (mid-session AUTH LOGIN credential exchange)
            stripped = payload.strip()
            if (len(stripped) > 10 and
                    re.fullmatch(r"[A-Za-z0-9+/]+=*", stripped)):
                try:
                    decoded = base64.b64decode(stripped).decode("utf-8", errors="ignore")
                    if "@" in decoded or ":" in decoded or len(decoded) > 3:
                        ev = self._make_event("SMTP", "SMTP BASE64 CRED",
                                              src, sport, dst, dport,
                                              {"decoded": decoded}, severity="HIGH")
                        if ev:
                            self._emit(ev, lambda e: _tag_line("SMTP BASE64",
                                                               C.RED, e.src_ip,
                                                               e.src_port, e.dst_ip,
                                                               e.dst_port, decoded[:80]))
                except Exception:
                    pass
        except Exception:
            pass


class POP3Dissector(Dissector):
    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        if dport != 110:
            return
        try:
            src     = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst     = pkt[IP].dst if pkt.haslayer(IP) else "?"
            payload = pkt[Raw].load.decode("utf-8", errors="ignore").strip()
            up      = payload.upper()

            if up.startswith("USER "):
                user = payload[5:].strip()
                ev   = self._make_event("POP3", "POP3 USER", src, sport, dst, dport,
                                       {"user": user}, severity="MEDIUM")
                if ev:
                    self._emit(ev, lambda e: _tag_line("POP3 USER", C.YELLOW,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port, user))
            elif up.startswith("PASS "):
                pw  = payload[5:].strip()
                ev  = self._make_event("POP3", "POP3 PASS", src, sport, dst, dport,
                                      {"pass": pw}, severity="CRITICAL")
                if ev:
                    self._emit(ev, lambda e: _tag_line("POP3 PASS", C.RED + C.BOLD,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port, pw))
            elif up.startswith("APOP "):
                ev = self._make_event("POP3", "POP3 APOP", src, sport, dst, dport,
                                      {"cmd": payload[:80]}, severity="MEDIUM")
                if ev:
                    self._emit(ev, lambda e: _tag_line("POP3 APOP", C.YELLOW,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port,
                                                       "MD5 challenge-response"))
        except Exception:
            pass


class IMAPDissector(Dissector):
    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        if dport not in (143, 993):
            return
        try:
            src     = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst     = pkt[IP].dst if pkt.haslayer(IP) else "?"
            payload = pkt[Raw].load.decode("utf-8", errors="ignore").strip()
            up      = payload.upper()

            if "LOGIN" in up:
                parts = payload.split(maxsplit=3)
                if len(parts) >= 4 and parts[1].upper() == "LOGIN":
                    user = parts[2].strip('"')
                    pw   = parts[3].strip('"')
                    ev   = self._make_event("IMAP", "IMAP LOGIN", src, sport, dst, dport,
                                           {"user": user, "pass": pw}, severity="CRITICAL")
                    if ev:
                        self._emit(ev, lambda e: _tag_line("IMAP LOGIN", C.RED + C.BOLD,
                                                           e.src_ip, e.src_port,
                                                           e.dst_ip, e.dst_port,
                                                           f"{user} : {pw}"))

            if "AUTHENTICATE PLAIN" in up or "AUTHENTICATE LOGIN" in up:
                ev = self._make_event("IMAP", "IMAP AUTHENTICATE", src, sport, dst, dport,
                                      {"cmd": payload[:80]}, severity="HIGH")
                if ev:
                    self._emit(ev, lambda e: _tag_line("IMAP AUTH", C.RED,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port,
                                                       payload[:60]))
        except Exception:
            pass


class LDAPDissector(Dissector):
    """Detects LDAP Simple Bind credentials (cleartext)."""
    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        if dport not in (389, 636):
            return
        try:
            src = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst = pkt[IP].dst if pkt.haslayer(IP) else "?"
            raw = pkt[Raw].load
            # LDAP BindRequest: tag 0x60, within that look for simple auth (0x80)
            if len(raw) > 5 and raw[0] == 0x30:  # SEQUENCE
                text = raw.decode("latin-1", errors="ignore")
                # Crude heuristic: look for printable strings after 0x80 tag
                idx = raw.find(b"\x80")
                if idx > 0:
                    length = raw[idx+1]
                    cred   = raw[idx+2:idx+2+length].decode("utf-8", errors="ignore")
                    if cred and len(cred) > 1:
                        ev = self._make_event("LDAP", "LDAP BIND CRED", src, sport, dst, dport,
                                              {"credential": cred}, severity="CRITICAL")
                        if ev:
                            self._emit(ev, lambda e: _tag_line("LDAP BIND CRED", C.RED + C.BOLD,
                                                               e.src_ip, e.src_port,
                                                               e.dst_ip, e.dst_port, cred[:80]))
        except Exception:
            pass


class MySQLDissector(Dissector):
    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        if dport != 3306 and sport != 3306:
            return
        try:
            src = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst = pkt[IP].dst if pkt.haslayer(IP) else "?"
            raw = pkt[Raw].load
            # MySQL handshake Login Request: packet #1 from client, capability flags at offset 4
            if len(raw) > 36 and raw[3] == 0x01:  # sequence = 1 (client response)
                # Skip 4-byte header + 4-byte capability + 4 max_packet + 1 charset + 23 reserved
                offset = 4 + 4 + 4 + 1 + 23
                null   = raw.find(b"\x00", offset)
                if null > offset:
                    username = raw[offset:null].decode("utf-8", errors="ignore")
                    if username.isascii() and len(username) > 0:
                        ev = self._make_event("MYSQL", "MYSQL LOGIN", src, sport, dst, dport,
                                              {"user": username}, severity="HIGH")
                        if ev:
                            self._emit(ev, lambda e: _tag_line("MYSQL LOGIN", C.ORANGE,
                                                               e.src_ip, e.src_port,
                                                               e.dst_ip, e.dst_port,
                                                               f"user={username}"))
        except Exception:
            pass


class RedisDissector(Dissector):
    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        if dport != 6379:
            return
        try:
            src     = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst     = pkt[IP].dst if pkt.haslayer(IP) else "?"
            payload = pkt[Raw].load.decode("utf-8", errors="ignore")
            if "AUTH" in payload.upper():
                lines = payload.splitlines()
                for i, line in enumerate(lines):
                    if line.strip().upper() == "AUTH" and i + 1 < len(lines):
                        pw  = lines[i+1].strip()
                        ev  = self._make_event("REDIS", "REDIS AUTH", src, sport, dst, dport,
                                              {"pass": pw}, severity="CRITICAL")
                        if ev:
                            self._emit(ev, lambda e: _tag_line("REDIS AUTH", C.RED + C.BOLD,
                                                               e.src_ip, e.src_port,
                                                               e.dst_ip, e.dst_port, pw))
        except Exception:
            pass


class RDPDissector(Dissector):
    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        if dport != 3389:
            return
        try:
            src = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst = pkt[IP].dst if pkt.haslayer(IP) else "?"
            raw = pkt[Raw].load
            # RDP Connection Request (TPKT + COTP + X.224)
            if len(raw) > 11 and raw[0] == 0x03 and raw[1] == 0x00:
                ev = self._make_event("RDP", "RDP CONNECT", src, sport, dst, dport,
                                      {"note": "RDP connection request"}, severity="LOW")
                if ev:
                    self._emit(ev, lambda e: _tag_line("RDP CONNECT", C.BLUE,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port,
                                                       "RDP connection attempt"))
        except Exception:
            pass


class NTLMDissector(Dissector):
    """Detects NTLM messages embedded in any protocol."""
    NTLM_SIG = b"NTLMSSP\x00"

    def process(self, pkt) -> None:
        if not pkt.haslayer(Raw):
            return
        raw = pkt[Raw].load
        if self.NTLM_SIG not in raw:
            return
        try:
            src   = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst   = pkt[IP].dst if pkt.haslayer(IP) else "?"
            sport = pkt[TCP].sport if pkt.haslayer(TCP) else 0
            dport = pkt[TCP].dport if pkt.haslayer(TCP) else 0
            idx   = raw.index(self.NTLM_SIG)
            msg_type = struct.unpack("<I", raw[idx+8:idx+12])[0] if len(raw) > idx+12 else 0
            type_str  = {1: "NEGOTIATE", 2: "CHALLENGE", 3: "AUTHENTICATE"}.get(msg_type, f"TYPE{msg_type}")
            ev = self._make_event("NTLM", f"NTLM {type_str}", src, sport, dst, dport,
                                  {"type": type_str}, severity="HIGH")
            if ev:
                self._emit(ev, lambda e: _tag_line(f"NTLM {type_str}", C.PINK,
                                                   e.src_ip, e.src_port,
                                                   e.dst_ip, e.dst_port,
                                                   f"NTLM {type_str} detected"))
        except Exception:
            pass


class SIPDissector(Dissector):
    def process(self, pkt) -> None:
        if not pkt.haslayer(Raw):
            return
        dport = pkt[TCP].dport if pkt.haslayer(TCP) else (pkt[UDP].dport if pkt.haslayer(UDP) else 0)
        if dport not in (5060, 5061):
            return
        try:
            src     = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst     = pkt[IP].dst if pkt.haslayer(IP) else "?"
            sport   = pkt[TCP].sport if pkt.haslayer(TCP) else 0
            payload = pkt[Raw].load.decode("utf-8", errors="ignore")
            if "Authorization:" in payload or "Proxy-Authorization:" in payload:
                for line in payload.splitlines():
                    if "Authorization:" in line or "Proxy-Authorization:" in line:
                        ev = self._make_event("SIP", "SIP AUTH", src, sport, dst, dport,
                                              {"header": line.strip()[:150]}, severity="HIGH")
                        if ev:
                            self._emit(ev, lambda e: _tag_line("SIP AUTH", C.LIME,
                                                               e.src_ip, e.src_port,
                                                               e.dst_ip, e.dst_port,
                                                               line.strip()[:80]))
        except Exception:
            pass


class MQTTDissector(Dissector):
    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        if dport not in (1883, 8883):
            return
        try:
            src = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst = pkt[IP].dst if pkt.haslayer(IP) else "?"
            raw = pkt[Raw].load
            # MQTT CONNECT: first byte = 0x10
            if len(raw) > 10 and raw[0] == 0x10:
                # Parse protocol name length
                proto_len = struct.unpack("!H", raw[4:6])[0]
                proto_name = raw[6:6+proto_len].decode("utf-8", errors="ignore")
                if proto_name in ("MQTT", "MQIsdp"):
                    conn_flags = raw[9] if len(raw) > 9 else 0
                    has_user   = bool(conn_flags & 0x80)
                    has_pass   = bool(conn_flags & 0x40)
                    idx = 12 + proto_len  # skip fixed fields
                    # Skip client ID
                    cid_len = struct.unpack("!H", raw[idx:idx+2])[0]
                    idx += 2 + cid_len
                    user = pw = ""
                    if has_user and idx + 2 <= len(raw):
                        u_len = struct.unpack("!H", raw[idx:idx+2])[0]
                        user  = raw[idx+2:idx+2+u_len].decode("utf-8", errors="ignore")
                        idx  += 2 + u_len
                    if has_pass and idx + 2 <= len(raw):
                        p_len = struct.unpack("!H", raw[idx:idx+2])[0]
                        pw    = raw[idx+2:idx+2+p_len].decode("utf-8", errors="ignore")

                    ev = self._make_event("MQTT", "MQTT CONNECT",
                                         src, sport, dst, dport,
                                         {"user": user, "pass": pw, "clientid": ""},
                                         severity="CRITICAL" if pw else "HIGH")
                    if ev:
                        self._emit(ev, lambda e: _tag_line("MQTT CONNECT", C.RED + C.BOLD,
                                                           e.src_ip, e.src_port,
                                                           e.dst_ip, e.dst_port,
                                                           f"{user} : {pw}"))
        except Exception:
            pass


class KerberosDissector(Dissector):
    def process(self, pkt) -> None:
        if not (pkt.haslayer(UDP) and pkt.haslayer(Raw)):
            return
        dport = pkt[UDP].dport
        sport = pkt[UDP].sport
        if dport != 88 and sport != 88:
            return
        try:
            src = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst = pkt[IP].dst if pkt.haslayer(IP) else "?"
            raw = pkt[Raw].load
            # Kerberos AS-REQ: application tag 0x6a (APPLICATION 10)
            if len(raw) > 10 and raw[4] == 0x6a:
                ev = self._make_event("KERBEROS", "KRB5 AS-REQ",
                                      src, sport, dst, dport,
                                      {"note": "Kerberos AS-REQ detected"}, severity="MEDIUM")
                if ev:
                    self._emit(ev, lambda e: _tag_line("KRB5 AS-REQ", C.TEAL,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port,
                                                       "Authentication Service Request"))
            elif len(raw) > 10 and raw[4] == 0x6c:  # TGS-REQ
                ev = self._make_event("KERBEROS", "KRB5 TGS-REQ",
                                      src, sport, dst, dport,
                                      {"note": "Kerberos TGS-REQ detected"}, severity="MEDIUM")
                if ev:
                    self._emit(ev, lambda e: _tag_line("KRB5 TGS-REQ", C.TEAL,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port,
                                                       "Ticket Granting Service Request"))
        except Exception:
            pass


class ModbusDissector(Dissector):
    FUNCTION_CODES = {
        1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Regs",
        4: "Read Input Regs", 5: "Write Single Coil", 6: "Write Single Reg",
        15: "Write Multiple Coils", 16: "Write Multiple Regs",
    }
    def process(self, pkt) -> None:
        if not (pkt.haslayer(TCP) and pkt.haslayer(Raw)):
            return
        dport = pkt[TCP].dport
        sport = pkt[TCP].sport
        if dport != 502:
            return
        try:
            src = pkt[IP].src if pkt.haslayer(IP) else "?"
            dst = pkt[IP].dst if pkt.haslayer(IP) else "?"
            raw = pkt[Raw].load
            if len(raw) >= 8:
                func_code = raw[7]
                desc = self.FUNCTION_CODES.get(func_code, f"FC {func_code}")
                ev = self._make_event("MODBUS", "MODBUS FC",
                                      src, sport, dst, dport,
                                      {"function": desc}, severity="LOW")
                if ev:
                    self._emit(ev, lambda e: _tag_line("MODBUS FC", C.GREY,
                                                       e.src_ip, e.src_port,
                                                       e.dst_ip, e.dst_port, desc))
        except Exception:
            pass


class GenericCredHunter(Dissector):
    """Last-resort keyword-based credential hunter on all ports."""
    def process(self, pkt) -> None:
        if not pkt.haslayer(Raw):
            return
        try:
            src   = pkt[IP].src  if pkt.haslayer(IP)  else "?"
            dst   = pkt[IP].dst  if pkt.haslayer(IP)  else "?"
            sport = pkt[TCP].sport if pkt.haslayer(TCP) else (pkt[UDP].sport if pkt.haslayer(UDP) else 0)
            dport = pkt[TCP].dport if pkt.haslayer(TCP) else (pkt[UDP].dport if pkt.haslayer(UDP) else 0)

            raw  = pkt[Raw].load
            text = raw.decode("utf-8", errors="ignore")
            text_lower = text.lower()

            hits = [kw for kw in CRED_KEYWORDS if kw in text_lower]
            if not hits:
                return

            lines = [
                line.strip()[:120]
                for line in text.splitlines()
                if any(kw in line.lower() for kw in hits)
            ]
            if not lines:
                return

            snippet = " | ".join(lines[:3])
            proto   = self._guess_proto(dport)
            ev      = self._make_event(proto, "POSSIBLE CREDS",
                                       src, sport, dst, dport,
                                       {"keywords": hits[:5], "snippet": snippet},
                                       severity="MEDIUM")
            if ev:
                self._emit(ev, lambda e: _tag_line(f"POSSIBLE CREDS/{proto}",
                                                   C.RED + C.BOLD,
                                                   e.src_ip, e.src_port,
                                                   e.dst_ip, e.dst_port, snippet[:100]))
        except Exception:
            pass

    @staticmethod
    def _guess_proto(dport: int) -> str:
        for proto, ports in PROTO_PORTS.items():
            if dport in ports:
                return proto
        return "GENERIC"
