from __future__ import annotations

from typing import Dict, List

VERSION   = "2.0.0"


TOOL_NAME = "OCTOPUS"


AUTHOR    = "khaled.s.haddad"


WEBSITE   = "owlsec.org"


PROTO_PORTS: Dict[str, List[int]] = {
    "FTP_DATA":  [20],
    "FTP":       [21],
    "SSH":       [22],
    "TELNET":    [23],
    "SMTP":      [25, 465, 587],
    "DNS":       [53],
    "HTTP":      [80, 8080, 8000, 8888],
    "POP3":      [110],
    "IMAP":      [143, 993],
    "LDAP":      [389, 636],
    "HTTPS":     [443, 8443],
    "SMB":       [445],
    "MSSQL":     [1433],
    "MYSQL":     [3306],
    "RDP":       [3389],
    "REDIS":     [6379],
    "MQTT":      [1883, 8883],
    "MODBUS":    [502],
    "SIP":       [5060, 5061],
    "KERBEROS":  [88],
}


CRED_KEYWORDS = frozenset([
    "username=", "password=", "passwd=", "pwd=", "user=", "login=",
    "pass=", "auth=", "email=", "mail=", "token=", "secret=",
    "credential=", "api_key=", "apikey=", "access_token=", "bearer ",
    "authorization:", "x-api-key:", "x-auth-token:",
])


SENSITIVE_HEADERS = frozenset([
    "authorization", "proxy-authorization", "x-api-key",
    "x-auth-token", "x-secret", "cookie", "set-cookie",
])


DEFAULT_CONFIG = {
    "log_file":        "octopus.log",
    "json_log":        "octopus_events.json",
    "pcap_out":        None,
    "geoip_db":        None,
    "dedup_ttl":       300,
    "max_flow_bytes":  65536,
    "alert_threshold": 10,
    "verbose":         False,
    "color":           True,
    "quiet":           False,
    "protocols":       list(PROTO_PORTS.keys()),
}
