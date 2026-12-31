from __future__ import annotations

try:
    from scapy.all import (
        sniff, IP, IPv6, TCP, UDP, DNS, DNSQR, Raw,
        get_if_list, get_if_addr, rdpcap, wrpcap,
        load_layer, conf as scapy_conf
    )
    from scapy.layers.l2 import Ether
    SCAPY_OK = True
except ImportError:
    sniff = IP = IPv6 = TCP = UDP = DNS = DNSQR = Raw = None
    get_if_list = get_if_addr = rdpcap = wrpcap = None
    load_layer = scapy_conf = Ether = None
    SCAPY_OK = False


try:
    load_layer("http")
    from scapy.layers.http import HTTPRequest, HTTPResponse
    HTTP_LAYER_OK = True
except Exception:
    HTTPRequest = HTTPResponse = None
    HTTP_LAYER_OK = False


try:
    import geoip2.database as geoip2_db
    GEOIP_OK = True
except ImportError:
    geoip2_db = None
    GEOIP_OK = False


try:
    import termios
    import tty
    TTY_OK = True
except ImportError:
    termios = tty = None
    TTY_OK = False

