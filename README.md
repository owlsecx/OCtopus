<h1 align="center">🦉 OCtopus</h1>

<p align="center"><b>Tactical Traffic Dissector & Credential Hunter</b><br/>
live capture · PCAP analysis · 18 protocol dissectors · dedup · GeoIP · JSON / CSV / HTML export</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-2.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Deps-scapy-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps scapy"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCtopus/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Capture and analyse traffic only on networks you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCtopus is fully open source.** The complete source code is published in this
> repository under the GNU GPL-2.0. Nothing is hidden: read it, build it, audit it.

OCtopus is a real-time traffic dissector and credential hunter. It captures live
packets (or replays a PCAP), reconstructs flows, and pulls cleartext credentials and
artefacts out of a long list of protocols — then logs, deduplicates, alerts, and
exports what it finds. Live capture needs root; PCAP analysis runs fine unprivileged.

**Protocols:** HTTP · HTTPS (SNI) · DNS · FTP · Telnet · SMTP · POP3 · IMAP · SSH ·
RDP · LDAP · MySQL · Redis · Kerberos · NTLM · SIP · MQTT · Modbus.

---

## 💭 Why I built this

On an engagement I want one window that just watches the wire and shouts when a
cleartext credential goes past — FTP, an HTTP basic-auth header, an SMTP `AUTH LOGIN`,
a DNS query that shouldn't be happening. The existing tools each did a slice of that,
and none of them reconstructed flows and deduplicated the way I wanted, so I kept
alt-tabbing between three terminals. OCtopus is my single pane: it dissects the
protocols I actually see, pulls the credentials out, and keeps a live tally so I can
tell at a glance whether a segment is leaking. I made GeoIP and the HTTP layer
optional on purpose — the tool has to still run on a stripped box with nothing but
scapy, and degrade quietly instead of crashing. The offline PCAP mode and decode lab
are for afterwards, when I'm back at my desk picking a capture apart.

---

## ✨ Features

- **Real-time capture** with BPF filtering, and offline **PCAP replay / analysis**.
- **Multi-protocol credential extraction** across the protocol list above.
- **Protocol-aware flow reconstruction**.
- **Live statistics dashboard** and per-protocol hit counts.
- **Structured logging** — JSON and plaintext.
- **Alert thresholds** and credential **deduplication**.
- **Optional GeoIP enrichment** (graceful degradation when `geoip2` is absent).
- **Offline decode lab** — multi-codec decoder for captured artefacts.
- **Export** to JSON / CSV / HTML report.

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ and [scapy](https://scapy.net/) (required)
- Optional: [geoip2](https://pypi.org/project/geoip2/) for GeoIP enrichment (`pip install ".[geoip]"`)
- Live capture needs root; PCAP analysis runs unprivileged

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCtopus` from the
[v1.0 release](https://github.com/owlsecx/OCtopus/releases/tag/v1.0):

```bash
chmod +x OCtopus
./OCtopus --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCtopus.git
cd OCtopus
python3 -m octopus --help        # run in place
pip install .                  # or install the `octopus` command
```

---

## 🚀 Usage

```bash
OCtopus                                                     # interactive menu
sudo OCtopus -i eth0                                        # live capture (needs root)
sudo OCtopus -i eth0 --protocols http,ftp,dns --json creds.json
OCtopus --pcap capture.pcap                                 # offline analysis, no root
OCtopus --pcap capture.pcap --export html --out report.html
OCtopus --pcap capture.pcap -l run.log --write-pcap hits.pcap
sudo OCtopus -i eth0 --geoip /path/to/GeoLite2-City.mmdb
OCtopus --version
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`octopus/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OCtopus.desktop
octopus/
octopus/__init__.py
octopus/__main__.py
octopus/banner_ui.py
octopus/cli_argument_parser.py
octopus/color_engine.py
octopus/constants_configuration.py
octopus/data_models.py
octopus/decode_lab.py
octopus/deduplication.py
octopus/engine.py
octopus/entry_point.py
octopus/export_engine.py
octopus/flow_tracker.py
octopus/geo_enrichment.py
octopus/help.py
octopus/interface_selector.py
octopus/live_stats_dashboard.py
octopus/logging_engine.py
octopus/main_menu.py
octopus/optional_deps.py
octopus/protocol_dissectors.py
octopus/statistics.py
```

---

## 🔍 Transparency

OCtopus is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It needs scapy for capture and dissection; geoip2 is optional.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OCtopus/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0 only](LICENSE) (SPDX: `GPL-2.0-only`).
