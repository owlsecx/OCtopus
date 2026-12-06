<h1 align="center">🦉 OCtopus</h1>

<p align="center"><b>Tactical Traffic Dissector & Credential Hunter</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OCtopus/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use OCtopus only on systems and networks you own
> or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OCtopus is fully open source.** The complete source code is published in
> this repository under the GNU GPL-2.0. Nothing is hidden: read it, build it, audit it.

OCtopus captures and dissects network traffic in real time, hunting for credentials transmitted in plaintext over unencrypted protocols. It also supports offline PCAP analysis, protocol filters, GeoIP enrichment, structured JSON logging and HTML/CSV/JSON export. Built for authorised defensive capture analysis.

---

## 💭 Why I built this

I wanted one tool that turns a live capture or a PCAP into credential findings across the cleartext protocols I actually see on assessments, with a clean export path for the report — without dragging in a heavyweight suite.

— Khaled.s.Haddad

---
## ✨ Features

- Live interface capture and offline PCAP analysis
- Credential-oriented dissection across HTTP, HTTPS/SNI, DNS, FTP, Telnet, SMTP, POP3, IMAP, SSH, RDP, LDAP, MySQL, Redis, Kerberos, NTLM, SIP, MQTT and Modbus
- JSON / plaintext logging with optional PCAP write-out
- Protocol filter (`--protocols`), GeoIP DB, dedup TTL, quiet/verbose modes
- Export to JSON / CSV / HTML after a capture
- Interactive menu: Live Capture, Analyze PCAP, Export Report, View Statistics, Decode Lab

---

## ⚙️ Requirements

- **Linux**
- From source: Python 3.8+ and [Scapy](https://scapy.net/) (`pip install scapy`)
- Optional: GeoIP2 City DB for `--geoip`
- Live capture / raw sockets typically need **root** (`sudo`)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OCtopus` from the
[v1.0 release](https://github.com/owlsecx/OCtopus/releases/tag/v1.0):

```bash
chmod +x OCtopus
sudo ./OCtopus
```

**From source:**

```bash
git clone https://github.com/owlsecx/OCtopus.git
cd OCtopus
pip install scapy
sudo python3 OCtopus.py
```

---

## 🚀 Usage

Launch with no arguments for the interactive menu, or drive it from the CLI:

```bash
sudo ./OCtopus
sudo ./OCtopus -i eth0
sudo ./OCtopus -i eth0 -l session.log --json events.json
./OCtopus --pcap capture.pcap
sudo ./OCtopus -i eth0 --protocols HTTP,FTP,DNS
sudo ./OCtopus -i eth0 --export html --out report.html
./OCtopus --help
```

---

## 🗂️ Project layout

```
OCtopus.py     single-file source (traffic dissector + interactive menu)
LICENSE        GNU GPL-2.0 (verbatim)
```

---

## 🔍 Transparency

OCtopus is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
This tool links against [Scapy](https://scapy.net/) (GPL-2.0), so the tool as a
whole is distributed under GPL-2.0.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OCtopus/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OCtopus is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0](LICENSE).

This tool links against Scapy (GPL-2.0), so the tool as a whole is distributed
under GPL-2.0. Its full source code is published in this repository (`OCtopus.py`).

> Other OwlSec tools are separate, independent programs and remain under their
> own licences. This licence applies only to this repository.
