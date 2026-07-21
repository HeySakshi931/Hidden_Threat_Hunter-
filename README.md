# 🔍 Hidden Threat Hunter

**Discover Hidden Assets. Detect Threats. Secure Your Network.**

A Python-based LAN network scanner that discovers every device on your network, fingerprints them (phone, laptop, printer, router, IoT, camera, etc.), flags security risks, and exports clean HTML / PDF / Excel reports.

## Features
- 🌐 Full LAN scan (ARP scan + ping sweep)
- 🖥️ Device fingerprinting (Mobile, Desktop, Server, IoT, Router, Printer, Camera, etc.)
- 🚨 Security risk flags (open ADB ports, exposed cameras, domain controllers, risky open ports)
- 💾 USB storage policy check on the host machine
- 📄 Report export: HTML, PDF, and Excel
- 🖥️ Works on Windows, Linux, and macOS

## ⚠️ Disclaimer
This tool is intended **only for scanning networks you own or have explicit permission to test**. Unauthorized scanning of networks you do not own or manage may be illegal in your jurisdiction. Use responsibly.

## Requirements
- Python 3.8+
- [Npcap](https://npcap.com/#download) (Windows only — required for Scapy to capture packets)
- Admin/root privileges (network scanning needs elevated permissions)

## Installation

```bash
git clone https://github.com/<your-username>/hidden-threat-hunter.git
cd hidden-threat-hunter
pip install -r requirements.txt
```

**Windows users:** also install [Npcap](https://npcap.com/#download) (check "Install Npcap in WinPcap API-compatible mode").

## Usage

Interactive mode:
```bash
python hidden_threat_hunter.py
```

Scan a specific range:
```bash
python hidden_threat_hunter.py --range 192.168.1.0/24
```

Export reports:
```bash
python hidden_threat_hunter.py --html out.html --pdf out.pdf --excel out.xlsx
```

Non-interactive (use defaults, no prompts):
```bash
python hidden_threat_hunter.py --yes
```

Run as Administrator on Windows, or with `sudo` on Linux/macOS — network scanning requires elevated privileges.

## License
MIT License — free to use, modify, and share.

## Author
Built by Sakshi Ande.
