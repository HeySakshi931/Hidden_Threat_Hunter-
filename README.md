<img width="1350" height="1080" alt="hidden_threat_hunter_card_landscape" src="https://github.com/user-attachments/assets/8390c901-ca8e-4d6f-92b5-425cae1b2cae" />
# 🔍 Hidden Threat Hunter

**Discover Hidden Assets. Detect Threats. Secure Your Network.**

A Python-based LAN network scanner that discovers every device on your network, fingerprints them (phone, laptop,printer, router, IoT, camera, etc.), flags security risks, and exports clean HTML / PDF / Excel reports.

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

### 🪟 Windows

1. **Install Python 3.8+** (if not already installed)
   - Download from [python.org/downloads](https://www.python.org/downloads/)
   - During setup, check ✅ **"Add Python to PATH"**

2. **Install Npcap** (required for Scapy to capture packets)
   - Download from [npcap.com/#download](https://npcap.com/#download)
   - During install, check ✅ **"Install Npcap in WinPcap API-compatible mode"**

3. **Clone the repo and install Python dependencies**
   ```bash
   git clone https://github.com/HeySakshi931/Hidden_Threat_Hunter-.git
   cd hidden-threat-hunter
   pip install -r requirements.txt
   ```

4. **Run as Administrator** (required for network scanning)
   - Open **Command Prompt** or **PowerShell** as Administrator (right-click → "Run as administrator")
   - Navigate to the project folder and run:
     ```bash
     python hidden_threat_hunter.py
     ```

> If Python isn't recognized as a command, re-check that "Add Python to PATH" was selected during install, or use `py` instead of `python`.

### 🍎 macOS

1. **Install Python 3.8+** (if not already installed)
   - macOS often ships with an older Python; install a current version via [Homebrew](https://brew.sh/):
     ```bash
     brew install python
     ```

2. **Clone the repo and install Python dependencies**
   ```bash
   git clone https://github.com/HeySakshi931/Hidden_Threat_Hunter-.git
   cd hidden-threat-hunter
   pip3 install -r requirements.txt
   ```

3. **Run with `sudo`** (network scanning needs elevated privileges)
   ```bash
   sudo python3 hidden_threat_hunter.py
   ```

> If you see a permissions/socket error even with `sudo`, make sure you're using the same Python environment where the requirements were installed (`sudo python3 -m pip install -r requirements.txt` can help if `sudo` resolves to a different Python).

### 🐧 Linux

```bash
git clone https://github.com/HeySakshi931/Hidden_Threat_Hunter-.git
cd hidden-threat-hunter
pip install -r requirements.txt
sudo python3 hidden_threat_hunter.py
```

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
