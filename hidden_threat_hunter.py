#!/usr/bin/env python3
"""
╔════════════════════════════════════════════════════════════════════╗
║               HIDDEN THREAT HUNTER                                  ║
║                by Ms.Sakshi Ande                                    ║
║   Discover Hidden Assets. Detect Threats. Secure Your Network.      ║
║  Full LAN scan  |  Device fingerprinting  |  Security risk flags   ║
║  HTML + PDF + Excel export  |  Camera detection  |  Attack surface ║
╚════════════════════════════════════════════════════════════════════╝

Requirements:
    pip install scapy netifaces mac-vendor-lookup colorama reportlab openpyxl
    Linux  : sudo python3 hidden_threat_hunter.py
    Windows: Run as Administrator

Usage:
    python hidden_threat_hunter.py                        # interactive
    python hidden_threat_hunter.py --range 192.168.1.0/24
    python hidden_threat_hunter.py --html out.html --pdf out.pdf --excel out.xlsx
    python hidden_threat_hunter.py --yes                  # non-interactive
"""

import argparse, ipaddress, json, os, platform, re, socket
import subprocess, threading, sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

# ── auto-install missing dependencies ───────────────────────────────────────
# Only relevant when running the raw .py with a system Python. If this is
# bundled into a --onefile PyInstaller exe, all these are already embedded
# inside the exe and this block will simply find nothing missing to do.
def _auto_install():
    # When running as a PyInstaller --onefile exe, sys.executable points to
    # the exe itself, not to python.exe. Calling pip through it would just
    # relaunch this exe recursively. All deps are already bundled inside
    # the exe at build time, so there is nothing to install — skip entirely.
    if getattr(sys, "frozen", False):
        return

    pkg_map = {
        "netifaces": "netifaces",
        "scapy": "scapy",
        "mac_vendor_lookup": "mac-vendor-lookup",
        "colorama": "colorama",
        "reportlab": "reportlab",
        "openpyxl": "openpyxl",
    }
    missing_pip_names = []
    for module_name, pip_name in pkg_map.items():
        try:
            __import__(module_name)
        except ImportError:
            missing_pip_names.append(pip_name)

    if not missing_pip_names:
        return

    print(f"[SETUP] Installing missing packages: {', '.join(missing_pip_names)} ...")
    failed = []
    for pip_name in missing_pip_names:
        try:
            subprocess.check_call([sys.executable, "-m", "pip", "install", "--quiet", pip_name],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print(f"[SETUP]   ✓ {pip_name} installed")
        except Exception:
            failed.append(pip_name)
            print(f"[SETUP]   ✗ {pip_name} failed to install (will use a fallback / skip that feature)")

    if failed:
        print(f"[SETUP] Some packages didn't install: {', '.join(failed)}. "
              f"The script will still run, just with reduced features for those. "
              f"To install manually: pip install {' '.join(failed)}")
    else:
        print("[SETUP] Done. Continuing startup...")

_auto_install()

# ── optional deps ────────────────────────────────────────────────────────────
try:
    import netifaces; HAS_NETIFACES = True
except ImportError:
    HAS_NETIFACES = False

try:
    from scapy.all import ARP, Ether, srp, conf as scapy_conf
    scapy_conf.verb = 0; HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

try:
    from mac_vendor_lookup import MacLookup
    _mac_lookup = MacLookup(); HAS_MAC_VENDOR = True
except ImportError:
    HAS_MAC_VENDOR = False

try:
    from colorama import Fore, Style, init as cinit
    cinit(autoreset=True); HAS_COLOR = True
except ImportError:
    class Fore:
        RED=GREEN=YELLOW=CYAN=MAGENTA=WHITE=BLUE=""
    class Style:
        BRIGHT=RESET_ALL=DIM=""
    HAS_COLOR = False

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.lib import colors as rlcolors
    from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer,
                                     Table, TableStyle, HRFlowable, KeepTogether)
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False

try:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter
    HAS_OPENPYXL = True
except ImportError:
    HAS_OPENPYXL = False

OS = platform.system()   # Windows | Linux | Darwin

# ═══════════════════════════════════════════════════════════════════════════
#  CONSTANTS
# ═══════════════════════════════════════════════════════════════════════════

RISK_CRITICAL = "CRITICAL"
RISK_HIGH     = "HIGH"
RISK_MEDIUM   = "MEDIUM"
RISK_LOW      = "LOW"
RISK_INFO     = "INFO"

# ═══════════════════════════════════════════════════════════════════════════
#  DEVICE FINGERPRINTING
# ═══════════════════════════════════════════════════════════════════════════

HOSTNAME_PATTERNS = [
    (r"iphone",                                    "iPhone",          "Mobile"),
    (r"ipad",                                      "iPad",            "Mobile"),
    (r"android|oneplus|pixel[^a-z]",               "Android Mobile",  "Mobile"),
    (r"galaxy|samsung",                            "Samsung Android", "Mobile"),
    (r"xiaomi|miphone|redmi|mi-",                  "Xiaomi Android",  "Mobile"),
    (r"huawei|honor",                              "Huawei Device",   "Mobile"),
    (r"oppo|realme|vivo",                          "Android Phone",   "Mobile"),
    (r"phone|mobile|cell",                         "Mobile Device",   "Mobile"),
    (r"macbook|imac|mac-mini|mac\.",               "macOS Mac",       "Desktop"),
    (r"win\d|desktop|workstation|wrk|wks|laptop",  "Windows PC",      "Desktop"),
    (r"dc\d|dc-|domaincontrol|adserver|ldap",      "Domain Server",   "Server"),
    (r"server|srv|svr|fileserver|webserver",        "Server",          "Server"),
    (r"ubuntu|debian|fedora|centos|arch|kali|linux","Linux Machine",   "Desktop"),
    (r"raspberrypi|raspberry|raspi",               "Raspberry Pi",    "IoT"),
    (r"router|gateway|gw[-\.]|fritz|dlink|tplink|netgear|asus-rt|linksys|mikrotik", "Router/Gateway", "Network"),
    (r"switch|sw-\d|swt|catalyst|procurve",        "Network Switch",  "Network"),
    (r"\bap[-\.]|wap|access.?point|unifi|aironet", "Wireless AP",     "Network"),
    (r"printer|print|hp.?laser|epson|canon|brother|mfp|ricoh|xerox", "Printer/MFP", "Printer"),
    (r"camera|cam[-\.]|nvr|dvr|cctv|hikvision|hik|dahua|axis|ipcam|"
     r"reolink|wyze|foscam|amcrest|vstarcam|swann|lorex|arlo|eufy(?!.*doorbell)|"
     r"uniview|tvt|annke|zosi|imou|tapo.?c\d|onvif", "IP Camera/NVR", "Camera"),
    (r"doorbell|ring.?doorbell",                   "Video Doorbell",  "Camera"),
    (r"nas[-\.]|synology|qnap|drobo|readynas|truenas|unraid|freenas", "NAS Storage", "NAS"),
    (r"chromecast|roku|firetv|fire-tv|shield|appletv|apple-tv|smarttv|bravia|androidtv", "Smart TV / Streamer", "IoT"),
    (r"\btv[-\. ]",                                "Smart TV",        "IoT"),
    (r"echo|alexa|nest[-\.]|hue[-\.]|iot|smartthings|smartplug|"
     r"sonoff|tuya|shelly|wemo|kasa|tp-?link.?smart|meross|broadlink|"
     r"esp32|esp8266|espressif|sonos|homepod|homekit|smartlock|"
     r"thermostat|ecobee|roomba|irobot|roborock|ecovacs|robovac", "Smart Home/IoT", "IoT"),
    (r"vm-|virtual|vmware|vbox|hyper-?v|proxmox|qemu",   "Virtual Machine", "VM"),
]

PORT_FINGERPRINTS = [
    ({3389},          "Windows PC",         "Desktop"),
    ({445},           "Windows/Samba",      "Desktop"),
    ({22, 80},        "Linux Web Server",   "Server"),
    ({22},            "Linux/Unix Host",    "Desktop"),
    ({62078},         "iPhone/iPad",        "Mobile"),
    ({5555},          "Android Device",     "Mobile"),
    ({9100},          "Printer",            "Printer"),
    ({515},           "Printer",            "Printer"),
    ({631},           "Printer",            "Printer"),
    ({554},           "IP Camera/NVR",      "Camera"),
    ({8554},          "IP Camera/NVR",      "Camera"),
    ({8000},          "IP Camera (ONVIF/Hikvision)", "Camera"),
    ({37777},         "Dahua Camera/DVR",   "Camera"),
    ({34567},         "Camera/DVR (Xiongmai-chipset)", "Camera"),
    ({8291},          "MikroTik Router",    "Network"),
    ({2049},          "NAS/NFS Storage",    "NAS"),
    ({111},           "NAS/RPC",            "NAS"),
    ({1433},          "Windows SQL Server", "Server"),
    ({3306},          "MySQL Server",       "Server"),
    ({5432},          "PostgreSQL Server",  "Server"),
    ({27017},         "MongoDB Server",     "Server"),
    ({6379},          "Redis Server",       "Server"),
    ({8008, 8009},    "Chromecast/Google Cast Device", "IoT"),
    ({1400},          "Sonos Speaker",      "IoT"),
    ({8060},          "Roku Media Device",  "IoT"),
    ({7000},          "Apple TV/AirPlay Device", "IoT"),
    ({6668},          "Tuya Smart Device",  "IoT"),
    ({1883},          "IoT Device (MQTT)",  "IoT"),
    ({8080, 80, 443}, "Router/AP",          "Network"),
]

OUI_HINTS = {
    # ── Mobile phones / tablets ──────────────────────────────────────────
    "apple":         ("Apple Device (iPhone/iPad/Mac)", "Mobile"),
    "samsung":       ("Samsung Device",       "Mobile"),
    "xiaomi":        ("Xiaomi Mobile",        "Mobile"),
    "huawei":        ("Huawei Device",        "Mobile"),
    "honor":         ("Honor Mobile",         "Mobile"),
    "oppo":          ("OPPO Mobile",          "Mobile"),
    "realme":        ("Realme Mobile",        "Mobile"),
    "vivo":          ("Vivo Mobile",          "Mobile"),
    "oneplus":       ("OnePlus Mobile",       "Mobile"),
    "google":        ("Google Device (Pixel/Nest)", "Mobile"),
    "motorola":      ("Motorola Mobile",      "Mobile"),
    "nokia":         ("Nokia Mobile",         "Mobile"),
    "lg electronics":("LG Mobile/Device",     "Mobile"),
    "zte":           ("ZTE Mobile",           "Mobile"),
    "lenovo mobile":  ("Lenovo Mobile",        "Mobile"),
    "nothing technology": ("Nothing Phone",   "Mobile"),
    "meizu":         ("Meizu Mobile",         "Mobile"),
    "asustek":       ("ASUS Device",          "Mobile"),

    # ── Network infrastructure ──────────────────────────────────────────
    "cisco":         ("Cisco Network Device", "Network"),
    "netgear":       ("Netgear Router",       "Network"),
    "tp-link":       ("TP-Link Router",       "Network"),
    "d-link":        ("D-Link Router",        "Network"),
    "ubiquiti":      ("Ubiquiti Device",      "Network"),
    "unifi":         ("Ubiquiti UniFi Device","Network"),
    "mikrotik":      ("MikroTik Router",      "Network"),
    "aruba":         ("Aruba AP",             "Network"),
    "juniper":       ("Juniper Network Gear", "Network"),
    "belkin":        ("Belkin Router/Device", "Network"),
    "linksys":       ("Linksys Router",       "Network"),
    "zyxel":         ("Zyxel Router",         "Network"),
    "buffalo":       ("Buffalo Router",       "Network"),
    "netcomm":       ("NetComm Router",       "Network"),
    "fortinet":      ("Fortinet Firewall",    "Network"),
    "sonicwall":     ("SonicWall Firewall",   "Network"),
    "extreme networks": ("Extreme Switch",    "Network"),
    "h3c":           ("H3C Network Gear",     "Network"),

    # ── Printers ─────────────────────────────────────────────────────────
    "hewlett packard": ("HP Printer",         "Printer"),
    "hp inc":        ("HP Printer",           "Printer"),
    "hewlett":       ("HP Printer",           "Printer"),
    "canon":         ("Canon Printer",        "Printer"),
    "epson":         ("Epson Printer",        "Printer"),
    "seiko epson":   ("Epson Printer",        "Printer"),
    "brother":       ("Brother Printer",      "Printer"),
    "ricoh":         ("Ricoh Printer",        "Printer"),
    "xerox":         ("Xerox Printer",        "Printer"),
    "kyocera":       ("Kyocera Printer",      "Printer"),
    "lexmark":       ("Lexmark Printer",      "Printer"),
    "konica minolta":("Konica Minolta Printer","Printer"),

    # ── Desktops / laptops / general computers ──────────────────────────
    "dell":          ("Dell Computer",        "Desktop"),
    "lenovo":        ("Lenovo Computer",      "Desktop"),
    "intel":         ("Intel-based Computer", "Desktop"),
    "acer":          ("Acer Computer",        "Desktop"),
    "msi":           ("MSI Computer",         "Desktop"),
    "gigabyte":      ("Gigabyte Computer",    "Desktop"),
    "hon hai":       ("Foxconn-built Device", "Desktop"),
    "microsoft":     ("Microsoft Device (Surface/Xbox)", "Desktop"),

    # ── IoT / smart home ─────────────────────────────────────────────────
    "raspberry":     ("Raspberry Pi",         "IoT"),
    "amazon":        ("Amazon Device (Echo/Fire/Ring)", "IoT"),
    "nest labs":     ("Google Nest",          "IoT"),
    "nest":          ("Google Nest",          "IoT"),
    "sonos":         ("Sonos Speaker",        "IoT"),
    "roku":          ("Roku Streaming Device","IoT"),
    "vizio":         ("Vizio Smart TV",       "IoT"),
    "tcl":           ("TCL Smart TV",         "IoT"),
    "espressif":     ("ESP32/ESP8266 IoT Device", "IoT"),
    "tuya":          ("Tuya Smart Device",    "IoT"),
    "sonoff":        ("Sonoff Smart Device",  "IoT"),
    "itead":         ("ITEAD/Sonoff Device",  "IoT"),
    "shelly":        ("Shelly Smart Device",  "IoT"),
    "broadlink":     ("Broadlink Smart Device","IoT"),
    "wemo":          ("Belkin WeMo Device",   "IoT"),
    "ecobee":        ("Ecobee Thermostat",    "IoT"),
    "philips":       ("Philips Hue/Device",   "IoT"),
    "signify":       ("Philips Hue (Signify)","IoT"),
    "irobot":        ("iRobot Roomba",        "IoT"),
    "roborock":      ("Roborock Vacuum",      "IoT"),
    "ecovacs":       ("Ecovacs Vacuum",       "IoT"),
    "smartthings":   ("Samsung SmartThings",  "IoT"),
    "ge lighting":   ("GE Smart Lighting",    "IoT"),
    "sengled":       ("Sengled Smart Bulb",   "IoT"),
    "tplink smart":  ("TP-Link Kasa Smart Device", "IoT"),

    # ── Cameras / NVR / DVR ──────────────────────────────────────────────
    "hikvision":     ("Hikvision Camera",     "Camera"),
    "hangzhou hikvision": ("Hikvision Camera","Camera"),
    "dahua":         ("Dahua Camera",         "Camera"),
    "zhejiang dahua":("Dahua Camera",         "Camera"),
    "axis":          ("Axis Camera",          "Camera"),
    "axis communications": ("Axis Camera",    "Camera"),
    "reolink":       ("Reolink Camera",       "Camera"),
    "wyze":          ("Wyze Camera",          "Camera"),
    "foscam":        ("Foscam Camera",        "Camera"),
    "amcrest":       ("Amcrest Camera",       "Camera"),
    "vstarcam":      ("Vstarcam Camera",      "Camera"),
    "swann":         ("Swann Camera/DVR",     "Camera"),
    "lorex":         ("Lorex Camera/DVR",     "Camera"),
    "arlo":          ("Arlo Camera",          "Camera"),
    "netvue":        ("Netvue Camera",        "Camera"),
    "eufy":          ("Eufy Camera",          "Camera"),
    "anker":         ("Anker/Eufy Device",    "Camera"),
    "uniview":       ("Uniview Camera/NVR",   "Camera"),
    "tvt":           ("TVT Camera/DVR",       "Camera"),
    "vivotek":       ("Vivotek Camera",       "Camera"),
    "geovision":     ("Geovision Camera/NVR", "Camera"),
    "xiongmai":      ("Xiongmai Camera/DVR",  "Camera"),
    "shenzhen xiongmai": ("Xiongmai Camera/DVR", "Camera"),
    "yi technology": ("Yi Home Camera",       "Camera"),
    "ring llc":      ("Ring Camera/Doorbell", "Camera"),

    # ── Virtual machines ─────────────────────────────────────────────────
    "vmware":        ("VMware Virtual Machine", "VM"),
    "virtualbox":    ("VirtualBox Virtual Machine", "VM"),
    "oracle vm":     ("Oracle VM",            "VM"),
    "xensource":     ("Xen Virtual Machine",  "VM"),
    "parallels":     ("Parallels Virtual Machine", "VM"),
    "qemu":          ("QEMU Virtual Machine", "VM"),

    # ── NAS ───────────────────────────────────────────────────────────────
    "synology":      ("Synology NAS",         "NAS"),
    "qnap":          ("QNAP NAS",             "NAS"),
    "western digital": ("WD NAS/Storage",     "NAS"),
    "seagate":       ("Seagate NAS/Storage",  "NAS"),
    "buffalo inc":   ("Buffalo NAS",          "NAS"),
    "drobo":         ("Drobo NAS",            "NAS"),
}

DEVICE_EMOJIS = {
    "Mobile":  "📱", "Desktop": "🖥️",  "Server": "🖧",
    "Network": "🌐", "Printer": "🖨️",  "Camera": "📷",
    "NAS":     "💾", "IoT":     "🏠",   "VM":     "☁️",
    "Other":   "🔌",
}


def ttl_guess(ttl):
    """Best-effort OS/device family guess from the initial IP TTL.
    Real initial TTLs are 64 (Linux/Android/iOS/most IoT), 128 (Windows),
    or 255 (network gear/some embedded stacks). We only ever see the
    post-hop value, so round up to the nearest common starting value."""
    if ttl is None:
        return None
    if ttl <= 64:
        return ("Linux/Android/IoT-class Device", "IoT")
    if ttl <= 128:
        return ("Windows Device", "Desktop")
    return ("Network/Embedded Device", "Network")


def fingerprint_device(hostname, open_ports, vendor, ttl=None):
    """Returns (label, category). Falls back through hostname -> open
    ports -> MAC vendor -> raw vendor string -> TTL heuristic, so a
    device is only ever reported as fully unidentified if none of those
    signals are available at all."""
    hn  = (hostname or "").lower()
    ps  = {p["port"] for p in (open_ports or [])}
    vnd = (vendor or "").strip()
    vnd_l = vnd.lower()

    for pattern, label, cat in HOSTNAME_PATTERNS:
        if re.search(pattern, hn, re.IGNORECASE):
            return label, cat

    for sig, label, cat in PORT_FINGERPRINTS:
        if sig & ps:
            return label, cat

    for key, (label, cat) in OUI_HINTS.items():
        if key in vnd_l:
            return label, cat

    # Vendor was resolved but isn't in our curated list — still name the
    # manufacturer instead of calling it "Unknown".
    if vnd:
        short = re.split(r"[,\(]", vnd)[0].strip()
        label = f"{short} Device" if short else "Unrecognized Vendor Device"
        return label, ("Other" if not ps else "Other")

    # No hostname, no vendor, no matching port signature — last resort
    # is the TTL-based OS family guess, which still beats a flat
    # "Unknown Device" label.
    guess = ttl_guess(ttl)
    if guess:
        label, cat = guess
        return (f"{label} (best-guess)" if not ps else f"{label} (ports open)"), cat

    return ("Unclassified Device (ports open)" if ps else "Unclassified Device"), "Other"


def device_label(label, cat):
    emoji = DEVICE_EMOJIS.get(cat, "❓")
    return f"{emoji}  {label}"


# ═══════════════════════════════════════════════════════════════════════════
#  SECURITY RISK ENGINE
# ═══════════════════════════════════════════════════════════════════════════

SENSITIVE_PORTS = {
    21:    ("FTP",        "Unencrypted file transfer — credentials sent in plaintext"),
    23:    ("Telnet",     "Unencrypted remote shell — all traffic visible in plaintext"),
    80:    ("HTTP",       "Unencrypted web interface — credentials/data sent in plaintext"),
    110:   ("POP3",       "Unencrypted email retrieval"),
    143:   ("IMAP",       "Unencrypted email access"),
    445:   ("SMB",        "Windows file sharing — common ransomware / lateral movement vector"),
    1433:  ("MSSQL",      "SQL Server exposed — database brute-force or injection risk"),
    3306:  ("MySQL",      "MySQL exposed — database brute-force or injection risk"),
    3389:  ("RDP",        "Remote Desktop exposed — brute-force or BlueKeep/CVE attacks"),
    5432:  ("PostgreSQL", "PostgreSQL exposed — database brute-force risk"),
    5555:  ("ADB",        "Android Debug Bridge open — full device control possible"),
    5900:  ("VNC",        "VNC remote access open — often has weak/no auth"),
    6379:  ("Redis",      "Redis exposed — commonly misconfigured with no auth"),
    8080:  ("HTTP-Alt",   "Alternate HTTP admin interface — check for default credentials"),
    8291:  ("Winbox",     "MikroTik Winbox — CVE-2018-14847 credential leak vulnerability"),
    9100:  ("JetDirect",  "Raw printing port — can be used to exfiltrate data via print jobs"),
    27017: ("MongoDB",    "MongoDB exposed — commonly misconfigured with no authentication"),
    2049:  ("NFS",        "NFS share exposed — may allow unauthenticated file access"),
    554:   ("RTSP",       "Camera stream exposed — video feed accessible with no/weak auth"),
    8554:  ("RTSP-Alt",   "Camera stream exposed on alternate port"),
    515:   ("LPD",        "Legacy print daemon — can be exploited for DoS or data exfil"),
    631:   ("IPP",        "Internet Printing Protocol — potential info disclosure"),
}

CATEGORY_RISKS = {
    "Camera": [
        (RISK_HIGH,    "IP Camera on network",
         "IP cameras are high-value targets — many ship with default credentials (admin/admin, admin/12345). "
         "Video feeds can be intercepted; cameras can be recruited into botnets (Mirai).",
         "Change default credentials immediately. Disable UPnP. Place on isolated VLAN. "
         "Disable RTSP if not needed. Update firmware regularly."),
        (RISK_MEDIUM,  "Camera firmware may be outdated",
         "Hikvision, Dahua, and Axis cameras have had critical CVEs (remote code execution, "
         "credential bypass). Unpatched cameras are a common initial access vector.",
         "Check manufacturer site for latest firmware. Enable auto-update if available."),
    ],
    "Mobile": [
        (RISK_MEDIUM,  "Personal mobile device on network",
         "Personal Android/iOS devices may introduce malware, perform unauthorized data exfiltration, "
         "or become a pivot point if the device is compromised. BYOD devices may lack MDM enforcement.",
         "Enforce MDM policy. Segregate personal devices on a guest VLAN. "
         "Disable ADB (Android). Ensure devices have screen lock and encryption enabled."),
    ],
    "Server": [
        (RISK_HIGH,    "Server with exposed services",
         "Servers are primary targets for attackers. Exposed database ports, SSH, and admin interfaces "
         "are common entry points. Unpatched servers are the #1 ransomware vector.",
         "Restrict access to server ports via firewall. Apply all OS/application patches. "
         "Use key-based SSH authentication. Disable root login. Enable audit logging."),
    ],
    "Desktop": [
        (RISK_MEDIUM,  "Workstation with exposed remote access",
         "Exposed RDP (3389) and SMB (445) on workstations enable lateral movement after initial compromise. "
         "EternalBlue (MS17-010), BlueKeep (CVE-2019-0708) exploit these services.",
         "Enable Windows Firewall. Disable SMBv1. Restrict RDP to VPN only. "
         "Ensure Windows Defender / EDR is active. Keep OS patched."),
    ],
    "Network": [
        (RISK_HIGH,    "Network infrastructure device exposed",
         "Routers, switches, and APs with web admin, SSH, or Telnet exposed to the LAN are primary "
         "targets. A compromised router gives an attacker full network visibility and traffic interception.",
         "Change default admin credentials. Disable Telnet, use SSH only. "
         "Restrict admin interface to management VLAN. Update firmware. Disable WPS."),
    ],
    "NAS": [
        (RISK_HIGH,    "NAS / Storage device on network",
         "NAS devices are prime ransomware targets (QNAP QLocker, Synology ransomware campaigns). "
         "Exposed NFS/SMB shares can allow unauthenticated data access. "
         "Default credentials and unpatched firmware are common attack paths.",
         "Disable QuickConnect / remote access if not needed. "
         "Enable 2FA on NAS admin. Patch firmware. Restrict SMB/NFS to trusted IPs. "
         "Enable snapshot protection against ransomware."),
    ],
    "Printer": [
        (RISK_MEDIUM,  "Printer / MFP on network",
         "Networked printers store print jobs in memory and on hard drives. "
         "JetDirect (9100) and IPP (631) can be exploited to intercept jobs, "
         "exfiltrate data, or use the printer as a pivot. Many have default admin passwords.",
         "Change default credentials. Disable JetDirect (9100) if not needed. "
         "Restrict access by IP. Enable audit logging of print jobs. Update firmware."),
    ],
    "IoT": [
        (RISK_HIGH,    "IoT / Smart Home device on network",
         "IoT devices (smart speakers, cameras, thermostats) often run outdated firmware with no "
         "auto-update, use hardcoded credentials, and have minimal security controls. "
         "They are common botnet recruitment targets and pivot points.",
         "Place IoT devices on a dedicated VLAN isolated from corporate/critical systems. "
         "Change default credentials. Enable firewall rules to restrict internet access. "
         "Regularly audit connected IoT devices."),
    ],
    "VM": [
        (RISK_MEDIUM,  "Virtual machine on network",
         "VMs may run outdated OS snapshots. VM escape vulnerabilities (Spectre/Meltdown, "
         "Venom CVE-2015-3456) can allow attackers to break out of the guest to the host. "
         "Misconfigured hypervisors expose management ports.",
         "Keep hypervisor software patched. Restrict VM management interfaces. "
         "Audit VM snapshots for outdated OS versions. Enable VM isolation."),
    ],
}

DOMAIN_CONTROLLER_RISKS = [
    (RISK_CRITICAL, "Domain Controller / Active Directory Server Detected",
     "The Domain Controller (DC) is the most critical asset in a Windows network. "
     "If compromised, an attacker gains: full domain admin rights, access to all user credentials "
     "(via DCSync attack), ability to issue Golden Tickets (Kerberos forgery), "
     "and persistent access that survives password changes. "
     "Common attacks: Kerberoasting, AS-REP Roasting, Pass-the-Hash, DCSync, BloodHound enumeration.",
     "Restrict DC access to admin-only IPs. Enable audit policies for all AD events. "
     "Deploy Microsoft Defender for Identity (MDI) or similar. "
     "Enforce tiered admin model (Tier 0 isolation). Enable LAPS for local accounts. "
     "Monitor for unusual LDAP queries and replication requests. "
     "Disable legacy protocols: NTLMv1, LLMNR, NetBIOS. Patch immediately."),
    (RISK_CRITICAL, "LDAP/Kerberos ports exposed",
     "Exposed LDAP (389/636) and Kerberos (88) indicate an Active Directory DC. "
     "Attackers can enumerate users, groups, and SPNs without credentials using tools "
     "like ldapsearch, BloodHound, or Impacket. Kerberoastable accounts can be cracked offline.",
     "Restrict LDAP access to AD-joined machines only. Enable LDAP signing and channel binding. "
     "Use strong passwords (25+ chars) for service accounts. Audit SPNs regularly."),
]

ANDROID_ADB_RISKS = [
    (RISK_CRITICAL, "Android ADB (port 5555) OPEN — Critical Risk",
     "Android Debug Bridge is open over the network. This gives FULL remote control "
     "of the Android device without any authentication: install/uninstall apps, "
     "read all files, extract SMS/contacts/photos, install spyware, intercept calls. "
     "This is the most dangerous configuration for a mobile device on a network.",
     "Immediately: adb disconnect && adb kill-server on the device. "
     "Go to Settings > Developer Options > Disable USB Debugging. "
     "Enable Developer Options only when physically needed. "
     "Factory reset if device has been exposed to untrusted networks with ADB open."),
]

CAMERA_RTSP_RISKS = [
    (RISK_CRITICAL, "Camera RTSP stream EXPOSED (ports 554/8554)",
     "The camera's video stream is accessible over the network. "
     "Without authentication (many cameras default to no RTSP auth), "
     "ANYONE on the network can watch live video. "
     "Default RTSP URL patterns: rtsp://IP/stream1, rtsp://IP/ch01.264, rtsp://admin:12345@IP/. "
     "Shodan and other scanners actively search for exposed RTSP streams.",
     "Enable RTSP authentication in camera settings. "
     "Change default camera credentials (admin/admin, admin/12345, admin/blank). "
     "Restrict RTSP access to NVR/VMS IP only via firewall. "
     "Place cameras on an isolated VLAN with no internet access. "
     "Update camera firmware to patch stream exposure vulnerabilities."),
]

TELNET_RISKS = [
    (RISK_CRITICAL, "Telnet OPEN — Unencrypted Remote Shell",
     "Telnet transmits ALL data including username and password in plaintext. "
     "Anyone on the same network segment can capture credentials with Wireshark/tcpdump. "
     "No modern device should use Telnet — it was replaced by SSH in the 1990s.",
     "Disable Telnet immediately. Enable SSH instead. "
     "Check if this is a router/switch with Telnet management enabled — replace with SSH. "
     "If device cannot run SSH, replace the device."),
]

FTP_RISKS = [
    (RISK_HIGH, "FTP OPEN — Unencrypted File Transfer",
     "FTP transmits credentials and file data in plaintext. "
     "Passive FTP is also vulnerable to bounce attacks and firewall bypasses. "
     "Anonymous FTP access may be enabled, allowing anyone to read/write files.",
     "Replace FTP with SFTP (SSH) or FTPS. "
     "If FTP must be used, restrict to specific IP ranges. "
     "Audit for anonymous FTP access (ftp://IP with user 'anonymous')."),
]

RDP_EXPOSURE_RISKS = [
    (RISK_CRITICAL, "RDP (port 3389) EXPOSED on LAN",
     "Remote Desktop Protocol exposed on the local network is a critical risk. "
     "RDP has had devastating vulnerabilities: BlueKeep (CVE-2019-0708, unauthenticated RCE), "
     "DejaBlue (CVE-2019-1181/1182), PrintNightmare. "
     "RDP brute-force is the #1 ransomware initial access vector globally. "
     "Credential stuffing and password spray attacks are automated and constant.",
     "Restrict RDP to VPN connections only — never expose directly. "
     "Enable Network Level Authentication (NLA). "
     "Enforce account lockout policy (5 attempts). "
     "Use strong passwords + MFA for all RDP accounts. "
     "Patch Windows to latest version immediately."),
]

SMB_RISKS = [
    (RISK_HIGH, "SMB (port 445) EXPOSED",
     "SMB (Windows file sharing) has been the vector for the most damaging cyberattacks in history: "
     "WannaCry ransomware (EternalBlue/MS17-010), NotPetya, and most modern ransomware campaigns. "
     "SMB credential relay (NTLM relay), Pass-the-Hash, and lateral movement via PsExec "
     "all exploit exposed SMB.",
     "Disable SMBv1 immediately (Get-SmbServerConfiguration | Set-SmbServerConfiguration -EnableSMB1Protocol $false). "
     "Apply MS17-010 patch if not already done. "
     "Restrict SMB access via Windows Firewall to required hosts only. "
     "Enable SMB signing to prevent relay attacks."),
]

REDIS_MONGO_RISKS = [
    (RISK_CRITICAL, "Database with likely NO authentication (Redis/MongoDB)",
     "Redis and MongoDB are frequently deployed without authentication enabled. "
     "Default configurations allow unauthenticated read/write access to ALL data. "
     "Exposed Redis allows writing to disk (SSH key injection, crontab injection) "
     "giving full server compromise. MongoDB data is often directly readable.",
     "Enable authentication immediately (requirepass for Redis, auth for MongoDB). "
     "Bind to localhost (127.0.0.1) — never expose to network without VPN. "
     "Enable TLS encryption for all connections. "
     "Audit existing data for unauthorized access."),
]

NFS_RISKS = [
    (RISK_HIGH, "NFS (Network File System) EXPOSED",
     "NFS shares may be accessible without authentication on the local network. "
     "Attackers can mount shares to read/write sensitive files, exfiltrate data, "
     "or modify system files (e.g., /etc/passwd) if root squash is misconfigured.",
     "Restrict NFS exports to specific trusted IP addresses in /etc/exports. "
     "Enable root squash (root_squash) on all exports. "
     "Use NFSv4 with Kerberos authentication. "
     "Audit currently mounted shares: showmount -e IP"),
]

VNC_RISKS = [
    (RISK_HIGH, "VNC (port 5900) EXPOSED — Remote Desktop Risk",
     "VNC provides full graphical remote control. Many VNC deployments use weak passwords "
     "or no password at all. VNC traffic is often unencrypted. "
     "Default VNC passwords (1234, password, blank) are trivially guessed.",
     "Require strong VNC password (12+ chars). "
     "Tunnel VNC over SSH: ssh -L 5901:localhost:5900 user@host. "
     "Restrict VNC port to localhost only. "
     "Consider replacing with a properly secured remote access solution."),
]


def assess_security_risks(dev):
    findings = []
    cat      = dev.get("device_category", "Unknown")
    ports    = {p["port"] for p in dev.get("open_ports", [])}
    hn       = (dev.get("hostname") or "").lower()

    for lvl, title, detail, fix in CATEGORY_RISKS.get(cat, []):
        findings.append({"level": lvl, "title": title, "detail": detail, "fix": fix})

    is_dc = bool(re.search(r"dc\d|dc-|domaincontrol|adserver|ldap", hn))
    dc_ports = {88, 389, 636, 3268, 3269}
    if is_dc or (dc_ports & ports):
        for lvl, title, detail, fix in DOMAIN_CONTROLLER_RISKS:
            findings.append({"level": lvl, "title": title, "detail": detail, "fix": fix})

    if 5555 in ports:
        for lvl, title, detail, fix in ANDROID_ADB_RISKS:
            findings.append({"level": lvl, "title": title, "detail": detail, "fix": fix})

    if ports & {554, 8554} or cat == "Camera":
        for lvl, title, detail, fix in CAMERA_RTSP_RISKS:
            findings.append({"level": lvl, "title": title, "detail": detail, "fix": fix})

    if 23 in ports:
        for lvl, title, detail, fix in TELNET_RISKS:
            findings.append({"level": lvl, "title": title, "detail": detail, "fix": fix})

    if 21 in ports:
        for lvl, title, detail, fix in FTP_RISKS:
            findings.append({"level": lvl, "title": title, "detail": detail, "fix": fix})

    if 3389 in ports:
        for lvl, title, detail, fix in RDP_EXPOSURE_RISKS:
            findings.append({"level": lvl, "title": title, "detail": detail, "fix": fix})

    if 445 in ports:
        for lvl, title, detail, fix in SMB_RISKS:
            findings.append({"level": lvl, "title": title, "detail": detail, "fix": fix})

    if ports & {6379, 27017}:
        for lvl, title, detail, fix in REDIS_MONGO_RISKS:
            findings.append({"level": lvl, "title": title, "detail": detail, "fix": fix})

    if 2049 in ports:
        for lvl, title, detail, fix in NFS_RISKS:
            findings.append({"level": lvl, "title": title, "detail": detail, "fix": fix})

    if 5900 in ports:
        for lvl, title, detail, fix in VNC_RISKS:
            findings.append({"level": lvl, "title": title, "detail": detail, "fix": fix})

    already_flagged = {23, 21, 3389, 445, 6379, 27017, 2049, 5900, 5555, 554, 8554}
    for port in sorted(ports):
        if port in SENSITIVE_PORTS and port not in already_flagged:
            svc, desc = SENSITIVE_PORTS[port]
            findings.append({
                "level":  RISK_MEDIUM,
                "title":  f"Exposed service: {svc} (port {port})",
                "detail": desc,
                "fix":    f"Restrict port {port} via firewall. Verify if this service is required."
            })

    if cat in ("Camera", "Network", "NAS", "Printer", "IoT"):
        findings.append({
            "level":  RISK_HIGH,
            "title":  "Check for default credentials",
            "detail": f"{cat} devices commonly ship with default usernames/passwords "
                      f"(admin/admin, admin/password, admin/12345, root/root). "
                      f"These are the first thing attackers try and are publicly documented.",
            "fix":    "Log into the device admin panel and change ALL default passwords. "
                      "Use unique, strong passwords (16+ chars). Enable 2FA if available."
        })

    seen, unique = set(), []
    for f in findings:
        if f["title"] not in seen:
            seen.add(f["title"]); unique.append(f)

    order = {RISK_CRITICAL: 0, RISK_HIGH: 1, RISK_MEDIUM: 2, RISK_LOW: 3, RISK_INFO: 4}
    unique.sort(key=lambda x: order.get(x["level"], 5))
    return unique


def risk_score(findings):
    weights = {RISK_CRITICAL: 40, RISK_HIGH: 20, RISK_MEDIUM: 8, RISK_LOW: 2, RISK_INFO: 0}
    return min(sum(weights.get(f["level"], 0) for f in findings), 100)


def risk_badge_class(level):
    return {RISK_CRITICAL:"badge-critical", RISK_HIGH:"badge-high",
            RISK_MEDIUM:"badge-medium", RISK_LOW:"badge-low",
            RISK_INFO:"badge-info"}.get(level, "badge-info")


# ═══════════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════════

def banner():
    print(f"""
{Fore.CYAN}{Style.BRIGHT}
  ╔══════════════════════════════════════════════════════════════╗
  ║               H I D D E N   T H R E A T                       ║
  ║                    H U N T E R                                ║
  ╚══════════════════════════════════════════════════════════════╝
{Style.RESET_ALL}
{Fore.MAGENTA}{Style.BRIGHT}  by Ms. Sakshi Ande{Style.RESET_ALL}
{Fore.YELLOW}  Discover Hidden Assets. Detect Threats. Secure Your Network.{Style.RESET_ALL}
{Fore.RED}  Detects cameras, Android ADB, domain servers, attack surfaces{Style.RESET_ALL}
{Fore.WHITE}  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  |  No credentials required{Style.RESET_ALL}
  {'─'*62}
""")


def cprint(color, label, msg):
    print(f"{color}{Style.BRIGHT}[{label}]{Style.RESET_ALL} {msg}")


def run_cmd(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.returncode
    except Exception as e:
        return str(e), -1


def ip_sort_key(d):
    try:    return list(map(int, d["ip"].split(".")))
    except: return [0,0,0,0]


# ═══════════════════════════════════════════════════════════════════════════
#  INTERACTIVE PROMPTS
# ═══════════════════════════════════════════════════════════════════════════

def prompt_network_range(auto):
    print(f"""
{Fore.CYAN}{Style.BRIGHT}┌─────────────────────────────────────────────────────────────┐
│            STEP 1 — NETWORK RANGE                           │
└─────────────────────────────────────────────────────────────┘{Style.RESET_ALL}

  Auto-detected: {Fore.GREEN}{auto}{Style.RESET_ALL}

    [1]  {auto:<30} (auto-detected, default)
    [2]  192.168.0.0/24
    [3]  192.168.1.0/24
    [4]  10.0.0.0/24
    [5]  172.16.0.0/24
    [6]  Enter custom CIDR

  {Fore.YELLOW}Tip:{Style.RESET_ALL} You can type any CIDR directly, e.g.  10.10.5.0/24
""")
    presets = {"1":auto,"2":"192.168.0.0/24","3":"192.168.1.0/24",
               "4":"10.0.0.0/24","5":"172.16.0.0/24"}
    while True:
        try:
            raw = input(f"  {Fore.YELLOW}Choice [1-6] or CIDR (Enter=auto):{Style.RESET_ALL} ").strip()
        except (EOFError, KeyboardInterrupt):
            return auto
        if not raw or raw == "1": return auto
        if raw in presets:
            cprint(Fore.GREEN,"NET",f"Selected: {presets[raw]}"); return presets[raw]
        if raw == "6":
            try: raw = input(f"  {Fore.YELLOW}CIDR:{Style.RESET_ALL} ").strip()
            except (EOFError, KeyboardInterrupt): return auto
        try:
            net = ipaddress.IPv4Network(raw, strict=False)
            cnt = sum(1 for _ in net.hosts())
            cprint(Fore.GREEN,"NET",f"Valid: {net}  ({cnt} hosts)")
            if cnt > 4096:
                try:   ok = input(f"  {Fore.YELLOW}Large subnet ({cnt} hosts). Proceed? [y/N]:{Style.RESET_ALL} ").strip().lower()
                except: ok="n"
                if ok != "y": continue
            return str(net)
        except ValueError:
            cprint(Fore.RED,"ERR",f"'{raw}' invalid CIDR.")


def prompt_scan_options():
    print(f"""
{Fore.CYAN}{Style.BRIGHT}┌─────────────────────────────────────────────────────────────┐
│            STEP 2 — SCAN OPTIONS                            │
└─────────────────────────────────────────────────────────────┘{Style.RESET_ALL}

  [1]  Full scan  — ARP + Ping + Port scan + USB + Risk analysis (default)
  [2]  Quick scan — ARP + Ping only, no port scan
  [3]  Net only   — Network + ports, skip USB
  [4]  USB only   — Only check this machine's USB policy
""")
    try:   ch = input(f"  {Fore.YELLOW}Choice [1-4] (Enter=1):{Style.RESET_ALL} ").strip()
    except: ch = "1"
    return {"scan_ports": ch not in ("2",), "scan_usb": ch not in ("3",),
            "scan_net": ch not in ("4",)}


def sanitize_output_path(raw, ext):
    """Validate/clean a user-supplied output filename.

    Returns a usable path, or None if the input was blank/invalid (e.g. '.',
    '..', just whitespace, or a bare folder). Also appends the correct file
    extension automatically if the user forgot it — this is what used to
    cause reports to be saved with no extension at all.
    """
    if raw is None:
        return None
    raw = raw.strip().strip('"').strip("'")
    if not raw or raw in (".", "..") or raw.endswith(("/", "\\")):
        return None
    if not raw.lower().endswith(ext.lower()):
        raw += ext
    return raw


def prompt_output():
    print(f"""
{Fore.CYAN}{Style.BRIGHT}┌─────────────────────────────────────────────────────────────┐
│            STEP 3 — EXPORT REPORTS (leave blank to skip)    │
└─────────────────────────────────────────────────────────────┘{Style.RESET_ALL}""")
    opts = {}
    try:
        raw_html  = input(f"  {Fore.YELLOW}HTML  filename (e.g. report.html) :{Style.RESET_ALL} ")
        raw_pdf   = input(f"  {Fore.YELLOW}PDF   filename (e.g. report.pdf)  :{Style.RESET_ALL} ")
        raw_excel = input(f"  {Fore.YELLOW}Excel filename (e.g. report.xlsx) :{Style.RESET_ALL} ")
    except (EOFError, KeyboardInterrupt):
        raw_html = raw_pdf = raw_excel = None

    opts["html"]  = sanitize_output_path(raw_html,  ".html")
    opts["pdf"]   = sanitize_output_path(raw_pdf,   ".pdf")
    opts["excel"] = sanitize_output_path(raw_excel, ".xlsx")

    for label, raw, cleaned in (("HTML",  raw_html,  opts["html"]),
                                 ("PDF",   raw_pdf,   opts["pdf"]),
                                 ("Excel", raw_excel, opts["excel"])):
        if raw and raw.strip() and cleaned is None:
            cprint(Fore.YELLOW, "SKIP", f"'{raw.strip()}' isn't a usable {label} filename — skipping {label} export.")
        elif cleaned and raw and cleaned != raw.strip():
            cprint(Fore.CYAN, "NOTE", f"{label} will be saved as '{cleaned}' (extension added automatically).")

    return opts


# ═══════════════════════════════════════════════════════════════════════════
#  NETWORK UTILITIES
# ═══════════════════════════════════════════════════════════════════════════

def get_local_network():
    if HAS_NETIFACES:
        for iface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(iface)
            if netifaces.AF_INET in addrs:
                for lnk in addrs[netifaces.AF_INET]:
                    ip, mask = lnk.get("addr",""), lnk.get("netmask","")
                    if ip and mask and not ip.startswith("127."):
                        try: return str(ipaddress.IPv4Network(f"{ip}/{mask}",strict=False))
                        except: pass
    try:
        lip = socket.gethostbyname(socket.gethostname())
        if not lip.startswith("127."):
            return str(ipaddress.IPv4Network(f"{lip}/24",strict=False))
    except: pass
    return "192.168.1.0/24"


def arp_scan(network):
    if not HAS_SCAPY: return []
    cprint(Fore.CYAN,"ARP",f"Sending ARP to {network} ...")
    try:
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
        ans, _ = srp(pkt, timeout=3, retry=1)
        return [{"ip": r.psrc, "mac": r.hwsrc.upper()} for _,r in ans]
    except PermissionError:
        cprint(Fore.RED,"ERR","ARP needs root/Administrator."); return []
    except Exception as e:
        cprint(Fore.RED,"ERR",f"ARP failed: {e}"); return []


def ping_host(ip):
    cmd = (f"ping -n 1 -w 500 {ip}" if OS=="Windows" else f"ping -c 1 -W 1 {ip}")
    _, code = run_cmd(cmd, timeout=4)
    return code == 0


def get_ttl(ip):
    """Best-effort initial-TTL capture, used as a last-resort signal for
    device fingerprinting when hostname/vendor/ports all come up empty."""
    cmd = (f"ping -n 1 -w 800 {ip}" if OS=="Windows" else f"ping -c 1 -W 1 {ip}")
    out, code = run_cmd(cmd, timeout=3)
    if code != 0 or not out:
        return None
    m = re.search(r"ttl[=\s]+(\d+)", out, re.IGNORECASE)
    return int(m.group(1)) if m else None


def ping_sweep(network, workers=150):
    hosts = [str(h) for h in ipaddress.IPv4Network(network,strict=False).hosts()]
    total = len(hosts)
    cprint(Fore.CYAN,"PING",f"Sweeping {total} hosts in {network} ...")
    alive, lock, cnt = [], threading.Lock(), [0]
    def check(ip):
        if ping_host(ip):
            with lock: alive.append(ip)
        with lock:
            cnt[0] += 1
            pct = int(cnt[0]/total*50)
            print(f"\r  [{'█'*pct+'░'*(50-pct)}] {cnt[0]}/{total}", end="", flush=True)
    with ThreadPoolExecutor(max_workers=workers) as ex: list(ex.map(check, hosts))
    print()
    return alive


def resolve_hostname(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
        if name and name != ip: return name
    except: pass
    if OS != "Darwin":
        try:
            out, code = run_cmd(f"nmblookup -A {ip}", timeout=3)
            if code == 0:
                for ln in out.splitlines():
                    m = re.search(r"^\s+(\S+)\s+<00>", ln)
                    if m and "GROUP" not in ln: return m.group(1).strip()
        except: pass
    if OS == "Windows":
        try:
            out, _ = run_cmd(f"nbtstat -A {ip}", timeout=5)
            for ln in out.splitlines():
                m = re.search(r"^\s+(\S+)\s+<00>", ln)
                if m: return m.group(1).strip()
        except: pass
    return ""


COMMON_PORTS = {
     21:"FTP",     22:"SSH",      23:"Telnet",    25:"SMTP",
     53:"DNS",     80:"HTTP",     88:"Kerberos",  110:"POP3",
    111:"RPC",    143:"IMAP",    389:"LDAP",     443:"HTTPS",
    445:"SMB",    515:"LPD",     554:"RTSP",     631:"IPP",
    636:"LDAPS", 1433:"MSSQL",  2049:"NFS",    3268:"GC-LDAP",
   3306:"MySQL", 3389:"RDP",   3269:"GC-LDAPS", 5432:"PostgreSQL",
   5555:"ADB",   5900:"VNC",   6379:"Redis",  8080:"HTTP-Alt",
   8291:"Winbox",8443:"HTTPS-Alt",8554:"RTSP-Alt",9100:"JetDirect",
  27017:"MongoDB", 62078:"iOS-Sync",
   8000:"HTTP-Alt/ONVIF", 37777:"Dahua-DVR", 34567:"Xiongmai-DVR",
   8008:"Chromecast", 8009:"Chromecast-TLS", 1400:"Sonos",
   8060:"Roku-ECP", 7000:"AirPlay", 6668:"Tuya", 1883:"MQTT",
}


def scan_ports(ip, timeout=0.5):
    open_ports = []
    for port, svc in COMMON_PORTS.items():
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                open_ports.append({"port": port, "service": svc})
        except: pass
    return open_ports


def get_mac_vendor(mac):
    if not HAS_MAC_VENDOR or not mac: return ""
    try:    return _mac_lookup.lookup(mac)
    except: return ""


def enrich_device(dev):
    ip              = dev["ip"]
    dev["hostname"] = resolve_hostname(ip)
    dev["open_ports"]= scan_ports(ip)
    if dev.get("mac") and HAS_MAC_VENDOR:
        dev["vendor"] = get_mac_vendor(dev["mac"])
    else:
        dev.setdefault("vendor", "")
    ttl = None
    if not dev["hostname"] and not dev["vendor"] and not dev["open_ports"]:
        ttl = get_ttl(ip)
    raw, cat            = fingerprint_device(dev["hostname"], dev["open_ports"], dev["vendor"], ttl)
    dev["device_type_raw"]  = raw
    dev["device_category"]  = cat
    dev["device_type"]      = device_label(raw, cat)
    dev["security_findings"]= assess_security_risks(dev)
    dev["risk_score"]       = risk_score(dev["security_findings"])
    return dev


def enrich_quick(dev):
    ip              = dev["ip"]
    dev["hostname"] = resolve_hostname(ip)
    dev["open_ports"] = []
    if dev.get("mac") and HAS_MAC_VENDOR:
        dev["vendor"] = get_mac_vendor(dev["mac"])
    else:
        dev.setdefault("vendor","")
    ttl = None
    if not dev["hostname"] and not dev["vendor"]:
        ttl = get_ttl(ip)
    raw, cat            = fingerprint_device(dev["hostname"], [], dev["vendor"], ttl)
    dev["device_type_raw"]  = raw
    dev["device_category"]  = cat
    dev["device_type"]      = device_label(raw, cat)
    dev["security_findings"]= assess_security_risks(dev)
    dev["risk_score"]       = risk_score(dev["security_findings"])
    return dev


# ═══════════════════════════════════════════════════════════════════════════
#  USB CHECK
# ═══════════════════════════════════════════════════════════════════════════

def check_usb_windows():
    res = {"method":"Windows Registry+WMI","storage_policy":"Unknown",
           "policy_value":None,"connected_devices":[],"notes":[]}
    out, code = run_cmd('reg query "HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR" /v Start')
    if code == 0:
        m = re.search(r"Start\s+REG_DWORD\s+(0x\w+|\d+)", out)
        if m:
            val = int(m.group(1),16) if m.group(1).startswith("0x") else int(m.group(1))
            res["policy_value"] = val
            if val==3: res["storage_policy"]="ALLOWED"; res["notes"].append("USBSTOR Start=3: USB mass storage ENABLED.")
            elif val==4: res["storage_policy"]="BLOCKED"; res["notes"].append("USBSTOR Start=4: USB mass storage DISABLED by policy.")
            else: res["storage_policy"]=f"CUSTOM (value={val})"
    else:
        res["notes"].append("Could not read USBSTOR (run as Administrator).")
    out2,_ = run_cmd('wmic path Win32_USBHub get DeviceID,Name,Status /format:csv 2>nul')
    for ln in out2.splitlines():
        p = ln.strip().split(",")
        if len(p)>=4 and p[1].strip() and p[1].strip()!="Node":
            res["connected_devices"].append({"id":p[1].strip(),"name":p[2].strip(),"status":p[3].strip()})
    return res


def check_usb_linux():
    res = {"method":"lsusb+sysfs+udev","storage_policy":"Unknown",
           "connected_devices":[],"notes":[]}
    out,code = run_cmd("lsusb")
    if code==0: res["connected_devices"]=[l.strip() for l in out.splitlines() if l.strip()]
    else: res["notes"].append("lsusb not found.")
    usb_sys="/sys/bus/usb/devices"; auth=[]
    if os.path.isdir(usb_sys):
        for dev in os.listdir(usb_sys):
            p=os.path.join(usb_sys,dev,"authorized")
            if os.path.isfile(p):
                try: v=open(p).read().strip(); auth.append(v=="1")
                except: pass
    if auth:
        blocked=auth.count(False); allowed=auth.count(True)
        res["storage_policy"]="BLOCKED" if blocked else "ALLOWED"
        res["notes"].append(f"sysfs: {allowed} authorized, {blocked} unauthorized.")
    for d in ["/etc/udev/rules.d","/lib/udev/rules.d"]:
        if os.path.isdir(d):
            for f in os.listdir(d):
                if "usb" in f.lower() or "storage" in f.lower():
                    res["notes"].append(f"udev rule: {os.path.join(d,f)}")
    bl="/etc/modprobe.d/blacklist.conf"
    if os.path.isfile(bl):
        c=open(bl).read()
        if "usb_storage" in c or "uas" in c:
            res["storage_policy"]="BLOCKED"; res["notes"].append("usb_storage blacklisted.")
    return res


def check_usb_mac():
    res={"method":"system_profiler+MDM","storage_policy":"Unknown",
         "connected_devices":[],"notes":[]}
    out,code=run_cmd("system_profiler SPUSBDataType 2>/dev/null",timeout=15)
    if code==0 and out:
        res["storage_policy"]="ALLOWED (macOS default)"
        res["connected_devices"]=[l.strip() for l in out.splitlines() if l.strip()]
    out2,_=run_cmd("profiles list 2>/dev/null")
    if "USB" in out2 or "usb" in out2.lower():
        res["notes"].append("MDM profile referencing USB found.")
        res["storage_policy"]="POSSIBLY BLOCKED (MDM)"
    return res


def check_usb():
    cprint(Fore.CYAN,"USB",f"Checking USB policy on {OS} ...")
    if OS=="Windows": return check_usb_windows()
    if OS=="Linux":   return check_usb_linux()
    if OS=="Darwin":  return check_usb_mac()
    return {"method":"unsupported","storage_policy":"Unknown","notes":[]}


# ═══════════════════════════════════════════════════════════════════════════
#  TERMINAL PRINT
# ═══════════════════════════════════════════════════════════════════════════

RISK_COLORS = {
    RISK_CRITICAL: Fore.RED, RISK_HIGH: Fore.MAGENTA,
    RISK_MEDIUM: Fore.YELLOW, RISK_LOW: Fore.GREEN, RISK_INFO: Fore.CYAN,
}


def print_devices(devices):
    if not devices:
        cprint(Fore.YELLOW,"WARN","No devices found."); return
    SEP = "─"*130
    HDR = f"{'IP':<18}{'MAC':<20}{'HOSTNAME':<28}{'DEVICE TYPE':<38}{'RISK':<10}PORTS"
    print(f"\n{Fore.CYAN}{Style.BRIGHT}{SEP}\n  NETWORK DEVICES  ({len(devices)})\n{SEP}{Style.RESET_ALL}")
    print(f"{Fore.WHITE}{Style.DIM}{HDR}{Style.RESET_ALL}")
    print(SEP)
    for d in sorted(devices, key=ip_sort_key):
        ports  = ", ".join(f"{p['port']}/{p['service']}" for p in d.get("open_ports",[]))
        score  = d.get("risk_score", 0)
        r_color= Fore.RED if score>=60 else Fore.YELLOW if score>=30 else Fore.GREEN
        print(
            f"{Fore.GREEN}{d['ip']:<18}{Style.RESET_ALL}"
            f"{Fore.YELLOW}{(d.get('mac') or '—')[:18]:<20}{Style.RESET_ALL}"
            f"{Fore.WHITE}{(d.get('hostname') or '—')[:26]:<28}{Style.RESET_ALL}"
            f"{Fore.MAGENTA}{(d.get('device_type') or '')[:36]:<38}{Style.RESET_ALL}"
            f"{r_color}{score:>3}/100{Style.RESET_ALL}  "
            f"{Fore.BLUE}{ports}{Style.RESET_ALL}"
        )
    print()
    print(f"\n{Fore.RED}{Style.BRIGHT}{'─'*80}")
    print("  SECURITY RISK SUMMARY")
    print(f"{'─'*80}{Style.RESET_ALL}")
    for d in sorted(devices, key=lambda x: -x.get("risk_score",0)):
        findings = d.get("security_findings",[])
        critical = [f for f in findings if f["level"] in (RISK_CRITICAL, RISK_HIGH)]
        if critical:
            print(f"\n  {Fore.GREEN}{d['ip']}{Style.RESET_ALL}  {d.get('device_type','')}")
            for f in critical:
                clr = RISK_COLORS.get(f["level"], Fore.WHITE)
                print(f"    {clr}{Style.BRIGHT}[{f['level']}]{Style.RESET_ALL} {f['title']}")
    print()


def print_usb(usb):
    policy = usb.get("storage_policy","Unknown")
    color  = Fore.GREEN if "ALLOW" in policy else Fore.RED if "BLOCK" in policy else Fore.YELLOW
    print(f"\n{Fore.CYAN}{Style.BRIGHT}{'─'*70}\n  USB PORT STATUS\n{'─'*70}{Style.RESET_ALL}")
    print(f"  Method : {usb.get('method','N/A')}")
    print(f"  Policy : {color}{Style.BRIGHT}{policy}{Style.RESET_ALL}")
    for n in usb.get("notes",[]): print(f"  {Fore.YELLOW}i{Style.RESET_ALL}  {n}")
    devs = usb.get("connected_devices",[])
    if devs:
        print(f"\n  {Fore.CYAN}Connected USB Devices:{Style.RESET_ALL}")
        for d in devs[:15]: print(f"    - {d if isinstance(d,str) else json.dumps(d)}")
    print()


# ═══════════════════════════════════════════════════════════════════════════
#  HTML REPORT
# ═══════════════════════════════════════════════════════════════════════════

def generate_html(devices, usb_result, network, out_path):
    ts  = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    up  = usb_result.get("storage_policy","Unknown")
    uc  = "#22c55e" if "ALLOW" in up else "#ef4444" if "BLOCK" in up else "#f59e0b"
    ub  = "badge-low" if "ALLOW" in up else "badge-critical" if "BLOCK" in up else "badge-medium"

    critical_count = sum(1 for d in devices for f in d.get("security_findings",[]) if f["level"]==RISK_CRITICAL)
    high_count     = sum(1 for d in devices for f in d.get("security_findings",[]) if f["level"]==RISK_HIGH)
    camera_count   = sum(1 for d in devices if d.get("device_category")=="Camera")
    adb_count      = sum(1 for d in devices if any(p["port"]==5555 for p in d.get("open_ports",[])))

    def port_str(d):
        return ", ".join(f"{p['port']}/{p['service']}" for p in d.get("open_ports",[])) or "—"

    def score_bar(score):
        clr = "#ef4444" if score>=60 else "#f97316" if score>=40 else "#f59e0b" if score>=20 else "#22c55e"
        return (f'<div class="score-bar"><div class="score-fill" style="width:{score}%;background:{clr}"></div>'
                f'<span class="score-num" style="color:{clr}">{score}</span></div>')

    rows = ""
    for d in sorted(devices, key=ip_sort_key):
        findings = d.get("security_findings",[])
        top_lvl  = findings[0]["level"] if findings else RISK_INFO
        badge    = risk_badge_class(top_lvl)
        cam_flag = " 📷" if d.get("device_category")=="Camera" else ""
        adb_flag = " ⚠️ADB" if any(p["port"]==5555 for p in d.get("open_ports",[])) else ""
        dc_flag  = " 🏴DC" if re.search(r"dc\d|dc-|domaincontrol", (d.get("hostname") or "").lower()) else ""
        flags    = cam_flag + adb_flag + dc_flag
        rows += f"""
      <tr class="dev-row" onclick="toggleDetail('detail-{d['ip'].replace('.','_')}')">
        <td><strong>{d['ip']}</strong></td>
        <td class="mono">{d.get('mac','—')}</td>
        <td>{d.get('vendor','')[:24]}</td>
        <td>{d.get('hostname','—')[:28]}{flags}</td>
        <td class="dtype">{d.get('device_type','')}</td>
        <td>{score_bar(d.get('risk_score',0))}</td>
        <td><span class="badge {badge}">{top_lvl}</span></td>
        <td class="ports">{port_str(d)}</td>
      </tr>
      <tr id="detail-{d['ip'].replace('.','_')}" class="detail-row" style="display:none">
        <td colspan="8">
          <div class="detail-box">
            <strong>Security Findings for {d['ip']} — {d.get('device_type_raw','')}</strong>
            {"".join(f'''
            <div class="finding">
              <div class="finding-header">
                <span class="badge {risk_badge_class(f['level'])}">{f['level']}</span>
                <span class="finding-title">{f['title']}</span>
              </div>
              <div class="finding-detail">{f['detail']}</div>
              <div class="finding-fix"><strong>Fix:</strong> {f['fix']}</div>
            </div>''' for f in findings) if findings else '<div class="finding-detail">No security risks detected.</div>'}
          </div>
        </td>
      </tr>"""

    usb_notes = "".join(f"<li>{n}</li>" for n in usb_result.get("notes",[]))
    usb_devs  = "".join(f"<li>{d if isinstance(d,str) else json.dumps(d)}</li>"
                        for d in usb_result.get("connected_devices",[])[:20])

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Hidden Threat Hunter Report — {network}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');
  :root{{
    --bg:#080c14;--surface:#0f1623;--surface2:#151f2e;--border:#1e2d42;
    --accent:#38bdf8;--text:#e2e8f0;--muted:#64748b;
    --critical:#ef4444;--high:#f97316;--medium:#f59e0b;--low:#22c55e;--info:#38bdf8;
  }}
  *{{margin:0;padding:0;box-sizing:border-box}}
  body{{background:var(--bg);color:var(--text);font-family:'Inter',sans-serif;padding:2rem 2.5rem;max-width:1600px;margin:auto;font-size:14px}}
  h1{{font-size:1.9rem;font-weight:700;color:var(--accent);letter-spacing:-1px;margin-bottom:.2rem}}
  .subtitle{{color:var(--muted);font-size:.8rem;margin-bottom:1.5rem}}
  .print-btn{{display:inline-flex;align-items:center;gap:.5rem;background:var(--accent);color:#080c14;
    font-weight:700;font-size:.78rem;border:none;border-radius:6px;padding:.5rem 1.2rem;cursor:pointer;margin-bottom:1.5rem}}
  .print-btn:hover{{opacity:.85}}
  .stat-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:.75rem;margin-bottom:1.5rem}}
  .stat{{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:1rem}}
  .stat .lbl{{font-size:.62rem;color:var(--muted);text-transform:uppercase;letter-spacing:2px;margin-bottom:.3rem}}
  .stat .val{{font-size:1.6rem;font-weight:700}}
  .section{{font-size:1rem;font-weight:700;color:var(--accent);margin:2rem 0 .75rem;
            padding-bottom:.4rem;border-bottom:1px solid var(--border)}}
  .tbl-wrap{{overflow-x:auto}}
  table{{width:100%;border-collapse:collapse;font-size:.74rem}}
  thead th{{background:#1a2537;color:var(--accent);text-align:left;padding:.55rem .7rem;
            text-transform:uppercase;letter-spacing:1px;font-size:.62rem;white-space:nowrap}}
  .dev-row td{{padding:.5rem .7rem;border-bottom:1px solid var(--border);cursor:pointer;vertical-align:middle}}
  .dev-row:hover td{{background:#111c2e}}
  .detail-row td{{padding:0;background:var(--surface2)}}
  .detail-box{{padding:1rem 1.5rem;border-top:2px solid var(--border)}}
  .detail-box > strong{{display:block;color:var(--accent);margin-bottom:.75rem;font-size:.85rem}}
  .finding{{background:var(--surface);border:1px solid var(--border);border-radius:6px;
            padding:.75rem 1rem;margin-bottom:.6rem}}
  .finding-header{{display:flex;align-items:center;gap:.6rem;margin-bottom:.4rem}}
  .finding-title{{font-weight:600;font-size:.82rem}}
  .finding-detail{{font-size:.78rem;color:#94a3b8;line-height:1.5;margin-bottom:.4rem}}
  .finding-fix{{font-size:.76rem;color:#86efac;line-height:1.4;
    border-top:1px solid var(--border);padding-top:.4rem;margin-top:.3rem}}
  .score-bar{{display:flex;align-items:center;gap:.5rem;min-width:80px}}
  .score-fill{{height:6px;border-radius:3px;min-width:2px}}
  .score-num{{font-size:.75rem;font-weight:600;min-width:28px;font-family:'JetBrains Mono',monospace}}
  .badge{{display:inline-block;padding:.12rem .45rem;border-radius:3px;font-size:.65rem;font-weight:700;text-transform:uppercase;letter-spacing:.5px}}
  .badge-critical{{background:#450a0a;color:#fca5a5;border:1px solid #7f1d1d}}
  .badge-high{{background:#431407;color:#fed7aa;border:1px solid #7c2d12}}
  .badge-medium{{background:#451a03;color:#fde68a;border:1px solid #78350f}}
  .badge-low{{background:#052e16;color:#86efac;border:1px solid #14532d}}
  .badge-info{{background:#0c1a2e;color:#7dd3fc;border:1px solid #1e3a5f}}
  .mono{{font-family:'JetBrains Mono',monospace}}
  .dtype{{color:#fbbf24;font-size:.76rem}}
  .ports{{color:#a78bfa;font-size:.7rem;font-family:'JetBrains Mono',monospace}}
  ul.notes{{list-style:none}}
  ul.notes li{{padding:.3rem 0;border-bottom:1px solid var(--border);font-size:.79rem}}
  ul.notes li::before{{content:"▸ ";color:var(--accent)}}
  footer{{margin-top:3rem;color:var(--muted);font-size:.68rem;text-align:center}}
  .alert-box{{background:#1a0a0a;border:1px solid #7f1d1d;border-radius:8px;
    padding:1rem 1.2rem;margin-bottom:1rem;font-size:.82rem}}
  .alert-box .alert-title{{color:#fca5a5;font-weight:700;font-size:.85rem;margin-bottom:.3rem}}
  .alert-box ul{{padding-left:1.2rem;color:#fda4af}}
  @media print{{
    body{{background:#fff!important;color:#111!important;padding:1rem}}
    :root{{--bg:#fff;--surface:#f8fafc;--surface2:#f1f5f9;--border:#cbd5e1;
           --text:#111;--muted:#666;--accent:#1d4ed8}}
    .print-btn{{display:none!important}}
    thead th{{background:#dbeafe!important;color:#1e3a8a!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}}
    .badge-critical{{background:#fee2e2!important;color:#7f1d1d!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}}
    .badge-high{{background:#ffedd5!important;color:#7c2d12!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}}
    .badge-medium{{background:#fef9c3!important;color:#713f12!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}}
    .badge-low{{background:#dcfce7!important;color:#14532d!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}}
    .detail-row{{display:table-row!important}}
    tr{{page-break-inside:avoid}}
  }}
</style>
</head>
<body>

<h1>&#x26A1; Hidden Threat Hunter — Security Risk Report</h1>
<div class="subtitle" style="font-style:italic;">Discover Hidden Assets. Detect Threats. Secure Your Network. &nbsp;|&nbsp; by Ms. Sakshi Ande</div>
<div class="subtitle">Network: <strong>{network}</strong> &nbsp;|&nbsp; Generated: {ts} &nbsp;|&nbsp; Scanner OS: {OS}</div>
<button class="print-btn" onclick="window.print()">&#128438; Print / Export PDF</button>

{f'''<div class="alert-box">
  <div class="alert-title">&#128247; {camera_count} IP Camera(s) Detected — Action Required</div>
  <ul><li>Camera streams (RTSP) may be accessible without authentication</li>
  <li>Most cameras ship with default credentials (admin/admin, admin/12345)</li>
  <li>Cameras should be on an isolated VLAN with no internet access</li>
  <li>Click each camera row below for full security remediation steps</li></ul>
</div>''' if camera_count > 0 else ""}
{f'''<div class="alert-box">
  <div class="alert-title">&#9888; {adb_count} Android Device(s) with ADB Open (port 5555) — CRITICAL</div>
  <ul><li>Android Debug Bridge open = full remote device control with NO authentication</li>
  <li>Disable in Settings &gt; Developer Options &gt; USB Debugging immediately</li></ul>
</div>''' if adb_count > 0 else ""}

<div class="stat-grid">
  <div class="stat"><div class="lbl">Devices Found</div><div class="val" style="color:var(--accent)">{len(devices)}</div></div>
  <div class="stat"><div class="lbl">Critical Risks</div><div class="val" style="color:var(--critical)">{critical_count}</div></div>
  <div class="stat"><div class="lbl">High Risks</div><div class="val" style="color:var(--high)">{high_count}</div></div>
  <div class="stat"><div class="lbl">Cameras Found</div><div class="val" style="color:#f97316">{camera_count}</div></div>
  <div class="stat"><div class="lbl">USB Policy</div><div class="val" style="color:{uc};font-size:1rem;padding-top:.3rem">{up}</div></div>
  <div class="stat"><div class="lbl">Scanned Network</div><div class="val" style="font-size:.9rem;padding-top:.3rem">{network}</div></div>
</div>

<div class="section">&#x1F5A7; Network Devices &nbsp;<small style="color:var(--muted);font-size:.75rem">(click row to expand security findings)</small></div>
<div class="tbl-wrap">
<table>
  <thead>
    <tr>
      <th>IP Address</th><th>MAC</th><th>Vendor</th><th>Hostname / Flags</th>
      <th>Device Type</th><th>Risk Score</th><th>Top Risk</th><th>Open Ports</th>
    </tr>
  </thead>
  <tbody>{rows or '<tr><td colspan="8" style="color:var(--muted);text-align:center;padding:1.5rem">No devices found</td></tr>'}</tbody>
</table>
</div>

<div class="section">&#x1F50C; USB Port Status</div>
<div class="stat" style="display:inline-block;margin-bottom:1rem">
  <div class="lbl">Storage Policy</div>
  <div style="margin-top:.4rem"><span class="badge {ub}">{up}</span></div>
</div>
{'<div class="section" style="font-size:.85rem">Policy Notes</div><ul class="notes">'+usb_notes+'</ul>' if usb_notes else ""}
{'<div class="section" style="font-size:.85rem">Connected USB Devices</div><ul class="notes">'+usb_devs+'</ul>' if usb_devs else ""}

<footer>Generated by Hidden Threat Hunter (by Ms. Sakshi Ande) — Defensive security tool — No credentials required — {ts}</footer>

<script>
function toggleDetail(id){{
  var row = document.getElementById(id);
  if(row) row.style.display = row.style.display==='none' ? 'table-row' : 'none';
}}
</script>
</body>
</html>"""

    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    cprint(Fore.GREEN,"HTML",f"Report saved -> {out_path}")


# ═══════════════════════════════════════════════════════════════════════════
#  PDF REPORT
# ═══════════════════════════════════════════════════════════════════════════

def generate_pdf(devices, usb_result, network, out_path):
    if not HAS_REPORTLAB:
        cprint(Fore.RED,"PDF","reportlab not installed: pip install reportlab"); return

    doc    = SimpleDocTemplate(out_path, pagesize=A4,
                               leftMargin=12*mm, rightMargin=12*mm,
                               topMargin=12*mm,  bottomMargin=12*mm)
    styles = getSampleStyleSheet()
    story  = []

    C_ACC  = rlcolors.HexColor("#1d4ed8")
    C_BG   = rlcolors.HexColor("#dbeafe")
    C_WH   = rlcolors.white
    C_MUT  = rlcolors.HexColor("#6b7280")
    C_CRIT = rlcolors.HexColor("#dc2626")
    C_HIGH = rlcolors.HexColor("#ea580c")
    C_MED  = rlcolors.HexColor("#d97706")
    C_LOW  = rlcolors.HexColor("#16a34a")
    RISK_PDF_COLORS = {RISK_CRITICAL:C_CRIT, RISK_HIGH:C_HIGH,
                       RISK_MEDIUM:C_MED,    RISK_LOW:C_LOW}

    def ps(name, **kw):
        base = styles.get(name, styles["Normal"])
        return ParagraphStyle(f"__{name}_{id(kw)}_{len(story)}", parent=base, **kw)

    h1s   = ps("Title", fontSize=16, textColor=C_ACC, fontName="Helvetica-Bold", spaceAfter=3)
    subs  = ps("Normal", fontSize=8, textColor=C_MUT, spaceAfter=10)
    secs  = ps("Normal", fontSize=10, textColor=C_ACC, fontName="Helvetica-Bold", spaceBefore=10, spaceAfter=4)
    cells = ps("Normal", fontSize=6.5, leading=8)
    notes = ps("Normal", fontSize=7, leading=9, textColor=rlcolors.HexColor("#374151"))
    fixs  = ps("Normal", fontSize=6.5, leading=8.5, textColor=rlcolors.HexColor("#166534"))

    ts_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    story.append(Paragraph("Hidden Threat Hunter — Security Risk Report", h1s))
    story.append(Paragraph("<i>Discover Hidden Assets. Detect Threats. Secure Your Network.  |  by Ms. Sakshi Ande</i>", subs))
    story.append(Paragraph(f"Network: <b>{network}</b>  |  Generated: {ts_str}  |  OS: {OS}", subs))
    story.append(HRFlowable(width="100%", thickness=1, color=C_BG, spaceAfter=6))

    up = usb_result.get("storage_policy","Unknown")
    uc = C_LOW if "ALLOW" in up else C_CRIT if "BLOCK" in up else C_MED
    crit_c = sum(1 for d in devices for f in d.get("security_findings",[]) if f["level"]==RISK_CRITICAL)
    high_c = sum(1 for d in devices for f in d.get("security_findings",[]) if f["level"]==RISK_HIGH)
    cam_c  = sum(1 for d in devices if d.get("device_category")=="Camera")

    w = doc.width

    # ---- Summary stat cards -------------------------------------------------
    # NOTE: label + value are placed in SEPARATE table rows (not one Paragraph
    # with <br/>) so each row's height is sized to its own font -- this is
    # what previously caused the big number to overlap the label above it.
    lbl_style = ps("Normal", fontSize=6.5, leading=8, textColor=C_MUT,
                   fontName="Helvetica-Bold", alignment=1)
    def val_style(color, size=15):
        return ps("Normal", fontSize=size, leading=size+3, textColor=color,
                  fontName="Helvetica-Bold", alignment=1)

    sum_labels = [
        Paragraph("DEVICES",  lbl_style),
        Paragraph("CRITICAL", lbl_style),
        Paragraph("HIGH",     lbl_style),
        Paragraph("CAMERAS",  lbl_style),
        Paragraph("USB POLICY", lbl_style),
    ]
    sum_values = [
        Paragraph(str(len(devices)), val_style(C_ACC)),
        Paragraph(str(crit_c),       val_style(C_CRIT)),
        Paragraph(str(high_c),       val_style(C_HIGH)),
        Paragraph(str(cam_c),        val_style(C_MED)),
        Paragraph(up,                val_style(uc, size=10)),
    ]
    sum_data = [sum_labels, sum_values]
    st = Table(sum_data, colWidths=[w/5]*5)
    st.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(-1,-1),C_BG),
        ("BOX",(0,0),(-1,-1),1,rlcolors.HexColor("#bfdbfe")),
        ("INNERGRID",(0,0),(-1,-1),.5,rlcolors.HexColor("#bfdbfe")),
        ("VALIGN",(0,0),(-1,-1),"MIDDLE"),
        ("TOPPADDING",(0,0),(0,-1),6),    ("BOTTOMPADDING",(0,0),(-1,0),2),
        ("TOPPADDING",(0,1),(-1,1),2),    ("BOTTOMPADDING",(0,1),(-1,-1),8),
        ("LEFTPADDING",(0,0),(-1,-1),4),  ("RIGHTPADDING",(0,0),(-1,-1),4),
    ]))
    story.append(st)
    story.append(Spacer(1,10))

    # ---- Overview grid (all devices, one row each) --------------------------
    story.append(Paragraph("Network Devices Overview", secs))
    ghdr = ps("Normal", fontSize=6.5, leading=8, textColor=C_WH, fontName="Helvetica-Bold")
    gcell= ps("Normal", fontSize=6.3, leading=7.8, textColor=rlcolors.HexColor("#1f2937"))

    grid_data = [[
        Paragraph("IP", ghdr), Paragraph("MAC", ghdr), Paragraph("Hostname", ghdr),
        Paragraph("Device Type", ghdr), Paragraph("Risk", ghdr),
        Paragraph("Top Risk", ghdr), Paragraph("Open Ports", ghdr),
    ]]
    for d in sorted(devices, key=ip_sort_key):
        findings = d.get("security_findings",[])
        top_lvl  = findings[0]["level"] if findings else RISK_INFO
        top_clr  = RISK_PDF_COLORS.get(top_lvl, C_MUT)
        dtype_c  = re.sub(r'[^\x00-\x7F]+','', d.get("device_type","")).strip()
        ports_s  = ", ".join(f"{p['port']}/{p['service']}" for p in d.get("open_ports",[])) or "—"
        grid_data.append([
            Paragraph(f"<b>{d['ip']}</b>", gcell),
            Paragraph(d.get("mac","—"), gcell),
            Paragraph((d.get("hostname") or "—")[:24], gcell),
            Paragraph(dtype_c[:26], gcell),
            Paragraph(f"{d.get('risk_score',0)}/100", gcell),
            Paragraph(f"<font color='#{top_clr.hexval()[2:]}'><b>{top_lvl}</b></font>", gcell),
            Paragraph(ports_s[:40], gcell),
        ])
    grid_t = Table(grid_data, colWidths=[w*.11, w*.15, w*.15, w*.19, w*.08, w*.10, w*.22], repeatRows=1)
    grid_t.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(-1,0),C_ACC),
        ("VALIGN",(0,0),(-1,-1),"TOP"),
        ("TOPPADDING",(0,0),(-1,-1),3), ("BOTTOMPADDING",(0,0),(-1,-1),3),
        ("LEFTPADDING",(0,0),(-1,-1),4),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[C_WH, rlcolors.HexColor("#f3f6fb")]),
        ("GRID",(0,0),(-1,-1),.3,rlcolors.HexColor("#cbd5e1")),
    ]))
    story.append(grid_t)
    story.append(Spacer(1,10))

    story.append(Paragraph("Network Devices & Security Findings", secs))

    for d in sorted(devices, key=ip_sort_key):
        findings = d.get("security_findings",[])
        score    = d.get("risk_score",0)
        ports_s  = ", ".join(f"{p['port']}/{p['service']}" for p in d.get("open_ports",[])) or "—"
        dtype_c  = re.sub(r'[^\x00-\x7F]+','', d.get("device_type","")).strip()
        top_lvl  = findings[0]["level"] if findings else RISK_INFO
        top_clr  = RISK_PDF_COLORS.get(top_lvl, C_MUT)

        dev_hdr = [[
            Paragraph(f"<b>{d['ip']}</b>", cells),
            Paragraph(d.get("mac","—"), cells),
            Paragraph((d.get("hostname") or "—")[:28], cells),
            Paragraph(dtype_c[:32], cells),
            Paragraph(f"Risk: <b>{score}/100</b>", cells),
            Paragraph(f"<font color='#{top_clr.hexval()[2:]}'><b>{top_lvl}</b></font>", cells),
        ]]
        dev_t = Table(dev_hdr, colWidths=[w*.14, w*.15, w*.20, w*.22, w*.14, w*.15])
        dev_t.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,-1),rlcolors.HexColor("#1e3a5f")),
            ("TEXTCOLOR",(0,0),(-1,-1),C_WH),
            ("FONTNAME",(0,0),(-1,-1),"Helvetica"),
            ("FONTSIZE",(0,0),(-1,-1),7),
            ("TOPPADDING",(0,0),(-1,-1),4), ("BOTTOMPADDING",(0,0),(-1,-1),4),
            ("LEFTPADDING",(0,0),(-1,-1),6),
            ("GRID",(0,0),(-1,-1),.3,rlcolors.HexColor("#2d4e7e")),
        ]))
        block = [dev_t]

        ports_row = [[Paragraph(f"Ports: {ports_s}", ps("Normal",fontSize=6.5,textColor=C_MUT))]]
        ports_t   = Table(ports_row, colWidths=[w])
        ports_t.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,-1),rlcolors.HexColor("#f8fafc")),
            ("TOPPADDING",(0,0),(-1,-1),2), ("BOTTOMPADDING",(0,0),(-1,-1),2),
            ("LEFTPADDING",(0,0),(-1,-1),6),
            ("BOX",(0,0),(-1,-1),.3,rlcolors.HexColor("#cbd5e1")),
        ]))
        block.append(ports_t)

        if findings:
            find_data = [["Level","Finding","What it means","How to fix"]]
            for f in findings:
                fc = RISK_PDF_COLORS.get(f["level"], C_MUT)
                find_data.append([
                    Paragraph(f"<font color='#{fc.hexval()[2:]}'><b>{f['level']}</b></font>", cells),
                    Paragraph(f["title"], cells),
                    Paragraph(f["detail"], ps("Normal",fontSize=6,leading=7.5,textColor=rlcolors.HexColor("#374151"))),
                    Paragraph(f["fix"],   fixs),
                ])
            find_t = Table(find_data, colWidths=[w*.09, w*.22, w*.36, w*.33], repeatRows=1)
            find_t.setStyle(TableStyle([
                ("BACKGROUND",(0,0),(-1,0),rlcolors.HexColor("#e0f2fe")),
                ("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),
                ("FONTSIZE",(0,0),(-1,0),6.5),
                ("FONTSIZE",(0,1),(-1,-1),6),
                ("VALIGN",(0,0),(-1,-1),"TOP"),
                ("TOPPADDING",(0,0),(-1,-1),3), ("BOTTOMPADDING",(0,0),(-1,-1),3),
                ("LEFTPADDING",(0,0),(-1,-1),4),
                ("ROWBACKGROUNDS",(0,1),(-1,-1),[C_WH, rlcolors.HexColor("#f9fafb")]),
                ("GRID",(0,0),(-1,-1),.3,rlcolors.HexColor("#e2e8f0")),
            ]))
            block.append(find_t)
        block.append(Spacer(1,5))

        # Keep this device's whole block together; if it's too tall to fit on
        # one page by itself, KeepTogether falls back to normal flow so it
        # still renders instead of being silently dropped.
        story.append(KeepTogether(block))

    story.append(HRFlowable(width="100%", thickness=.5, color=C_BG, spaceAfter=4))
    story.append(Paragraph("USB Port Status", secs))
    usb_data = [["Detection Method", usb_result.get("method","N/A")],
                ["Storage Policy",   up]]
    if usb_result.get("policy_value") is not None:
        usb_data.append(["Registry Value", str(usb_result["policy_value"])])
    usb_t = Table(usb_data, colWidths=[w*.28, w*.72])
    usb_t.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(0,-1),C_BG), ("FONTNAME",(0,0),(0,-1),"Helvetica-Bold"),
        ("FONTSIZE",(0,0),(-1,-1),8), ("VALIGN",(0,0),(-1,-1),"MIDDLE"),
        ("TOPPADDING",(0,0),(-1,-1),5), ("BOTTOMPADDING",(0,0),(-1,-1),5),
        ("LEFTPADDING",(0,0),(-1,-1),8), ("GRID",(0,0),(-1,-1),.4,rlcolors.HexColor("#d1d5db")),
    ]))
    story.append(usb_t)

    for n in usb_result.get("notes",[]): story.append(Paragraph(f"• {n}", notes))
    devs = usb_result.get("connected_devices",[])
    if devs:
        story.append(Spacer(1,5))
        story.append(Paragraph("<b>Connected USB Devices:</b>", notes))
        for dv in devs[:15]:
            story.append(Paragraph(f"• {dv if isinstance(dv,str) else json.dumps(dv)}", notes))

    story.append(Spacer(1,16))
    story.append(HRFlowable(width="100%", thickness=.5, color=C_BG))
    story.append(Paragraph(
        f"Generated by Hidden Threat Hunter (by Ms. Sakshi Ande) — Defensive security use only — {ts_str}",
        ps("Normal", fontSize=7, textColor=C_MUT, alignment=1, spaceBefore=4)
    ))

    doc.build(story)
    cprint(Fore.GREEN,"PDF",f"Report saved -> {out_path}")


# ═══════════════════════════════════════════════════════════════════════════
#  EXCEL REPORT
# ═══════════════════════════════════════════════════════════════════════════

def generate_excel(devices, usb_result, network, out_path):
    if not HAS_OPENPYXL:
        raise RuntimeError("openpyxl is not installed — run: pip install openpyxl")

    HDR_FILL   = PatternFill("solid", fgColor="1f2937")
    HDR_FONT   = Font(color="FFFFFF", bold=True, size=11)
    TITLE_FONT = Font(bold=True, size=15, color="1f2937")
    SUB_FONT   = Font(size=10, italic=True, color="6b7280")
    THIN       = Side(style="thin", color="d1d5db")
    BORDER     = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
    RISK_FILLS = {
        RISK_CRITICAL: PatternFill("solid", fgColor="7f1d1d"),
        RISK_HIGH:     PatternFill("solid", fgColor="b91c1c"),
        RISK_MEDIUM:   PatternFill("solid", fgColor="d97706"),
        RISK_LOW:      PatternFill("solid", fgColor="65a30d"),
        RISK_INFO:     PatternFill("solid", fgColor="2563eb"),
    }
    RISK_FONT = Font(color="FFFFFF", bold=True)

    def style_header(ws, row, ncols):
        for c in range(1, ncols + 1):
            cell = ws.cell(row=row, column=c)
            cell.fill = HDR_FILL
            cell.font = HDR_FONT
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = BORDER

    def autosize(ws, widths):
        for i, w in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(i)].width = w

    wb = Workbook()

    # ── Summary sheet ────────────────────────────────────────────────────
    ws = wb.active
    ws.title = "Summary"
    ws["A1"] = "Hidden Threat Hunter — Security Risk Report"
    ws["A1"].font = TITLE_FONT
    ws["A2"] = f"Discover Hidden Assets. Detect Threats. Secure Your Network.  |  by Ms. Sakshi Ande"
    ws["A2"].font = SUB_FONT
    ws["A3"] = f"Network: {network}    |    Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    ws["A3"].font = SUB_FONT
    ws.merge_cells("A3:D3")
    ws.merge_cells("A1:D1")
    ws.merge_cells("A2:D2")

    total       = len(devices)
    cameras     = sum(1 for d in devices if d.get("device_category") == "Camera")
    mobiles     = sum(1 for d in devices if d.get("device_category") == "Mobile")
    iot         = sum(1 for d in devices if d.get("device_category") == "IoT")
    critical    = sum(1 for d in devices for f in d.get("security_findings", []) if f["level"] == RISK_CRITICAL)
    high        = sum(1 for d in devices for f in d.get("security_findings", []) if f["level"] == RISK_HIGH)

    summary_rows = [
        ("Total Devices Found", total),
        ("Cameras Detected", cameras),
        ("Mobile Devices Detected", mobiles),
        ("IoT / Smart-Home Devices Detected", iot),
        ("Critical Findings", critical),
        ("High Findings", high),
        ("USB Storage Policy", usb_result.get("storage_policy", "N/A")),
    ]
    r = 5
    ws.cell(row=r, column=1, value="Metric").font = HDR_FONT
    ws.cell(row=r, column=1).fill = HDR_FILL
    ws.cell(row=r, column=2, value="Value").font = HDR_FONT
    ws.cell(row=r, column=2).fill = HDR_FILL
    for label, val in summary_rows:
        r += 1
        ws.cell(row=r, column=1, value=label).border = BORDER
        c = ws.cell(row=r, column=2, value=val)
        c.border = BORDER
        c.alignment = Alignment(horizontal="center")
    autosize(ws, [34, 20])

    # ── Devices sheet ────────────────────────────────────────────────────
    ws2 = wb.create_sheet("Devices")
    headers = ["IP", "MAC", "Hostname", "Vendor", "Device Type", "Category",
               "Risk Score", "Top Risk Level", "Open Ports"]
    for i, h in enumerate(headers, 1):
        ws2.cell(row=1, column=i, value=h)
    style_header(ws2, 1, len(headers))
    ws2.freeze_panes = "A2"

    row = 2
    for d in sorted(devices, key=ip_sort_key):
        findings = d.get("security_findings", [])
        top_lvl  = findings[0]["level"] if findings else RISK_INFO
        ports_s  = ", ".join(str(p["port"]) for p in d.get("open_ports", []))
        dtype_c  = re.sub(r'[^\x00-\x7F]+', '', d.get("device_type", "")).strip()
        vals = [d.get("ip",""), d.get("mac",""), d.get("hostname",""), d.get("vendor",""),
                dtype_c, d.get("device_category",""), d.get("risk_score",0), top_lvl, ports_s]
        for i, v in enumerate(vals, 1):
            cell = ws2.cell(row=row, column=i, value=v)
            cell.border = BORDER
            if i == 8:
                cell.fill = RISK_FILLS.get(top_lvl)
                cell.font = RISK_FONT
                cell.alignment = Alignment(horizontal="center")
        row += 1
    autosize(ws2, [15, 19, 24, 22, 30, 12, 11, 14, 30])

    # ── Security Findings sheet ─────────────────────────────────────────
    ws3 = wb.create_sheet("Security Findings")
    f_headers = ["IP", "Device Type", "Risk Level", "Finding", "Detail", "Recommended Fix"]
    for i, h in enumerate(f_headers, 1):
        ws3.cell(row=1, column=i, value=h)
    style_header(ws3, 1, len(f_headers))
    ws3.freeze_panes = "A2"

    row = 2
    for d in sorted(devices, key=ip_sort_key):
        dtype_c = re.sub(r'[^\x00-\x7F]+', '', d.get("device_type", "")).strip()
        for f in d.get("security_findings", []):
            vals = [d.get("ip",""), dtype_c, f["level"], f["title"], f["detail"], f["fix"]]
            for i, v in enumerate(vals, 1):
                cell = ws3.cell(row=row, column=i, value=v)
                cell.border = BORDER
                cell.alignment = Alignment(wrap_text=True, vertical="top")
                if i == 3:
                    cell.fill = RISK_FILLS.get(f["level"])
                    cell.font = RISK_FONT
                    cell.alignment = Alignment(horizontal="center", vertical="top")
            row += 1
    autosize(ws3, [15, 26, 12, 32, 46, 46])

    # ── USB sheet ────────────────────────────────────────────────────────
    ws4 = wb.create_sheet("USB Status")
    ws4.cell(row=1, column=1, value="Field")
    ws4.cell(row=1, column=2, value="Value")
    style_header(ws4, 1, 2)
    usb_rows = [
        ("Detection Method", usb_result.get("method", "N/A")),
        ("Storage Policy", usb_result.get("storage_policy", "N/A")),
    ]
    if usb_result.get("policy_value") is not None:
        usb_rows.append(("Registry Value", str(usb_result["policy_value"])))
    row = 2
    for label, val in usb_rows:
        ws4.cell(row=row, column=1, value=label).border = BORDER
        ws4.cell(row=row, column=2, value=val).border = BORDER
        row += 1
    for n in usb_result.get("notes", []):
        row += 1
        ws4.cell(row=row, column=1, value="Note").border = BORDER
        ws4.cell(row=row, column=2, value=n).border = BORDER
    devs = usb_result.get("connected_devices", [])
    if devs:
        row += 2
        ws4.cell(row=row, column=1, value="Connected USB Devices").font = Font(bold=True)
        for dv in devs:
            row += 1
            ws4.cell(row=row, column=2, value=dv if isinstance(dv, str) else json.dumps(dv)).border = BORDER
    autosize(ws4, [26, 60])

    wb.save(out_path)
    cprint(Fore.GREEN, "EXCEL", f"Report saved -> {out_path}")


# ═══════════════════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════════════════

def main():
    ap = argparse.ArgumentParser(description="Hidden Threat Hunter — by Ms. Sakshi Ande")
    ap.add_argument("--range",    help="CIDR to scan e.g. 192.168.1.0/24")
    ap.add_argument("--html",     help="HTML report output path")
    ap.add_argument("--pdf",      help="PDF report output path")
    ap.add_argument("--excel",    help="Excel (.xlsx) report output path")
    ap.add_argument("--no-ports", action="store_true")
    ap.add_argument("--no-usb",   action="store_true")
    ap.add_argument("--yes",      action="store_true", help="Non-interactive defaults")
    args = ap.parse_args()

    banner()

    auto = get_local_network()
    if args.range:
        try:    network = str(ipaddress.IPv4Network(args.range,strict=False)); cprint(Fore.GREEN,"NET",f"Using: {network}")
        except: cprint(Fore.RED,"ERR",f"Invalid CIDR, using auto: {auto}"); network=auto
    elif args.yes:
        network=auto; cprint(Fore.GREEN,"NET",f"Auto: {network}")
    else:
        network = prompt_network_range(auto)

    opts = ({"scan_ports":not args.no_ports,"scan_usb":not args.no_usb,"scan_net":True}
            if args.yes else prompt_scan_options())
    if args.no_ports: opts["scan_ports"]=False
    if args.no_usb:   opts["scan_usb"]=False

    html_path  = sanitize_output_path(args.html,  ".html")
    pdf_path   = sanitize_output_path(args.pdf,   ".pdf")
    excel_path = sanitize_output_path(args.excel, ".xlsx")
    if not args.yes and not (html_path or pdf_path or excel_path):
        out = prompt_output()
        html_path  = html_path  or out.get("html")
        pdf_path   = pdf_path   or out.get("pdf")
        excel_path = excel_path or out.get("excel")

    print()
    cnt = sum(1 for _ in ipaddress.IPv4Network(network,strict=False).hosts())
    cprint(Fore.CYAN,"NET",  f"Target  : {network}  ({cnt} hosts)")
    cprint(Fore.CYAN,"MODE", f"Ports={('ON' if opts['scan_ports'] else 'OFF')}  "
                             f"USB={('ON' if opts['scan_usb'] else 'OFF')}  "
                             f"Net={('ON' if opts['scan_net'] else 'OFF')}")
    missing=[x for x,h in [("scapy",HAS_SCAPY),("mac-vendor-lookup",HAS_MAC_VENDOR),("reportlab",HAS_REPORTLAB),("openpyxl",HAS_OPENPYXL)] if not h]
    if missing: cprint(Fore.YELLOW,"DEPS",f"Optional missing: pip install {' '.join(missing)}")
    print()

    devices = []
    if opts["scan_net"]:
        if HAS_SCAPY:
            devices = arp_scan(network)
            cprint(Fore.GREEN,"ARP",f"Found {len(devices)} via ARP.")
        else:
            cprint(Fore.YELLOW,"ARP","Scapy not installed — ping only.")
        arp_ips  = {d["ip"] for d in devices}
        ping_ips = ping_sweep(network)
        for ip in ping_ips:
            if ip not in arp_ips: devices.append({"ip":ip,"mac":"","vendor":""})
        cprint(Fore.GREEN,"SCAN",f"Total discovered: {len(devices)}")

        if devices:
            enrich_fn = enrich_device if opts["scan_ports"] else enrich_quick
            label = "Probing ports, hostname & running security analysis" if opts["scan_ports"] else "Resolving hostnames & running security analysis"
            cprint(Fore.CYAN,"RISK",label+" ...")
            with ThreadPoolExecutor(max_workers=30) as ex:
                devices = list(ex.map(enrich_fn, devices))

        cameras = [d for d in devices if d.get("device_category")=="Camera"]
        adb_dev = [d for d in devices if any(p["port"]==5555 for p in d.get("open_ports",[]))]
        dc_dev  = [d for d in devices if re.search(r"dc\d|dc-|domaincontrol",(d.get("hostname") or "").lower())]
        if cameras:
            print(f"\n{Fore.RED}{Style.BRIGHT}{'!'*70}")
            print(f"  📷 CAMERA ALERT: {len(cameras)} IP Camera(s) detected on network!")
            for c in cameras: print(f"     {c['ip']}  {c.get('hostname','')}")
            print(f"{'!'*70}{Style.RESET_ALL}")
        if adb_dev:
            print(f"\n{Fore.RED}{Style.BRIGHT}{'!'*70}")
            print(f"  ⚠  CRITICAL: {len(adb_dev)} Android device(s) with ADB (port 5555) OPEN!")
            for a in adb_dev: print(f"     {a['ip']}  {a.get('hostname','')}")
            print(f"{'!'*70}{Style.RESET_ALL}")
        if dc_dev:
            print(f"\n{Fore.RED}{Style.BRIGHT}{'!'*70}")
            print(f"  🏴 CRITICAL: Domain Controller(s) detected!")
            for dc in dc_dev: print(f"     {dc['ip']}  {dc.get('hostname','')}")
            print(f"{'!'*70}{Style.RESET_ALL}")

    usb_result = check_usb() if opts["scan_usb"] else {}
    if usb_result: print_usb(usb_result)

    if opts["scan_net"]: print_devices(devices)

    report = {"timestamp":datetime.now().isoformat(),"network":network,
              "os":OS,"devices":devices,"usb":usb_result}

    def _safe_save(label, path, save_fn):
        try:
            save_fn()
        except PermissionError:
            cprint(Fore.RED, "ERR",
                   f"Couldn't save {label} to '{path}' — permission denied. "
                   f"Try a folder you own (e.g. Desktop or Documents) instead of Program Files, "
                   f"a drive root, or a folder the program can't write to.")
        except OSError as e:
            cprint(Fore.RED, "ERR", f"Couldn't save {label} to '{path}' — {e}")
        except Exception as e:
            cprint(Fore.RED, "ERR", f"Couldn't save {label} to '{path}' — {e}")

    if html_path:
        _safe_save("HTML", html_path, lambda: generate_html(devices, usb_result, network, html_path))
    if pdf_path:
        if not HAS_REPORTLAB:
            cprint(Fore.YELLOW, "SKIP", "PDF export needs 'reportlab' — run: pip install reportlab")
        else:
            _safe_save("PDF", pdf_path, lambda: generate_pdf(devices, usb_result, network, pdf_path))
    if excel_path:
        if not HAS_OPENPYXL:
            cprint(Fore.YELLOW, "SKIP", "Excel export needs 'openpyxl' — run: pip install openpyxl")
        else:
            _safe_save("Excel", excel_path, lambda: generate_excel(devices, usb_result, network, excel_path))

    cprint(Fore.GREEN,"DONE","Scan complete.")
    return report


if __name__ == "__main__":
    main()
