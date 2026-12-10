"""
scripts/generate_dataset.py - Builds the research dataset (reproducible, seed 2026).

    python -m scripts.generate_dataset

Output (data/):
    assets.csv            10,000 assets with business context (owner role,
                          privilege, sensitivity, function, environment...)
    vulnerabilities.csv    5,000 vulnerabilities, mixed together:
                            * 1,000 REAL CVEs (data/cve_catalog.json: NVD
                              description, CVSS vector, CWE, EPSS, CISA KEV)
                            * 4,000 SYNTHETIC vulnerabilities in fictional
                              products, with CVSS v3.1 vectors scored by
                              core/cvss.py
    findings.csv         500,000 detections (asset x vulnerability x port)
    scans.csv               13 monthly scans (baseline + 12)

Realism rules
  * A vulnerability is only placed on an asset that runs the affected
    technology (Windows 11 CVEs on Windows 11 devices, PostgreSQL CVEs on
    PostgreSQL servers, ATM software on ATMs...).
  * A CVE is never detected before it was published.
  * Some vulnerabilities are widespread, most are rare (long-tail prevalence).
  * Owner role, privilege, environment and exposure follow the asset type
    (servers are run by administrators, laptops by employees, managers,
    executives, interns...), with a few deliberate anomalies such as an
    intern with administrator rights.

All names, products, people and IP addresses are fictional (IPs use private
and documentation ranges). No real organisation is represented.
"""
from __future__ import annotations

import csv
import json
import os
import random
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import reference as ref          # noqa: E402
from core.cvss import base_score, severity  # noqa: E402

SEED = 2026
N_ASSETS = 10_000
N_SYNTHETIC = 4_000
N_FINDINGS = 500_000
CVE_SHARE = 0.24                 # share of an asset's findings drawn from real CVEs
SCANS = 13                       # baseline + 12 monthly scans
DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")

# =============================================================================
# 1. ASSETS
# =============================================================================
#  type: (count, code, [(os, weight)], findings per asset)
TYPE_SPEC = {
    "Laptop":                           (2300, "lt", [("Windows 11 24H2", 50), ("Windows 11 23H2", 35), ("macOS 15 Sequoia", 15)], 46),
    "Desktop / Workstation":            (1400, "ws", [("Windows 11 24H2", 45), ("Windows 11 23H2", 55)], 44),
    "Virtual Desktop (VDI)":            (450, "vdi", [("Windows 11 24H2", 70), ("Windows 11 23H2", 30)], 36),
    "Developer Workstation":            (320, "dev", [("Windows 11 24H2", 40), ("macOS 15 Sequoia", 30), ("Ubuntu 24.04 LTS", 30)], 58),
    "Mobile Phone":                     (650, "mob", [("Android 15", 55), ("iOS 18", 45)], 16),
    "Tablet":                           (180, "tab", [("iPadOS 18", 60), ("Android 15", 40)], 14),
    "Web Server":                       (260, "web", [("Ubuntu 24.04 LTS", 40), ("Debian 12", 30), ("Windows Server 2022", 20), ("RHEL 9", 10)], 92),
    "Application Server":               (420, "app", [("RHEL 9", 30), ("Ubuntu 24.04 LTS", 25), ("Windows Server 2019", 25), ("Windows Server 2022", 20)], 96),
    "Database Server":                  (260, "db", [("RHEL 9", 35), ("Ubuntu 24.04 LTS", 25), ("Debian 12", 15), ("Windows Server 2019", 25)], 88),
    "File Server":                      (110, "fs", [("Windows Server 2016", 40), ("Windows Server 2019", 40), ("Windows Server 2022", 20)], 70),
    "Mail Server":                      (40, "mx", [("Debian 12", 60), ("Ubuntu 24.04 LTS", 40)], 80),
    "Domain Controller":                (30, "dc", [("Windows Server 2022", 50), ("Windows Server 2019", 30), ("Windows Server 2025", 20)], 66),
    "Virtual Machine":                  (900, "vm", [("Ubuntu 24.04 LTS", 30), ("RHEL 9", 20), ("Windows Server 2019", 20), ("Windows Server 2022", 20), ("Debian 12", 10)], 74),
    "Hypervisor Host":                  (90, "hv", [("Hyperion VM Host 8", 60), ("Debian 12", 40)], 60),
    "Container Host":                   (120, "k8s", [("Ubuntu 24.04 LTS", 70), ("RHEL 9", 30)], 84),
    "Backup Server":                    (50, "bkp", [("Windows Server 2019", 50), ("RHEL 9", 50)], 64),
    "Jump Host / Bastion":              (25, "jmp", [("Windows Server 2022", 50), ("Ubuntu 24.04 LTS", 50)], 52),
    "Cloud Instance":                   (450, "cld", [("Ubuntu 24.04 LTS", 45), ("Debian 12", 15), ("Windows Server 2022", 25), ("RHEL 9", 15)], 70),
    "Firewall":                         (60, "fw", [("PAN-OS 11", 55), ("FortiOS 7.4", 45)], 34),
    "Router":                           (80, "rtr", [("Cisco IOS XE 17", 100)], 30),
    "Core Switch":                      (220, "sw", [("Cisco IOS XE 17", 70), ("Stratum Core Switch OS 5", 30)], 22),
    "VPN Gateway":                      (20, "vpn", [("FortiOS 7.4", 50), ("PAN-OS 11", 50)], 40),
    "Load Balancer":                    (30, "lb", [("Pathgrid LB OS 6", 100)], 30),
    "Wireless Access Point":            (350, "ap", [("Meshline AP Firmware 9", 100)], 12),
    "Printer / MFP":                    (330, "prn", [("Printwell MFP Firmware 4", 100)], 14),
    "IP Camera / CCTV":                 (280, "cam", [("Opticam Firmware 3", 100)], 12),
    "ATM / Self-Service Terminal":      (220, "atm", [("Windows 10 IoT Enterprise LTSC", 100)], 30),
    "Payment Terminal / POS":           (300, "pos", [("Orchidpay POS OS 2", 100)], 16),
    "Building Management / IoT Sensor": (165, "iot", [("Thermiq Controller Firmware 7", 100)], 10),
}

# operating system -> technology tags (decides which vulnerabilities can apply)
OS_TAGS = {
    "Windows 11 24H2": {"win11_24h2", "windows_client", "endpoint_sw"},
    "Windows 11 23H2": {"win11_23h2", "windows_client", "endpoint_sw"},
    "Windows 10 IoT Enterprise LTSC": {"windows_client", "atm"},
    "macOS 15 Sequoia": {"macos", "endpoint_sw"},
    "Ubuntu 24.04 LTS": {"ubuntu", "openssl", "openssh", "linux_cfg"},
    "Debian 12": {"debian", "openssl", "openssh", "linux_cfg"},
    "RHEL 9": {"openssl", "openssh", "linux_cfg"},
    "Windows Server 2016": {"winsrv2016", "windows_srv"},
    "Windows Server 2019": {"winsrv2019", "windows_srv"},
    "Windows Server 2022": {"winsrv2022", "windows_srv"},
    "Windows Server 2025": {"winsrv2025", "windows_srv"},
    "Android 15": {"android", "mobile_app"},
    "iOS 18": {"ios", "mobile_app"},
    "iPadOS 18": {"ios", "mobile_app"},
    "Hyperion VM Host 8": {"hypervisor"},
    "PAN-OS 11": {"panos", "netdev"},
    "FortiOS 7.4": {"fortios", "netdev"},
    "Cisco IOS XE 17": {"iosxe", "netdev"},
    "Stratum Core Switch OS 5": {"netdev"},
    "Pathgrid LB OS 6": {"netdev", "loadbalancer"},
    "Meshline AP Firmware 9": {"wireless"},
    "Printwell MFP Firmware 4": {"printer"},
    "Opticam Firmware 3": {"camera"},
    "Orchidpay POS OS 2": {"pos"},
    "Thermiq Controller Firmware 7": {"bms"},
}

# asset type -> extra software tags (alternatives chosen at random)
TYPE_TAGS = {
    "Web Server": [{"httpd", "webapp", "tls_cfg"}, {"tomcat", "webapp", "tls_cfg"}],
    "Application Server": [{"tomcat", "middleware", "webapp", "tls_cfg"}, {"middleware", "webapp", "tls_cfg"}],
    "Database Server": [{"postgresql", "database"}, {"mysql", "database"}, {"mariadb", "database"}, {"database"}],
    "Mail Server": [{"postfix", "dovecot", "tls_cfg"}],
    "Hypervisor Host": [{"qemu"}, {"hypervisor"}],
    "Container Host": [{"container", "webapp"}],
    "Cloud Instance": [{"cloud", "webapp", "tls_cfg"}, {"cloud", "container"}, {"cloud", "database", "postgresql"}],
    "Developer Workstation": [{"vmware_ws", "dev_tools"}, {"dev_tools"}],
    "Firewall": [{"tls_cfg"}, {"fortimanager", "tls_cfg"}],
    "VPN Gateway": [{"vpn", "tls_cfg"}],
    "Load Balancer": [{"tls_cfg"}],
    "Domain Controller": [{"identity"}],
    "File Server": [{"smb_cfg"}],
    "Backup Server": [{"backup"}],
    "Jump Host / Bastion": [{"remote_access"}],
    "Desktop / Workstation": [{"smb_cfg"}, set()],
    "Laptop": [{"vpn_client"}, set()],
    "ATM / Self-Service Terminal": [{"atm"}],
}

SITES = ["HQ"] * 30 + ["DC1"] * 18 + ["DC2"] * 6 + [f"BR{n:02d}" for n in range(1, 41)] + ["CLOUD"] * 6

FIRST = ["Aiden", "Amira", "Bilal", "Carmen", "Daniel", "Dana", "Elena", "Faisal", "Grace", "Hassan",
         "Hana", "Ibrahim", "Isabel", "Jamal", "Julia", "Karim", "Laila", "Lucas", "Maya", "Mohamed",
         "Nadia", "Omar", "Priya", "Rami", "Rania", "Samuel", "Sara", "Tariq", "Yara", "Yousef",
         "Zainab", "Adam", "Noor", "Leo", "Mariam", "Khalid", "Hiba", "Ethan", "Salma", "Ali"]
LAST = ["Haddad", "Rahman", "Costa", "Kaur", "Novak", "Mansour", "Okafor", "Saleh", "Fischer", "Ibrahim",
        "Nasser", "Lopez", "Hussain", "Petrov", "Yousif", "Morgan", "Aziz", "Schmidt", "Qureshi", "Farouk",
        "Jaber", "Bennett", "Hamdan", "Silva", "Darwish", "Kowalski", "Malik", "Tan", "Khoury", "Rossi"]

HUMAN_ROLES = [  # role, weight, privilege weights (Standard, Elevated, Administrator)
    ("Employee", 380, (94, 5, 1)), ("Manager", 95, (85, 13, 2)), ("Team Lead / Supervisor", 75, (88, 10, 2)),
    ("Department Head", 30, (80, 17, 3)), ("Executive / C-Level", 14, (75, 20, 5)),
    ("Chief Executive Officer (CEO)", 1, (70, 20, 10)), ("Board Member", 5, (95, 5, 0)),
    ("Executive Assistant", 10, (90, 9, 1)), ("Finance / Payments Officer", 50, (85, 14, 1)),
    ("HR Officer", 28, (90, 9, 1)), ("Customer Service Agent", 70, (97, 3, 0)),
    ("Branch Teller", 55, (98, 2, 0)), ("Software Developer", 45, (25, 45, 30)),
    ("Contractor / Third Party", 35, (75, 18, 7)), ("Intern", 30, (93, 5, 2)),
    ("IT Support Technician", 20, (10, 50, 40)), ("System Administrator", 8, (0, 15, 85)),
    ("Network Engineer", 4, (0, 20, 80)), ("Database Administrator", 4, (0, 20, 80)),
    ("Security Analyst (SOC)", 6, (5, 55, 40)),
]
ROLE_FUNCTIONS = {
    "Chief Executive Officer (CEO)": ["Executive Office"], "Executive / C-Level": ["Executive Office"],
    "Board Member": ["Executive Office"], "Executive Assistant": ["Executive Office"],
    "Finance / Payments Officer": ["Finance & Accounting", "Payments & Cards", "Treasury & Markets"],
    "HR Officer": ["Human Resources"], "Customer Service Agent": ["Customer Service"],
    "Branch Teller": ["Branch Operations", "Retail Banking"], "Software Developer": ["Software Development", "Digital Channels"],
    "IT Support Technician": ["Information Technology"], "System Administrator": ["Information Technology"],
    "Network Engineer": ["Information Technology"], "Database Administrator": ["Information Technology", "Data & Analytics"],
    "Security Analyst (SOC)": ["Information Security"],
}
SERVER_FUNCTIONS = ["Retail Banking", "Corporate Banking", "Treasury & Markets", "Payments & Cards",
                    "Digital Channels", "Customer Service", "Risk Management", "Compliance",
                    "Finance & Accounting", "Human Resources", "Information Technology",
                    "Information Security", "Data & Analytics", "Software Development", "Internal Audit",
                    "Legal", "Procurement", "Marketing"]
CORE_FUNCTIONS = {"Retail Banking", "Corporate Banking", "Treasury & Markets", "Payments & Cards", "Digital Channels"}


def pick(rng, pairs):
    """Weighted choice from [(value, weight), ...]."""
    values, weights = zip(*pairs)
    return rng.choices(values, weights=weights)[0]


class IPAllocator:
    """Hands out unique IPs: 10.x internal, 172.20.x DMZ, 192.168.x isolated,
    and documentation ranges (RFC 5737) for internet-facing assets."""

    def __init__(self):
        self.used = set()
        self.public = [f"{net}.{h}" for net in ("203.0.113", "198.51.100", "192.0.2") for h in range(10, 250)]
        self.public_i = 0

    def get(self, rng, exposure, site_idx):
        if exposure == "Internet-facing" and self.public_i < len(self.public):
            self.public_i += 1
            return self.public[self.public_i - 1]
        while True:
            if exposure == "DMZ":
                ip = f"172.20.{rng.randint(0, 31)}.{rng.randint(2, 254)}"
            elif exposure == "Isolated":
                ip = f"192.168.{rng.randint(100, 199)}.{rng.randint(2, 254)}"
            else:
                ip = f"10.{site_idx}.{rng.randint(0, 255)}.{rng.randint(2, 254)}"
            if ip not in self.used:
                self.used.add(ip)
                return ip


def gen_assets(rng) -> list[dict]:
    spec_total = sum(s[0] for s in TYPE_SPEC.values())
    plan = []
    for t, (count, *_rest) in TYPE_SPEC.items():
        plan += [t] * round(count * N_ASSETS / spec_total)
    while len(plan) < N_ASSETS:
        plan.append("Laptop")
    plan = plan[:N_ASSETS]
    rng.shuffle(plan)

    ips, assets, counters = IPAllocator(), [], {}
    for i, atype in enumerate(plan, start=1):
        count, code, oses, _ = TYPE_SPEC[atype]
        dclass = ref.ASSET_TYPES[atype]
        os_name = pick(rng, oses)
        site = rng.choice(SITES)
        env = "Production"

        # --- who uses / owns the device (mentor feedback) ------------------
        if dclass in ("Endpoint", "Mobile"):
            if atype == "Developer Workstation":
                role, privw = "Software Developer", (25, 45, 30)
            else:
                role, _w, privw = rng.choices(HUMAN_ROLES, weights=[r[1] for r in HUMAN_ROLES])[0]
            privilege = rng.choices(["Standard", "Elevated", "Administrator"], weights=privw)[0]
            function = rng.choice(ROLE_FUNCTIONS.get(role, ref.BUSINESS_FUNCTIONS[:20]))
            env = "Corporate / End-User"
        elif dclass == "Network":
            role = pick(rng, [("Network Engineer", 70), ("Shared / Service Account", 30)])
            privilege = "Administrator"
            function = "Information Technology"
            env = pick(rng, [("Production", 85), ("Disaster Recovery", 10), ("Lab / Sandbox", 5)])
        elif dclass == "IoT / OT":
            role = pick(rng, [("Shared / Service Account", 65), ("IT Support Technician", 20),
                              ("Branch Teller", 10 if atype.startswith(("ATM", "Payment")) else 0), ("Manager", 5)])
            privilege = pick(rng, [("Standard", 50), ("Elevated", 30), ("Administrator", 20)])
            function = {"ATM / Self-Service Terminal": "Retail Banking", "Payment Terminal / POS": "Payments & Cards",
                        "Building Management / IoT Sensor": "Facilities", "IP Camera / CCTV": "Facilities"}.get(
                atype, rng.choice(["Branch Operations", "Facilities", "Information Technology"]))
        else:  # Server / Cloud
            role = pick(rng, [("Shared / Service Account", 48), ("System Administrator", 28),
                              ("Database Administrator", 14 if atype == "Database Server" else 2),
                              ("Software Developer", 6), ("Contractor / Third Party", 4)])
            privilege = pick(rng, [("Administrator", 70), ("Elevated", 25), ("Standard", 5)])
            function = rng.choice(SERVER_FUNCTIONS)
            if atype in ("Domain Controller", "Jump Host / Bastion", "Backup Server"):
                function = "Information Technology"
            env = pick(rng, [("Production", 56), ("Disaster Recovery", 8), ("Staging / Pre-Production", 10),
                             ("Testing / QA", 9), ("Development", 12), ("Lab / Sandbox", 5)])
            if function == "Software Development" and env == "Production":
                env = "Development"
        if site == "DC2" and dclass in ("Server", "Network"):
            env = "Disaster Recovery"

        # --- exposure ---------------------------------------------------------
        exposure = "Internal"
        if atype in ("Web Server", "Load Balancer"):
            exposure = pick(rng, [("Internet-facing", 45), ("DMZ", 35), ("Internal", 20)])
        elif atype in ("VPN Gateway",):
            exposure = "Internet-facing"
        elif atype == "Firewall":
            exposure = pick(rng, [("Internet-facing", 45), ("DMZ", 25), ("Internal", 30)])
        elif atype == "Mail Server":
            exposure = pick(rng, [("DMZ", 70), ("Internet-facing", 30)])
        elif atype == "Cloud Instance":
            exposure = pick(rng, [("Internet-facing", 30), ("DMZ", 15), ("Internal", 55)])
        elif atype == "Application Server":
            exposure = pick(rng, [("DMZ", 15), ("Internal", 85)])
        elif dclass == "Mobile":
            exposure = pick(rng, [("Internet-facing", 25), ("Internal", 75)])
        elif atype in ("ATM / Self-Service Terminal", "Payment Terminal / POS", "Building Management / IoT Sensor"):
            exposure = pick(rng, [("Isolated", 60), ("Internal", 40)])
        elif env == "Lab / Sandbox":
            exposure = pick(rng, [("Isolated", 70), ("Internal", 30)])
        if env in ("Development", "Testing / QA") and exposure == "Internet-facing":
            exposure = "DMZ"

        # --- criticality & data sensitivity -------------------------------------
        crit = 2
        if dclass in ("Server", "Cloud"):
            crit = pick(rng, [(4, 25), (3, 40), (2, 28), (1, 7)]) if function in CORE_FUNCTIONS else \
                pick(rng, [(4, 8), (3, 35), (2, 42), (1, 15)])
            if atype in ("Domain Controller",):
                crit = 4
            if env in ("Development", "Testing / QA", "Lab / Sandbox"):
                crit = max(1, crit - 2)
        elif dclass == "Network":
            crit = pick(rng, [(4, 30), (3, 45), (2, 20), (1, 5)]) if atype != "Wireless Access Point" else pick(rng, [(2, 70), (1, 30)])
        elif dclass == "IoT / OT":
            crit = 4 if atype.startswith(("ATM", "Payment")) and rng.random() < .5 else pick(rng, [(3, 30), (2, 50), (1, 20)])
        else:  # people's devices
            crit = {"Chief Executive Officer (CEO)": 4, "Executive / C-Level": 4, "Board Member": 3,
                    "Department Head": 3, "Executive Assistant": 3, "Finance / Payments Officer": 3,
                    "System Administrator": 3, "Network Engineer": 3, "Database Administrator": 3}.get(
                role, pick(rng, [(2, 70), (1, 30)]))
        sens_by = {
            "Database Server": [("Restricted", 60), ("Confidential", 35), ("Internal", 5)],
            "Backup Server": [("Restricted", 70), ("Confidential", 30)],
            "ATM / Self-Service Terminal": [("Restricted", 100)], "Payment Terminal / POS": [("Restricted", 100)],
            "Web Server": [("Public", 30), ("Internal", 30), ("Confidential", 40)],
            "Printer / MFP": [("Internal", 60), ("Confidential", 40)],
            "IP Camera / CCTV": [("Internal", 80), ("Confidential", 20)],
            "Wireless Access Point": [("Internal", 100)], "Building Management / IoT Sensor": [("Internal", 100)],
            "Core Switch": [("Internal", 100)], "Router": [("Internal", 100)],
        }
        if atype in sens_by:
            sens = pick(rng, sens_by[atype])
        elif role in ("Chief Executive Officer (CEO)", "Executive / C-Level", "Board Member", "Executive Assistant",
                      "HR Officer", "Finance / Payments Officer", "Database Administrator"):
            sens = pick(rng, [("Restricted", 55), ("Confidential", 45)])
        elif function in CORE_FUNCTIONS or function in ("Risk Management", "Compliance", "Legal", "Internal Audit"):
            sens = pick(rng, [("Restricted", 25), ("Confidential", 55), ("Internal", 20)])
        else:
            sens = pick(rng, [("Confidential", 35), ("Internal", 60), ("Public", 5)])

        # --- compensating controls ----------------------------------------------
        def control(weights):
            return pick(rng, list(zip(ref.CONTROL_STATES, weights)))
        edr = control((12, 22, 66)) if dclass in ("Endpoint", "Server", "Cloud") else \
            control((40, 30, 30)) if dclass == "Mobile" else "None"
        waf = control((25, 25, 50)) if atype in ("Web Server", "Application Server", "Load Balancer", "Cloud Instance") \
            and exposure in ref.EXPOSED else "None"
        seg = control((25, 30, 45)) if exposure in ("Internal", "Isolated") and dclass in ("Server", "IoT / OT", "Network") else "None"

        # --- identity -------------------------------------------------------------
        counters[code] = counters.get(code, 0) + 1
        envcode = {"Production": "p", "Disaster Recovery": "dr", "Staging / Pre-Production": "stg",
                   "Testing / QA": "qa", "Development": "dev", "Lab / Sandbox": "lab"}.get(env)
        hostname = f"{site.lower()}-{code}{('-' + envcode) if dclass in ('Server', 'Cloud') else ''}-{counters[code]:04d}"
        human = dclass in ("Endpoint", "Mobile") or role not in ("Shared / Service Account",)
        owner = f"{rng.choice(FIRST)} {rng.choice(LAST)}" if human else f"svc_{code}_{function.split()[0].lower()}"
        tags = set(OS_TAGS[os_name])
        if atype in TYPE_TAGS:
            tags |= rng.choice(TYPE_TAGS[atype])
        if dclass in ("Server", "Cloud") and "windows_srv" in tags:
            tags |= {"smb_cfg", "rdp_cfg"}
        assets.append({
            "asset_tag": f"AST-{i:05d}", "hostname": hostname,
            "ip_address": ips.get(rng, exposure, SITES.index(site) % 250 + 1), "asset_type": atype,
            "device_class": dclass, "operating_system": os_name, "site": site, "owner_name": owner,
            "owner_role": role, "privilege_level": privilege, "business_function": function,
            "environment": env, "criticality": crit, "data_sensitivity": sens, "exposure": exposure,
            "ctl_edr": edr, "ctl_waf": waf, "ctl_segmentation": seg, "_tags": tags,
        })
    return assets


# =============================================================================
# 2. VULNERABILITIES
# =============================================================================
CVE_PRODUCT_TAG = {
    "microsoft:windows_11_24h2": "win11_24h2", "microsoft:windows_11_23h2": "win11_23h2",
    "microsoft:windows_server_2016": "winsrv2016", "microsoft:windows_server_2019": "winsrv2019",
    "microsoft:windows_server_2022": "winsrv2022", "microsoft:windows_server_2025": "winsrv2025",
    "apple:macos": "macos", "apple:iphone_os": "ios", "google:android": "android",
    "postgresql:postgresql": "postgresql", "oracle:mysql": "mysql", "mariadb:mariadb": "mariadb",
    "apache:tomcat": "tomcat", "apache:http_server": "httpd", "openssl:openssl": "openssl",
    "debian:debian_linux": "debian", "canonical:ubuntu_linux": "ubuntu", "cisco:ios_xe": "iosxe",
    "paloaltonetworks:pan-os": "panos", "fortinet:fortios": "fortios", "fortinet:fortimanager": "fortimanager",
    "openbsd:openssh": "openssh", "dovecot:dovecot": "dovecot", "postfix:postfix": "postfix",
    "vmware:workstation": "vmware_ws", "qemu:qemu": "qemu",
}
CVE_PORTS = {"tomcat": (8080, "tcp", "http"), "httpd": (443, "tcp", "https"), "postgresql": (5432, "tcp", "postgresql"),
             "mysql": (3306, "tcp", "mysql"), "mariadb": (3306, "tcp", "mysql"), "openssh": (22, "tcp", "ssh"),
             "dovecot": (993, "tcp", "imaps"), "postfix": (25, "tcp", "smtp"), "iosxe": (443, "tcp", "https"),
             "panos": (443, "tcp", "https"), "fortios": (443, "tcp", "https"), "fortimanager": (541, "tcp", "fgfm"),
             "openssl": (443, "tcp", "https")}

# Weakness categories: name, CWE, vector template, impact sentence
CATEGORIES = {
    "SQL Injection": ("CWE-89", "AV:N/AC:L/PR:{N,L}/UI:N/S:U/C:H/I:{H,L}/A:{H,N}",
                      "A remote attacker can read or modify database records by injecting SQL statements."),
    "Stored Cross-Site Scripting": ("CWE-79", "AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
                                    "An authenticated attacker can store script that runs in other users' browsers."),
    "Reflected Cross-Site Scripting": ("CWE-79", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                                       "A crafted link can run attacker-controlled script in the victim's session."),
    "Unsafe Deserialization": ("CWE-502", "AV:N/AC:{L,H}/PR:N/UI:N/S:U/C:H/I:H/A:H",
                               "Untrusted serialized objects are processed, allowing remote code execution."),
    "OS Command Injection": ("CWE-78", "AV:N/AC:L/PR:{N,L,H}/UI:N/S:U/C:H/I:H/A:H",
                             "User input reaches a system shell, allowing arbitrary commands to be executed."),
    "Authentication Bypass": ("CWE-287", "AV:N/AC:{L,H}/PR:N/UI:N/S:U/C:H/I:H/A:{H,N}",
                              "Authentication can be bypassed with a specially crafted request."),
    "Broken Access Control (IDOR)": ("CWE-639", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:{L,N}/A:N",
                                     "An authenticated user can access other users' records by changing an identifier."),
    "Path Traversal": ("CWE-22", "AV:N/AC:L/PR:{N,L}/UI:N/S:U/C:H/I:N/A:N",
                       "Arbitrary files outside the web root can be read using '../' sequences."),
    "Server-Side Request Forgery": ("CWE-918", "AV:N/AC:L/PR:{N,L}/UI:N/S:C/C:L/I:L/A:N",
                                    "The server can be made to send requests to internal systems."),
    "XML External Entity Injection": ("CWE-611", "AV:N/AC:L/PR:{N,L}/UI:N/S:U/C:H/I:N/A:{L,N}",
                                      "External entities in uploaded XML are resolved, disclosing local files."),
    "Hard-coded Credentials": ("CWE-798", "AV:{N,A}/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                               "The product contains a hard-coded service account password."),
    "Local Privilege Escalation": ("CWE-269", "AV:L/AC:{L,H}/PR:L/UI:N/S:U/C:H/I:H/A:H",
                                   "A local user can gain SYSTEM/root privileges."),
    "Heap Buffer Overflow": ("CWE-122", "AV:{N,L}/AC:{L,H}/PR:N/UI:{N,R}/S:U/C:H/I:H/A:H",
                             "A malformed input overflows a heap buffer and may allow code execution."),
    "Use-After-Free": ("CWE-416", "AV:{N,L}/AC:{L,H}/PR:N/UI:R/S:U/C:H/I:H/A:H",
                       "Freed memory is reused, allowing code execution when a crafted file is opened."),
    "Denial of Service": ("CWE-400", "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:{H,L}",
                          "Crafted traffic exhausts resources and makes the service unavailable."),
    "Information Disclosure": ("CWE-200", "AV:N/AC:L/PR:{N,L}/UI:N/S:U/C:{L,H}/I:N/A:N",
                               "Sensitive information such as version details or tokens is exposed."),
    "Cross-Site Request Forgery": ("CWE-352", "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
                                   "State-changing actions lack anti-CSRF tokens."),
    "Insecure File Upload": ("CWE-434", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                             "Executable files can be uploaded and run on the server."),
    "Weak Cryptography": ("CWE-327", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:{L,N}/A:N",
                          "Data is protected with a broken or weak cryptographic algorithm."),
    "Improper Certificate Validation": ("CWE-295", "AV:{N,A}/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                                        "TLS certificates are not validated, enabling man-in-the-middle attacks."),
    "DLL Search-Order Hijacking": ("CWE-427", "AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H",
                                   "A malicious library placed in a writable folder is loaded at start-up."),
    "Session Fixation": ("CWE-384", "AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N",
                         "Session identifiers are not renewed after login."),
    "Missing Authorization": ("CWE-862", "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                              "An API function does not check the caller's permissions."),
    "Open Redirect": ("CWE-601", "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                      "Users can be redirected to an attacker-controlled site."),
    "Firmware Signature Bypass": ("CWE-347", "AV:{A,L,P}/AC:{L,H}/PR:{H,L}/UI:N/S:U/C:H/I:H/A:H",
                                  "Unsigned firmware images are accepted, allowing persistent compromise."),
}
WEB = ["SQL Injection", "Stored Cross-Site Scripting", "Reflected Cross-Site Scripting", "Unsafe Deserialization",
       "OS Command Injection", "Authentication Bypass", "Broken Access Control (IDOR)", "Path Traversal",
       "Server-Side Request Forgery", "XML External Entity Injection", "Information Disclosure",
       "Cross-Site Request Forgery", "Insecure File Upload", "Session Fixation", "Missing Authorization", "Open Redirect"]
CLIENT = ["Heap Buffer Overflow", "Use-After-Free", "Local Privilege Escalation", "DLL Search-Order Hijacking",
          "Improper Certificate Validation", "Information Disclosure", "Denial of Service", "Weak Cryptography"]
DEVICE = ["Authentication Bypass", "OS Command Injection", "Hard-coded Credentials", "Heap Buffer Overflow",
          "Denial of Service", "Information Disclosure", "Firmware Signature Bypass", "Path Traversal",
          "Weak Cryptography", "Missing Authorization", "Reflected Cross-Site Scripting"]
SERVICE = ["Heap Buffer Overflow", "Denial of Service", "Authentication Bypass", "Local Privilege Escalation",
           "Information Disclosure", "Unsafe Deserialization", "Missing Authorization", "Weak Cryptography",
           "Hard-coded Credentials", "SQL Injection"]

# Fictional products: name, technology family, tag, categories, (port, proto, service), components
PRODUCTS = [
    ("Corvane Online Banking Portal", "Web Application", "webapp", WEB, (443, "tcp", "https"), ["login page", "funds transfer API", "beneficiary management", "statement export", "password reset flow", "session handler"]),
    ("Helixa HR Self-Service", "Web Application", "webapp", WEB, (443, "tcp", "https"), ["leave request module", "payslip viewer", "employee search", "document upload"]),
    ("Lumora Customer Portal", "Web Application", "webapp", WEB, (443, "tcp", "https"), ["support ticket form", "account profile page", "chat widget", "file attachment handler"]),
    ("Quartzline Loan Origination", "Web Application", "webapp", WEB, (8443, "tcp", "https-alt"), ["credit scoring API", "application wizard", "document checklist", "report generator"]),
    ("Tessera Document Gateway", "Web Application", "webapp", WEB, (443, "tcp", "https"), ["PDF renderer", "XML import service", "share link generator", "admin console"]),
    ("Bluepeak Intranet CMS", "Web Application", "webapp", WEB, (443, "tcp", "https"), ["page editor", "media library", "search endpoint", "plugin installer"]),
    ("Orchidpay Merchant Dashboard", "Web Application", "webapp", WEB, (443, "tcp", "https"), ["settlement report", "refund API", "merchant onboarding", "webhook configuration"]),
    ("Kestrel Procurement Suite", "Web Application", "webapp", WEB, (443, "tcp", "https"), ["purchase order API", "supplier portal", "invoice upload"]),
    ("Veridian Treasury Workbench", "Web Application", "webapp", WEB, (8443, "tcp", "https-alt"), ["FX deal blotter", "limit monitor", "SWIFT message preview"]),
    ("Sablecore API Gateway", "Middleware", "middleware", WEB + ["Denial of Service"], (8443, "tcp", "https-alt"), ["JWT validation", "rate limiter", "routing rules", "management API"]),
    ("Arcadia Message Broker", "Middleware", "middleware", SERVICE, (5671, "tcp", "amqps"), ["AMQP listener", "management plugin", "cluster sync"]),
    ("Nimbus Integration Bus", "Middleware", "middleware", SERVICE + ["XML External Entity Injection"], (9443, "tcp", "https-alt"), ["XSLT transformer", "SOAP adapter", "file poller"]),
    ("Sablecore Payment Switch", "Middleware", "middleware", SERVICE, (7443, "tcp", "iso8583-tls"), ["ISO 8583 parser", "HSM connector", "settlement batch job"]),
    ("Corvane Core Banking Engine", "Middleware", "middleware", SERVICE, (9443, "tcp", "https-alt"), ["interest batch", "account service API", "audit trail writer"]),
    ("Zephyr Job Scheduler", "Middleware", "middleware", SERVICE + ["OS Command Injection"], (8080, "tcp", "http"), ["job definition API", "agent channel", "web console"]),
    ("Lumora PDF Studio", "Endpoint Software", "endpoint_sw", CLIENT, (0, None, "local"), ["font parser", "JavaScript engine", "image decoder", "updater service"]),
    ("Kestrel VPN Client", "Endpoint Software", "vpn_client", CLIENT, (0, None, "local"), ["tunnel driver", "update service", "certificate handler"]),
    ("Bluepeak Collaboration Suite", "Endpoint Software", "endpoint_sw", CLIENT + ["Reflected Cross-Site Scripting"], (0, None, "local"), ["meeting client", "file preview", "chat renderer", "plugin loader"]),
    ("Helixa Remote Support Agent", "Endpoint Software", "endpoint_sw", CLIENT + ["Authentication Bypass"], (5938, "tcp", "remote-support"), ["listener service", "session broker", "installer"]),
    ("Quartzline Spreadsheet Add-in", "Endpoint Software", "endpoint_sw", CLIENT, (0, None, "local"), ["macro bridge", "data connector", "formula parser"]),
    ("Arcadia Backup Agent", "Endpoint Software", "backup", CLIENT + ["Hard-coded Credentials", "Missing Authorization"], (10000, "tcp", "backup-agent"), ["restore service", "agent listener", "catalog sync"]),
    ("Nimbus Print Driver", "Endpoint Software", "windows_client", ["Local Privilege Escalation", "Heap Buffer Overflow", "DLL Search-Order Hijacking"], (0, None, "local"), ["spooler extension", "driver installer"]),
    ("Vexo Media Player", "Endpoint Software", "endpoint_sw", CLIENT, (0, None, "local"), ["MKV demuxer", "subtitle parser", "codec loader"]),
    ("Devlane Code Editor", "Endpoint Software", "dev_tools", CLIENT + ["OS Command Injection"], (0, None, "local"), ["extension host", "terminal integration", "workspace trust"]),
    ("Corvane Mobile Banking", "Mobile", "mobile_app", ["Improper Certificate Validation", "Information Disclosure", "Weak Cryptography", "Authentication Bypass", "Missing Authorization"], (0, None, "local"), ["biometric login", "local storage", "push handler"]),
    ("Orchidpay Wallet", "Mobile", "mobile_app", ["Improper Certificate Validation", "Information Disclosure", "Weak Cryptography", "Open Redirect"], (0, None, "local"), ["token vault", "deep-link handler"]),
    ("Helixa MDM Agent", "Mobile", "mobile_app", ["Local Privilege Escalation", "Information Disclosure", "Improper Certificate Validation"], (0, None, "local"), ["enrolment service", "profile installer"]),
    ("Ironwall SSL-VPN", "Network and Security", "vpn", DEVICE, (443, "tcp", "https"), ["web portal", "SAML handler", "client download page"]),
    ("Stratum Core Switch OS", "Network and Security", "netdev", DEVICE, (22, "tcp", "ssh"), ["SNMP agent", "SSH server", "web UI", "LLDP handler"]),
    ("Pathgrid LB OS", "Network and Security", "loadbalancer", DEVICE, (443, "tcp", "https"), ["traffic management shell", "config utility", "iControl API"]),
    ("Meshline AP Firmware", "Network and Security", "wireless", DEVICE, (443, "tcp", "https"), ["captive portal", "mesh daemon", "web UI"]),
    ("Printwell MFP Firmware", "IoT / OT Firmware", "printer", DEVICE, (9100, "tcp", "jetdirect"), ["IPP service", "embedded web server", "scan-to-email"]),
    ("Opticam IP Camera Firmware", "IoT / OT Firmware", "camera", DEVICE, (554, "tcp", "rtsp"), ["RTSP server", "ONVIF service", "web UI"]),
    ("Thermiq BMS Controller", "IoT / OT Firmware", "bms", DEVICE, (47808, "udp", "bacnet"), ["BACnet stack", "web HMI", "Modbus gateway"]),
    ("Tellerix ATM Agent", "ATM / POS", "atm", ["Local Privilege Escalation", "Hard-coded Credentials", "Weak Cryptography", "Firmware Signature Bypass", "Denial of Service", "Authentication Bypass"], (0, None, "local"), ["XFS dispenser service", "remote management agent", "journal writer"]),
    ("Cashline Kiosk Software", "ATM / POS", "atm", ["Local Privilege Escalation", "Information Disclosure", "Authentication Bypass", "DLL Search-Order Hijacking"], (0, None, "local"), ["kiosk shell", "card reader driver"]),
    ("Orchidpay POS OS", "ATM / POS", "pos", ["Firmware Signature Bypass", "Hard-coded Credentials", "Weak Cryptography", "Denial of Service", "Information Disclosure"], (0, None, "local"), ["EMV kernel", "PIN pad driver", "update client"]),
    ("Ledgerbase DB Server", "Database", "database", SERVICE + ["Local Privilege Escalation"], (5433, "tcp", "ledgerbase"), ["query planner", "replication listener", "stored procedure engine", "backup utility"]),
    ("Hyperion VM Host", "Virtualization", "hypervisor", ["Heap Buffer Overflow", "Use-After-Free", "Authentication Bypass", "Denial of Service", "Information Disclosure", "Local Privilege Escalation"], (443, "tcp", "https"), ["virtual NIC emulation", "management API", "USB passthrough"]),
    ("Cloudlet Container Runtime", "Virtualization", "container", ["Local Privilege Escalation", "Path Traversal", "Denial of Service", "Information Disclosure", "Missing Authorization"], (0, None, "local"), ["image unpacker", "cgroup manager", "exec handler"]),
    ("Skyport Identity Federation", "Cloud", "cloud", WEB, (443, "tcp", "https"), ["SAML assertion parser", "OIDC token endpoint", "admin console"]),
    ("Nimbus Cloud Storage Connector", "Cloud", "cloud", ["Information Disclosure", "Missing Authorization", "Hard-coded Credentials", "Server-Side Request Forgery"], (443, "tcp", "https"), ["bucket sync", "credential cache"]),
    ("Gatekeep Directory Service", "Windows", "identity", ["Authentication Bypass", "Local Privilege Escalation", "Information Disclosure", "Denial of Service", "Weak Cryptography"], (389, "tcp", "ldap"), ["LDAP handler", "Kerberos plug-in", "replication agent"]),
    ("Portico Remote Access Gateway", "Network and Security", "remote_access", ["Authentication Bypass", "Session Fixation", "Information Disclosure", "Heap Buffer Overflow"], (443, "tcp", "https"), ["HTML5 client", "session recorder"]),
]

# Configuration / hardening findings (realistic scanner checks, no CVE)
CONFIG_CHECKS = [
    ("SMBv1 protocol enabled", "smb_cfg", (445, "tcp", "microsoft-ds"), "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-327"),
    ("SMB signing not required", "smb_cfg", (445, "tcp", "microsoft-ds"), "AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-311"),
    ("Remote Desktop without Network Level Authentication", "rdp_cfg", (3389, "tcp", "ms-wbt-server"), "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L", "CWE-287"),
    ("TLS 1.0 / 1.1 enabled on Remote Desktop", "rdp_cfg", (3389, "tcp", "ms-wbt-server"), "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-327"),
    ("TLS 1.0 / 1.1 protocol supported", "tls_cfg", (443, "tcp", "https"), "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-327"),
    ("Weak TLS cipher suites (CBC / 3DES)", "tls_cfg", (443, "tcp", "https"), "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-327"),
    ("TLS certificate expired", "tls_cfg", (443, "tcp", "https"), "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", "CWE-295"),
    ("Self-signed TLS certificate", "tls_cfg", (443, "tcp", "https"), "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N", "CWE-295"),
    ("HTTP Strict Transport Security header missing", "tls_cfg", (443, "tcp", "https"), "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", "CWE-319"),
    ("Weak SSH key-exchange algorithms", "linux_cfg", (22, "tcp", "ssh"), "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-327"),
    ("SSH password authentication allowed for root", "linux_cfg", (22, "tcp", "ssh"), "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-307"),
    ("World-writable files in system path", "linux_cfg", (0, None, "local"), "AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N", "CWE-732"),
    ("Unattended security updates disabled", "linux_cfg", (0, None, "local"), "AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:L", "CWE-1104"),
    ("Default SNMP community string 'public'", "netdev", (161, "udp", "snmp"), "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-1392"),
    ("Telnet management service enabled", "netdev", (23, "tcp", "telnet"), "AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "CWE-319"),
    ("HTTP management interface without TLS", "netdev", (80, "tcp", "http"), "AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "CWE-319"),
    ("Default administrator credentials", "printer", (80, "tcp", "http"), "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-1392"),
    ("Default administrator credentials", "camera", (80, "tcp", "http"), "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-1392"),
    ("Default administrator credentials", "bms", (80, "tcp", "http"), "AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-1392"),
    ("BitLocker disk encryption not enabled", "windows_client", (0, None, "local"), "AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-311"),
    ("Local administrator password reused across devices (no LAPS)", "windows_client", (0, None, "local"), "AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "CWE-521"),
    ("Windows security baseline (CIS Level 1) not applied", "windows_client", (0, None, "local"), "AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L", "CWE-1188"),
    ("PowerShell v2 engine enabled", "windows_client", (0, None, "local"), "AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N", "CWE-1104"),
    ("LLMNR / NetBIOS name resolution enabled", "windows_srv", (5355, "udp", "llmnr"), "AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-350"),
    ("Print Spooler service running on server", "windows_srv", (0, None, "local"), "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "CWE-269"),
    ("Kerberos RC4 encryption allowed", "identity", (88, "tcp", "kerberos"), "AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N", "CWE-327"),
    ("LDAP signing not enforced", "identity", (389, "tcp", "ldap"), "AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-311"),
    ("Database listener accessible without TLS", "database", (5433, "tcp", "ledgerbase"), "AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-319"),
    ("Database default account enabled", "database", (5433, "tcp", "ledgerbase"), "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-1392"),
    ("Container runs as privileged", "container", (0, None, "local"), "AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", "CWE-250"),
    ("Kubernetes API anonymous access enabled", "container", (6443, "tcp", "https"), "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-306"),
    ("Cloud storage bucket publicly readable", "cloud", (443, "tcp", "https"), "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-732"),
    ("Instance metadata service v1 enabled", "cloud", (80, "tcp", "http"), "AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:N/A:N", "CWE-918"),
    ("Mobile device not enrolled in MDM", "mobile_app", (0, None, "local"), "AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "CWE-1188"),
    ("Device passcode policy not enforced", "mobile_app", (0, None, "local"), "AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-521"),
    ("ATM BIOS password not set", "atm", (0, None, "local"), "AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CWE-1188"),
    ("ATM hard-disk encryption not enabled", "atm", (0, None, "local"), "AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-311"),
    ("WPA2-PSK with weak pre-shared key", "wireless", (0, None, "wifi"), "AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N", "CWE-521"),
    ("Backup repository not immutable", "backup", (0, None, "local"), "AV:N/AC:H/PR:H/UI:N/S:U/C:N/I:H/A:H", "CWE-693"),
]
SOLUTION_TEXT = {
    "SQL Injection": "Use parameterised queries and validate input on the server.",
    "Unsafe Deserialization": "Disable deserialization of untrusted data or apply a strict allow-list.",
    "Authentication Bypass": "Restrict access to the management interface until patched.",
    "Hard-coded Credentials": "Rotate the built-in account password and restrict network access.",
    "Local Privilege Escalation": "Remove local administrative rights from standard users until patched.",
    "Firmware Signature Bypass": "Enable secure boot and restrict physical access.",
}
MATURITY_WEIGHTS = [("High", 3), ("Functional", 9), ("Proof-of-Concept", 22), ("Unproven", 54), ("Unknown", 12)]


def mutate_vector(rng, template: str) -> str:
    """'AV:{N,L}/...' -> pick one value for every metric that has options."""
    parts = []
    for part in template.split("/"):
        k, v = part.split(":")
        if v.startswith("{"):
            v = rng.choice(v.strip("{}").split(","))
        parts.append(f"{k}:{v}")
    return "CVSS:3.1/" + "/".join(parts)


def version_pair(rng):
    major = rng.randint(2, 14)
    minor = rng.randint(0, 9)
    return f"{major}.{minor}", f"{major}.{minor}.{rng.randint(1, 9)}"


def gen_vulnerabilities(rng, today) -> list[dict]:
    with open(os.path.join(DATA_DIR, "cve_catalog.json"), encoding="utf-8") as fh:
        catalog = json.load(fh)

    vulns = []
    # ---- 1,000 real CVEs ------------------------------------------------------
    for c in catalog:
        key = f"{c['vendor']}:{c['product']}"
        # only assets running a product the CVE affects can carry it (no catch-all default)
        tags = sorted({CVE_PRODUCT_TAG[p] for p in (c.get("products") or [key]) if p in CVE_PRODUCT_TAG})
        tag = CVE_PRODUCT_TAG.get(key) or (tags[0] if tags else None)
        port = CVE_PORTS.get(tag, (0, None, "local"))
        desc = c["description"] or ""
        if (tag or "").startswith(("win", "winsrv")) and "Remote Desktop" in desc:
            port = (3389, "tcp", "ms-wbt-server")
        elif (tag or "").startswith(("win", "winsrv")) and ("SMB" in desc or "Server Message Block" in desc):
            port = (445, "tcp", "microsoft-ds")
        product = (c["product"] or "").replace("_", " ").title()
        title = c.get("kev_name") or f"{(c['vendor'] or '').title()} {product}: {first_sentence(desc)}"
        vulns.append({
            "vuln_ref": c["cve_id"], "source": "NVD", "cve_id": c["cve_id"], "title": title[:160],
            "description": desc, "solution": c.get("kev_action") or
            (f"Update {product} to {c['fixed_version']} or later." if c.get("fixed_version") else
             "Apply the vendor security update referenced in the NVD record."),
            "category": None, "technology": c["technology"], "vendor": c["vendor"], "product": c["product"],
            "fixed_version": c.get("fixed_version"), "cwe": c["cwe"], "cvss_score": c["cvss_score"],
            "cvss_vector": c["cvss_vector"], "severity": c["severity"], "default_port": port[0],
            "protocol": port[1], "service": port[2], "published": c["published"],
            "epss": c["epss"], "epss_percentile": c["epss_percentile"], "epss_date": c["epss_date"],
            "in_kev": int(c["kev"]), "kev_date_added": c.get("kev_date_added"), "kev_due_date": c.get("kev_due"),
            "kev_action": c.get("kev_action"),
            "kev_ransomware": (c.get("kev_ransomware") or "Unknown") if c["kev"] else None,
            "exploit_maturity": "Active (KEV)" if c["kev"] else
            ("High" if c["epss"] >= .5 else "Functional" if c["epss"] >= .1 else "Proof-of-Concept" if c["epss"] >= .01 else "Unproven"),
            "intel_status": "Enriched", "intel_source": "NVD snapshot", "_tag": tag, "_tags": tags,
            "_weight": rng.lognormvariate(0, 1.0) * (3 if c["kev"] else 1),
        })

    # ---- 4,000 synthetic vulnerabilities --------------------------------------
    synthetic, seen = [], set()
    for title, tag, port, template, cwe in CONFIG_CHECKS:
        vector = mutate_vector(rng, template.replace("CVSS:3.1/", ""))
        synthetic.append(make_synth(rng, today, title, "Configuration", tag, port, vector, cwe,
                                    "Security misconfiguration",
                                    f"The scanner detected the following weak configuration: {title.lower()}. "
                                    "Attackers commonly abuse this setting during lateral movement.",
                                    "Apply the hardening baseline for this platform and verify with a rescan.",
                                    weight=rng.lognormvariate(1.2, 0.8)))
        seen.add((title, tag))
    while len(synthetic) < N_SYNTHETIC:
        name, family, tag, cats, port, components = rng.choice(PRODUCTS)
        cat = rng.choice(cats)
        comp = rng.choice(components)
        affected, fixed = version_pair(rng)
        title = f"{name} {affected}.x: {cat} in {comp}"
        if (title, tag) in seen:
            continue
        seen.add((title, tag))
        cwe, template, impact = CATEGORIES[cat]
        vector = mutate_vector(rng, template)
        if port[0] == 0 and vector.split("/")[1] == "AV:N":       # local products are not network-reachable
            vector = vector.replace("AV:N", "AV:L")
        desc = (f"{name} versions before {fixed} are affected by a {cat.lower()} vulnerability in the {comp}. "
                f"{impact}")
        sol = f"Upgrade {name} to version {fixed} or later. {SOLUTION_TEXT.get(cat, '')}".strip()
        synthetic.append(make_synth(rng, today, title, family, tag, port, vector, cwe, cat, desc, sol,
                                    product=name, fixed=fixed, weight=rng.lognormvariate(0, 1.1)))

    # Mix real and synthetic entries together (as in a real catalogue)
    allv = vulns + synthetic
    rng.shuffle(allv)
    vsa_n = 0
    for v in sorted((v for v in allv if v["source"] == "Non-CVE"), key=lambda v: v["published"]):
        vsa_n += 1
        v["vuln_ref"] = f"VSA-{v['published'][:4]}-{vsa_n:05d}"
    return allv


def make_synth(rng, today, title, family, tag, port, vector, cwe, category, desc, solution,
               product=None, fixed=None, weight=1.0):
    score = base_score(vector)
    maturity = pick(rng, MATURITY_WEIGHTS)
    if score >= 9 and maturity == "Unproven" and rng.random() < .3:
        maturity = "Functional"
    published = (today - timedelta(days=int(rng.triangular(20, 1100, 120)))).strftime("%Y-%m-%d")
    return {"vuln_ref": None, "source": "Non-CVE", "cve_id": None, "title": title, "description": desc,
            "solution": solution, "category": category, "technology": family, "vendor": product.split()[0] if product else None,
            "product": product, "fixed_version": fixed, "cwe": cwe, "cvss_score": score, "cvss_vector": vector,
            "severity": severity(score), "default_port": port[0], "protocol": port[1], "service": port[2],
            "published": published, "epss": None, "epss_percentile": None, "epss_date": None, "in_kev": 0,
            "kev_date_added": None, "kev_due_date": None, "kev_action": None, "kev_ransomware": None,
            "exploit_maturity": maturity, "intel_status": "Not applicable", "intel_source": None,
            "_tag": tag, "_weight": weight}


def first_sentence(text: str) -> str:
    s = (text or "").split(". ")[0].strip()
    return s if len(s) < 110 else s[:107].rsplit(" ", 1)[0] + "..."


# =============================================================================
# 3. SCANS AND FINDINGS
# =============================================================================
def gen_scans(today):
    scans = []
    for i in range(SCANS):
        when = today - timedelta(days=28 * (SCANS - 1 - i)) + timedelta(hours=2)
        scans.append({"id": i + 1, "name": "Baseline assessment" if i == 0 else f"Monthly scan {when:%b %Y}",
                      "scan_type": "baseline" if i == 0 else "scheduled", "imported_at": when.strftime("%Y-%m-%d %H:%M:%S")})
    return scans


def gen_findings(rng, assets, vulns, scans):
    by_tag = {}
    for idx, v in enumerate(vulns):
        for t in v.get("_tags") or ([v["_tag"]] if v["_tag"] else []):
            by_tag.setdefault(t, []).append(idx)
    scan_dates = [datetime.fromisoformat(s["imported_at"]) for s in scans]

    last_scan = scan_dates[-1]
    usable = [datetime.fromisoformat(v["published"]) + timedelta(days=3) <= last_scan for v in vulns]

    # candidate pools per asset (only technology that the asset really runs)
    pools, cache = [], {}
    for a in assets:
        key = frozenset(a["_tags"])
        if key not in cache:
            cve, syn = [], []
            for t in sorted(key):            # sorted: set order depends on the hash seed
                for vi in by_tag.get(t, []):
                    if usable[vi]:
                        (cve if vulns[vi]["source"] == "NVD" else syn).append(vi)
            # a CVE matching two of the asset's products is still one candidate
            cache[key] = (list(dict.fromkeys(cve)), list(dict.fromkeys(syn)))
        pools.append(cache[key])

    # findings per asset: type average with natural variation, limited by the pool
    raw = [TYPE_SPEC[a["asset_type"]][3] * rng.lognormvariate(0, 0.35) for a in assets]
    scale = N_FINDINGS / sum(raw)
    cap = [int(0.85 * (len(c) + len(s))) for c, s in pools]
    want = [min(cap[i], max(2, round(r * scale))) for i, r in enumerate(raw)]
    # hand the shortfall to assets that still have room (keeps the total at N_FINDINGS)
    while sum(want) < N_FINDINGS:
        spare = [i for i in range(len(assets)) if want[i] < cap[i]]
        if not spare:
            break
        for i in rng.sample(spare, min(len(spare), N_FINDINGS - sum(want))):
            want[i] += 1

    out = []
    for ai, a in enumerate(assets):
        pool_cve, pool_syn = pools[ai]
        n = want[ai]
        n_cve = min(len(pool_cve), round(n * CVE_SHARE * rng.uniform(.6, 1.4)))
        n_syn = min(len(pool_syn), n - n_cve)
        n_cve = min(len(pool_cve), n - n_syn)
        chosen = weighted_sample(rng, pool_cve, vulns, n_cve) + weighted_sample(rng, pool_syn, vulns, n_syn)
        for vi in chosen:
            v = vulns[vi]
            published = datetime.fromisoformat(v["published"])
            # first scan after publication. Older vulnerabilities mostly exist at baseline; the rest
            # are discovered during the year as scan coverage grows
            eligible = [i for i, d in enumerate(scan_dates) if d >= published + timedelta(days=3)]
            if eligible[0] > 0 or rng.random() < .6:
                si = eligible[0]
            else:
                si = rng.choice(eligible)
            out.append((a["asset_tag"], v["vuln_ref"], v["default_port"], v["protocol"], v["service"],
                        si + 1, scan_dates[si].strftime("%Y-%m-%d %H:%M:%S")))
    return out[:N_FINDINGS]


def weighted_sample(rng, pool, vulns, k):
    """Weighted sampling without replacement (popular vulnerabilities appear more often)."""
    if k <= 0 or not pool:
        return []
    if k >= len(pool):
        return list(pool)
    chosen = set()
    weights = [vulns[i]["_weight"] for i in pool]
    while len(chosen) < k:
        for i in rng.choices(pool, weights=weights, k=(k - len(chosen)) * 2):
            chosen.add(i)
            if len(chosen) == k:
                break
    return list(chosen)


# =============================================================================
def write_csv(path, rows, fields):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(fields)
        for r in rows:
            w.writerow([r.get(f) if isinstance(r, dict) else r[i] for i, f in enumerate(fields)])


ASSET_COLUMNS = ["asset_tag", "hostname", "ip_address", "asset_type", "device_class", "operating_system", "site",
                 "owner_name", "owner_role", "privilege_level", "business_function", "environment", "criticality",
                 "data_sensitivity", "exposure", "ctl_edr", "ctl_waf", "ctl_segmentation"]
VULN_COLUMNS = ["vuln_ref", "source", "cve_id", "title", "description", "solution", "category", "technology",
                "vendor", "product", "fixed_version", "cwe", "cvss_score", "cvss_vector", "severity",
                "default_port", "protocol", "service", "published", "epss", "epss_percentile", "epss_date",
                "in_kev", "kev_date_added", "kev_due_date", "kev_action", "kev_ransomware",
                "exploit_maturity", "intel_status", "intel_source"]
FINDING_COLUMNS = ["asset_tag", "vuln_ref", "port", "protocol", "service", "scan_id", "first_seen"]


def as_of_datetime(as_of: str | datetime | None = None) -> datetime:
    """The dataset's reference day (YYYY-MM-DD, default config.SEED_AS_OF) at 09:00 UTC."""
    if as_of is None:
        from config import Config
        as_of = Config.SEED_AS_OF
    if isinstance(as_of, str):
        as_of = datetime.strptime(as_of[:10], "%Y-%m-%d")
    return as_of.replace(hour=9, minute=0, second=0, microsecond=0, tzinfo=None)


def main(today: str | datetime | None = None) -> dict:
    rng = random.Random(SEED)
    today = as_of_datetime(today)
    assets = gen_assets(rng)
    vulns = gen_vulnerabilities(rng, today)
    scans = gen_scans(today)
    findings = gen_findings(rng, assets, vulns, scans)
    os.makedirs(DATA_DIR, exist_ok=True)
    write_csv(os.path.join(DATA_DIR, "assets.csv"), assets, ASSET_COLUMNS)
    write_csv(os.path.join(DATA_DIR, "vulnerabilities.csv"), vulns, VULN_COLUMNS)
    write_csv(os.path.join(DATA_DIR, "scans.csv"), scans, ["id", "name", "scan_type", "imported_at"])
    write_csv(os.path.join(DATA_DIR, "findings.csv"), findings, FINDING_COLUMNS)
    summary = {"assets": len(assets), "vulnerabilities": len(vulns),
               "cves": sum(v["source"] == "NVD" for v in vulns), "findings": len(findings)}
    print("Dataset written to data/:", summary)
    return summary


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
