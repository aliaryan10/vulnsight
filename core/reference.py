"""
core/reference.py - Reference data (controlled vocabularies) and their risk factors.

Every drop-down in the user interface, every column in the dataset and every
factor in the risk model comes from the lists below, so the three always agree.

Each value is mapped to a normalised factor between 0.0 and 1.0. The risk
engine multiplies these factors by the point budget of its component (see
core/risk_engine.py). Changing a factor here changes the model everywhere.

Mentor feedback addressed here
------------------------------
"Who owns / uses the device matters": the same laptop is a bigger target when
it belongs to the CEO than when it belongs to an intern (whaling, business
e-mail compromise). That is captured by OWNER_ROLES (targeting value) together
with PRIVILEGE_LEVELS (what an attacker can do with the account), the asset
type (laptop, server, ATM...), DATA_SENSITIVITY, BUSINESS_FUNCTIONS and
ENVIRONMENTS.
"""

# ---- Asset types (29) grouped into device classes ---------------------------
#   name                                  device class
ASSET_TYPES = {
    "Laptop":                              "Endpoint",
    "Desktop / Workstation":               "Endpoint",
    "Virtual Desktop (VDI)":               "Endpoint",
    "Developer Workstation":               "Endpoint",
    "Mobile Phone":                        "Mobile",
    "Tablet":                              "Mobile",
    "Web Server":                          "Server",
    "Application Server":                  "Server",
    "Database Server":                     "Server",
    "File Server":                         "Server",
    "Mail Server":                         "Server",
    "Domain Controller":                   "Server",
    "Virtual Machine":                     "Server",
    "Hypervisor Host":                     "Server",
    "Container Host":                      "Server",
    "Backup Server":                       "Server",
    "Jump Host / Bastion":                 "Server",
    "Cloud Instance":                      "Cloud",
    "Firewall":                            "Network",
    "Router":                              "Network",
    "Core Switch":                         "Network",
    "VPN Gateway":                         "Network",
    "Load Balancer":                       "Network",
    "Wireless Access Point":               "Network",
    "Printer / MFP":                       "IoT / OT",
    "IP Camera / CCTV":                    "IoT / OT",
    "ATM / Self-Service Terminal":         "IoT / OT",
    "Payment Terminal / POS":              "IoT / OT",
    "Building Management / IoT Sensor":    "IoT / OT",
}
DEVICE_CLASSES = ["Endpoint", "Mobile", "Server", "Cloud", "Network", "IoT / OT"]
DEVICE_CLASS_ICONS = {"Endpoint": "laptop", "Mobile": "phone", "Server": "hdd-rack",
                      "Cloud": "cloud", "Network": "router", "IoT / OT": "cpu"}

# ---- Owner / user of the device (21) and their targeting value --------------
# How attractive the person behind the device is to an attacker
# (executives -> whaling, finance -> payment fraud, admins -> keys to the kingdom).
OWNER_ROLES = {
    "Chief Executive Officer (CEO)":   0.85,
    "Executive / C-Level":             0.80,
    "Board Member":                    0.75,
    "Executive Assistant":             0.60,
    "Department Head":                 0.60,
    "Manager":                         0.50,
    "Team Lead / Supervisor":          0.40,
    "Finance / Payments Officer":      0.60,
    "HR Officer":                      0.45,
    "Employee":                        0.20,
    "Customer Service Agent":          0.25,
    "Branch Teller":                   0.30,
    "Software Developer":              0.45,
    "Contractor / Third Party":        0.40,
    "Intern":                          0.20,
    "IT Support Technician":           0.65,
    "System Administrator":            0.90,
    "Network Engineer":                0.85,
    "Database Administrator":          0.85,
    "Security Analyst (SOC)":          0.80,
    "Shared / Service Account":        0.70,
}

# ---- Account privilege on the device ----------------------------------------
PRIVILEGE_LEVELS = {"Standard": 0.20, "Elevated": 0.60, "Administrator": 1.00}

# ---- Business context ---------------------------------------------------------
CRITICALITY_LABELS = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
CRITICALITY_FACTOR = {1: 0.25, 2: 0.50, 3: 0.75, 4: 1.00}

DATA_SENSITIVITY = {"Public": 0.10, "Internal": 0.40, "Confidential": 0.75, "Restricted": 1.00}

# A vulnerability in production matters more than the same one in a sandbox.
ENVIRONMENTS = {
    "Production":                 1.00,
    "Disaster Recovery":          0.90,
    "Corporate / End-User":       0.85,
    "Staging / Pre-Production":   0.70,
    "Testing / QA":               0.50,
    "Development":                0.50,
    "Lab / Sandbox":              0.30,
}

BUSINESS_FUNCTIONS = [
    "Retail Banking", "Corporate Banking", "Treasury & Markets", "Payments & Cards",
    "Digital Channels", "Customer Service", "Branch Operations", "Risk Management",
    "Compliance", "Finance & Accounting", "Human Resources", "Legal",
    "Procurement", "Marketing", "Information Technology", "Information Security",
    "Internal Audit", "Data & Analytics", "Software Development", "Facilities",
    "Executive Office",
]

# ---- Network exposure ---------------------------------------------------------
EXPOSURE_LEVELS = {"Internet-facing": 1.00, "DMZ": 0.67, "Internal": 0.33, "Isolated": 0.08}
EXPOSED = ("Internet-facing", "DMZ")

# ---- Exploitation evidence ----------------------------------------------------
# Real CVEs: CISA KEV (exploited in the wild) beats EPSS (probability of
# exploitation in the next 30 days). Non-CVE vulnerabilities carry a
# simulated exploit-maturity level instead.
EPSS_TIERS = [(0.50, 0.83, "EPSS >= 50%"), (0.10, 0.61, "EPSS 10-50%"),
              (0.01, 0.33, "EPSS 1-10%"), (0.00, 0.17, "EPSS < 1%")]
EXPLOIT_MATURITY = {
    "Active (KEV)":       1.00,
    "High":               0.83,
    "Functional":         0.61,
    "Proof-of-Concept":   0.33,
    "Unproven":           0.17,
    "Unknown":            0.25,   # evidence gap: no exploit information at all
}

# ---- Compensating controls ----------------------------------------------------
# A control only reduces risk when it is VERIFIED. A control that is only
# claimed is reported as an evidence gap.
CONTROL_STATES = ["None", "Claimed", "Verified"]
CONTROLS = {
    #  key            label                           points  applies to
    "edr":          ("EDR / anti-malware agent",       3,  "Endpoints, mobiles, servers and cloud instances"),
    "waf":          ("Web application firewall",       4,  "Web services (HTTP/S ports) on exposed assets"),
    "segmentation": ("Network segmentation",           3,  "Internal or isolated assets"),
}
WEB_PORTS = (80, 443, 8080, 8443, 9443)

# ---- Vulnerability catalogue ----------------------------------------------------
SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]
VULN_SOURCES = ["NVD", "Non-CVE"]   # Non-CVE: no CVE identifier (generated catalogue entries)
TECHNOLOGY_FAMILIES = [
    "Windows", "macOS", "Mobile", "Linux", "Database", "Web Infrastructure",
    "Network and Security", "Libraries and File Services", "Email", "Virtualization",
    "Web Application", "Middleware", "Endpoint Software", "IoT / OT Firmware",
    "ATM / POS", "Cloud", "Configuration",
]

PRIORITY_LABELS = {"P1": "Critical", "P2": "High", "P3": "Medium", "P4": "Low"}
REMEDIATION_TEAMS = ["Endpoint Engineering", "Server Operations", "Network Operations",
                     "Database Team", "Cloud Platform", "Application Security",
                     "IoT / OT Engineering", "Mobility Team"]
