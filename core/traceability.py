"""
traceability.py - Requirements traceability matrix (admin page "Traceability").

Maps the functional requirements (FR1-FR7) and the seven proposal objectives to the
screens, features and code that demonstrate them. Each link is (label, endpoint, url args).
"""

FUNCTIONAL = [
    ("FR1", "Data collection & integration",
     "Import vulnerability findings and asset data from synthetic datasets and controlled tools.",
     [("Import Center", "imports.index", {}), ("Scan history with Synthetic / Lab scan labels", "imports.index", {}),
      ("Nmap discovery sets exposure and links services", "assets.index", {})],
     "core/importer.py, routes/imports.py"),
    ("FR2", "Analysis & enrichment",
     "Enrich vulnerabilities with NVD, FIRST EPSS and CISA KEV; calculate CVSS v3.1.",
     [("Threat Intelligence", "intel.index", {}), ("Vulnerability catalogue", "vulns.index", {}),
      ("Add vulnerability (NVD lookup / CVSS builder)", "vulns.create", {})],
     "core/enrichment.py, core/cvss.py, routes/intel.py"),
    ("FR3", "Risk-based prioritisation",
     "Score each finding with technical severity and contextual factors; assign priority and SLA.",
     [("Risk Model, calculator and methodology", "admin.risk_model", {}),
      ("Findings ranked by risk", "findings.index", {"status": "active"})],
     "core/risk_engine.py, core/methodology.py"),
    ("FR4", "Asset & vulnerability management",
     "Manage assets with owner and business context, the vulnerability catalogue and findings.",
     [("Assets", "assets.index", {}), ("Vulnerabilities", "vulns.index", {}), ("Findings", "findings.index", {})],
     "routes/assets.py, routes/vulnerabilities.py, routes/findings.py"),
    ("FR5", "Remediation tracking",
     "Track findings from identification to closure with assignment, SLA and history.",
     [("Remediation board", "remediation.board", {}), ("Overdue findings", "findings.index", {"overdue": "1"})],
     "core/workflow.py, routes/remediation.py"),
    ("FR6", "Dashboard & reporting",
     "Show risk levels, affected assets and remediation progress; produce reports.",
     [("Dashboard", "dashboard.index", {}), ("Reports & Evaluation", "reports.index", {}),
      ("Executive summary", "reports.executive", {})],
     "core/analytics.py, routes/dashboard.py, routes/reports.py"),
    ("FR7", "Verification & reassessment",
     "Reassess remediated findings by retest or rescan; measure before and after.",
     [("Reassessment", "remediation.reassessment", {}), ("Scan comparison", "reports.compare", {}),
      ("Evaluation metrics (Excel)", "reports.metrics", {"fmt": "xlsx"})],
     "core/workflow.py, core/importer.py, core/comparison.py"),
]

OBJECTIVES = [
    ("O1", "Research vulnerability management, vulnerability assessment and risk-based prioritisation approaches.",
     ["FR3"], [("Methodology & references", "admin.risk_model", {}, "methodology"),
               ("Thesis guide: docs/THESIS_GUIDE.md section 3.1", None, {}, None)]),
    ("O2", "Design and develop a centralised system for managing vulnerability findings across multiple assets.",
     ["FR1", "FR4"], [("Findings (500,000)", "findings.index", {}, None), ("Assets (10,000)", "assets.index", {}, None)]),
    ("O3", "Develop a risk-based prioritisation method that considers technical severity together with relevant "
           "contextual risk factors.",
     ["FR3"], [("Risk Model", "admin.risk_model", {}, None),
               ("CVSS vs risk priority", "reports.index", {}, None)]),
    ("O4", "Collect, import and analyse vulnerability findings from synthetic datasets and controlled "
           "cybersecurity tools.",
     ["FR1", "FR2"], [("Import Center (CSV, JSON, Nmap, OpenVAS)", "imports.index", {}, None),
                      ("Threat Intelligence", "intel.index", {}, None)]),
    ("O5", "Provide a remediation workflow for tracking vulnerabilities from identification until resolution and "
           "verification.",
     ["FR5", "FR7"], [("Remediation board", "remediation.board", {}, None),
                      ("Reassessment", "remediation.reassessment", {}, None)]),
    ("O6", "Develop a security dashboard that provides clear information about vulnerabilities, risk levels, "
           "affected assets and remediation progress.",
     ["FR6"], [("Dashboard", "dashboard.index", {}, None), ("Executive summary", "reports.executive", {}, None)]),
    ("O7", "Reassess selected remediated vulnerabilities and evaluate the system using before-and-after results.",
     ["FR7", "FR6"], [("Scan comparison", "reports.compare", {}, None),
                      ("Reports & Evaluation", "reports.index", {}, None),
                      ("Evaluation metrics (CSV)", "reports.metrics", {"fmt": "csv"}, None)]),
]
