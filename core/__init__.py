"""core - business logic of VulnSight (no HTML here).

database.py    SQLite access              (all requirements)
importer.py    FR1 data collection & integration
enrichment.py  FR2 analysis & enrichment (NVD / CISA KEV)
risk_engine.py FR3 risk-based prioritisation
workflow.py    FR5 remediation workflow + FR7 reassessment
analytics.py   FR6 dashboard & reporting metrics
security.py    authentication, RBAC, CSRF, headers, audit log
"""
