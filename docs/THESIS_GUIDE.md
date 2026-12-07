# VulnSight: Thesis Guide

This guide explains VulnSight's design, implementation, data and testing, and tells you **which code to screenshot for each thesis chapter**.
The Mermaid diagrams render on GitHub and in VS Code (with a Mermaid extension), and can be exported as images.

---

## 1. System architecture

VulnSight uses a layered architecture:
- The **presentation layer** (Jinja2 templates, Bootstrap, Chart.js) calls the **route layer** (Flask blueprints).
- The routes call the **business-logic layer** (`core/`), which reads and writes the **data layer** (SQLite).
- The business logic contains no HTML, so the automated tests can exercise it directly.

```mermaid
flowchart LR
    subgraph Sources["Data sources"]
        CSV[Synthetic CSV / JSON]
        OV[Greenbone / OpenVAS XML]
        NM[Nmap XML]
        NVD[(NVD API 2.0)]
        EPSS[(FIRST EPSS)]
        KEV[(CISA KEV)]
    end
    subgraph App["VulnSight (Python 3.12 + Flask 3.1)"]
        IMP[importer.py<br/>FR1 collect & integrate]
        ENR[enrichment.py + cvss.py<br/>FR2 analyse & enrich]
        RISK[risk_engine.py<br/>FR3 prioritise]
        WF[workflow.py<br/>FR5 remediate · FR7 verify]
        AN[analytics.py<br/>FR6 metrics, cached]
        SEC[security.py<br/>auth · RBAC · CSRF · audit]
        UI[routes/ + templates/<br/>FR4 manage · dashboard]
    end
    DB[(SQLite<br/>vulnsight.db)]
    CSV --> IMP
    OV --> IMP
    NM --> IMP
    NVD --> ENR
    EPSS --> ENR
    KEV --> ENR
    IMP --> DB
    ENR --> DB
    IMP --> RISK
    ENR --> RISK
    RISK --> DB
    WF --> DB
    DB --> AN
    AN --> UI
    UI --> WF
    SEC --- UI
    User((Analyst)) --> UI
```

### Data flow of one finding

```mermaid
sequenceDiagram
    participant A as Analyst
    participant I as importer.py
    participant E as enrichment.py
    participant R as risk_engine.py
    participant W as workflow.py
    A->>I: upload scan (CSV / OpenVAS / Nmap)
    I->>I: match asset (tag, IP, hostname) and vulnerability (ref, CVE, title)
    I->>E: new CVE? fetch NVD record, EPSS score, KEV flag
    I->>R: score_findings(): asset factors x vulnerability factors
    R-->>I: risk 0-100, priority P1-P4, components, rules, gaps, due date
    A->>W: In Progress -> Fixed -> Retest
    A->>I: rescan import
    I->>W: verify_finding(): missing = Verified Fixed (Closed), present = Still Vulnerable (reopened)
```

## 2. Database design (ERD)

```mermaid
erDiagram
    ASSETS ||--o{ FINDINGS : has
    VULNERABILITIES ||--o{ FINDINGS : "occurs as"
    ASSETS ||--o{ SERVICES : runs
    SCANS ||--o{ FINDINGS : "detected in"
    KEV_CATALOG |o--o| VULNERABILITIES : flags
    FINDINGS ||--o{ REMEDIATION_HISTORY : "status changes"
    FINDINGS ||--o{ REASSESSMENTS : "verified by"
    SCANS ||--o{ REASSESSMENTS : "rescan evidence"
    USERS ||..o{ AUDIT_LOG : performs

    ASSETS { int id PK
             text asset_tag UK "AST-00001"
             text hostname
             text asset_type "29 types"
             text device_class "Endpoint/Mobile/Server/Cloud/Network/IoT"
             text owner_name
             text owner_role "CEO ... Intern (21)"
             text privilege_level "Standard/Elevated/Administrator"
             text business_function
             text environment "Production ... Lab"
             int criticality "1-4"
             text data_sensitivity "Public..Restricted"
             text exposure "Internet-facing/DMZ/Internal/Isolated"
             text ctl_edr "None/Claimed/Verified"
             real f_business "cached factor"
             real risk_total }
    VULNERABILITIES { int id PK
                      text vuln_ref UK "CVE- / SYN- / SCN-"
                      text source "NVD/Synthetic/Scanner"
                      text cve_id UK
                      real cvss_score
                      text cvss_vector
                      text cwe
                      real epss
                      int in_kev
                      text exploit_maturity
                      text intel_status
                      real f_exploit "cached factor" }
    FINDINGS { int id PK "VLN-000093"
               int asset_id FK
               int vuln_id FK
               int scan_id FK
               int port "UNIQUE(asset, vuln, port)"
               text status "Open..Closed"
               real risk_score "0-100"
               text priority "P1-P4"
               real c_severity "points per component"
               real c_business
               real c_exposure
               real c_exploit
               real c_access
               real c_controls
               text rules "R1..R4"
               int gaps
               text assigned_to
               text due_date }
    SCANS { int id PK
            text scan_type "baseline/scheduled/import/rescan/discovery"
            int records_new
            int records_closed }
    REMEDIATION_HISTORY { int id PK
                          int finding_id FK
                          text from_status
                          text to_status
                          text changed_by }
    REASSESSMENTS { int id PK
                    int finding_id FK
                    text method "Manual/Rescan"
                    text result
                    real score_before
                    real score_after }
    KEV_CATALOG { text cve_id PK
                  text date_added
                  text ransomware }
    SERVICES { int id PK
               int asset_id FK
               int port }
    USERS { int id PK
            text username UK
            text role
            text status "active/pending/disabled" }
    AUDIT_LOG { int id PK
                text action }
```

Key design decisions:

* **Assets, vulnerabilities and findings are separate tables.** A vulnerability is stored once, and a finding links one vulnerability to one asset and port. This is why the same CVE can have a *different* risk on a CEO laptop and on an intern laptop.
* **`UNIQUE(asset_id, vuln_id, port)`** de-duplicates repeated imports, so a re-detected finding is updated rather than duplicated.
* **The `c_*` columns** store the points each component contributed, so the interface can explain *why* a finding is P1.
* **Cached factors** (`f_*` on assets and vulnerabilities) allow all 500,000 findings to be rescored in about 9 seconds when the model changes.
* **`remediation_history` and `reassessments`** are append-only trails. They provide MTTR, SLA compliance and the before/after evidence.
* **`analytics_cache`** stores dashboard aggregates keyed by a data version, which is bumped on every change, so the pages stay fast at 500,000 rows.

## 3. Contextual risk model (`core/risk_engine.py`)

```
Risk = S + B + E + X + A − C            (then guard-rails, bounded 0..100)
```

| Component | Points | Factor (0–1) |
|---|---|---|
| **S** Technical severity | 40 | CVSS v3.1 base score / 10 |
| **B** Business impact | 20 | max(criticality, data sensitivity) × environment weight (Production 1.0 … Lab 0.3) |
| **E** Exposure | 12 | Internet-facing 1.0 · DMZ 0.67 · Internal 0.33 · Isolated 0.08 |
| **X** Exploitation | 18 | CISA KEV 1.0; otherwise EPSS ≥ 50% 0.83 · 10–50% 0.61 · 1–10% 0.33 · < 1% 0.17; otherwise exploit maturity |
| **A** Access & targeting | 10 | max(privilege level, **owner-role targeting**): Administrator 1.0, CEO 0.85, Executive 0.8, Employee 0.2, Intern 0.2 |
| **C** Verified controls | up to −8 | EDR −3, WAF −4 (web ports on exposed assets), segmentation −3 (internal assets): **only when Verified** |

**Guard-rails:**
- **R1:** a KEV finding on an exposed asset scores at least 90.
- **R2:** any KEV finding scores at least 75.
- **R3:** a finding with CVSS 0 is capped at 15.
- **R4:** a finding with CVSS below 4 that is not in KEV is capped at 55.

**Priority bands:** P1 ≥ 75, P2 ≥ 60, P3 ≥ 50, otherwise P4. SLA: 7 / 30 / 60 / 90 days.
Admins can change the points, bands, SLA days and controls cap on the **Risk Model** page. Saving rescores everything.

**Mentor feedback: who uses the device.** The asset records the owner's **role**, **privilege**, **business function** and **environment**.
Senior and finance roles are attractive targets for phishing and business email compromise, so their role factor is high.
An intern with administrator rights still scores high through the privilege factor. The Risk Model page shows this with the same CVE (CVSS 7.8) scored on a CEO, finance officer, employee and intern laptop.

**Evidence gaps.** When the model has to assume something, it does not hide the assumption. The gap is counted and shown on the finding. Examples are an unknown exploit maturity, a CVE without an EPSS score, or a control that is *Claimed* but not verified.

## 4. Remediation workflow (`core/workflow.py`)

```mermaid
stateDiagram-v2
    [*] --> Open
    Open --> InProgress
    Open --> Fixed
    InProgress --> Fixed
    InProgress --> Open
    Fixed --> Retest
    Fixed --> InProgress
    Retest --> InProgress
    Fixed --> Closed: verified (retest / rescan)
    Retest --> Closed: verified
    Fixed --> Open: still vulnerable
    Retest --> Open: still vulnerable
    Closed --> Open: regression
```

A finding can **only** reach *Closed* through `verify_finding()`: a manual retest or a rescan that no longer reports it. Every change is written to `remediation_history`.

## 5. Dataset (`scripts/generate_dataset.py`, `scripts/seed_demo.py`)

| | Count | Notes |
|---|---|---|
| Assets | 10,000 | 29 types, 21 owner roles, 21 business functions, 7 environments; owner role and privilege are correlated (for example, interns rarely have admin rights) |
| Vulnerabilities | 5,000 | 1,000 real CVEs (NVD data, EPSS, 52 in CISA KEV) and 4,000 synthetic vulnerabilities (44 fictional products, 39 configuration checks) |
| Findings | 500,000 | matched to software plausible for each asset type; no CVE appears before its publication date; 13 scans, four weeks apart |

The seeding script simulates a year of remediation: higher priorities are fixed faster, about 7% of fixes fail verification and are reopened, and rescans verify fixes. This produces real history (about 1 million events), about 260,000 reassessments, MTTR, SLA compliance and the before/after figures.

## 6. Security of the application

| Threat | Control | Where |
|---|---|---|
| Password theft | Salted hashes (Werkzeug), password policy | `security.py: hash_password, password_problems` |
| Brute force | Lock-out after 5 failures for 5 minutes | `security.py: authenticate` |
| Unauthorised sign-up | Self-registration creates a **pending** viewer; an admin must approve it | `routes/auth.py: register`, `routes/admin.py: user_action` |
| Privilege abuse | RBAC decorators `@role_required('analyst')` | `security.py: role_required` |
| CSRF | Per-session token on every POST (also on the Kanban AJAX call) | `security.py` |
| XSS | Jinja2 auto-escaping, CSP with per-request nonce | `security.py` |
| SQL injection | Parameterised queries; sort columns from a whitelist | `routes/findings.py: SORTS` |
| XXE / XML bombs | `defusedxml` | `core/importer.py` |
| Malicious uploads | Extension whitelist, `secure_filename`, 16 MB limit | `routes/imports.py` |
| CSV/formula injection | `=+-@` cells prefixed on export | `routes/__init__.py: safe_cell` |
| Accountability | Audit log of logins, imports, changes, exports, model changes | `security.py: audit` |

## 7. Testing (`tests/test_system.py`)

Run with `python -m unittest -v`. All **38 tests** pass.

| Group | Examples | Requirement |
|---|---|---|
| RiskEngineTests (14) | components add up, **owner role changes priority**, admin privilege, only verified controls count, WAF only on web ports, R1–R4, EPSS tiers, evidence gaps, budget normalisation, bands and SLA | FR3 |
| CvssTests (2) | known vectors; **all 1,000 catalogue CVEs reproduce their NVD score** | FR2 |
| WorkflowTests (5) | path to Closed, cannot close without verification, invalid jump blocked, reopen on failure, history logged | FR5, FR7 |
| ImporterTests (6) | CSV detection, de-duplication, OpenVAS and Nmap parsing, **XXE blocked**, rescan closes and reopens | FR1, FR7 |
| EnrichmentTests (2) | NVD API 2.0 and KEV parsing | FR2 |
| WebSecurityTests (9) | login required, wrong password, CSRF, viewer gets 403, headers, all pages load, **exact finding-ID search**, registration needs approval, calculator API | Security, FR4, FR6 |

## 8. Evaluation (Reports & Evaluation page)

These are the numbers for the evaluation chapter. They are reproducible because `seed-demo` uses a fixed seed:

* **Severity × priority matrix:** about 79% of active findings change level once context is applied.
* **Top-ranking comparison:** only 0 of the top 15 findings are the same in the CVSS ranking and the risk ranking. When you take as many findings from the top as there are active known-exploited findings, those ranked by risk include **32.9%** of the known-exploited ones, while CVSS ranking includes only **4.2%**.
* **Owner-role effect:** executives and administrators average a higher risk than interns for comparable vulnerabilities.
* **Before/after (baseline cohort):** risk reduced by about 64%, P1 by about 95%, and KEV findings by about 95%.
* **Verification:** about 93% of fixes pass verification the first time. Failed fixes are reopened automatically.

## 9. What to screenshot for each chapter

| Thesis section | Code | UI |
|---|---|---|
| Design: database | `core/schema.sql` (assets, vulnerabilities, findings) + ERD | – |
| Design: architecture | diagram above + folder tree in README | – |
| FR1 import | `importer.py`: `upsert_finding()`, `run_import()` | Import Center |
| FR2 enrichment | `enrichment.py`: `parse_nvd_cve()`, `refresh_epss()`, `sync_kev()`; `cvss.py`: `base_score()` | Threat Intelligence, Vulnerability detail, Add Vulnerability |
| FR3 risk model | `risk_engine.py`: `asset_factors()`, `exploit_factor()`, `combine()` | Finding detail "Why this finding is P1", Risk Model scenarios + calculator |
| FR4 management | `routes/findings.py`: `interpret_search()`, `build_filters()` | Findings list, Assets list, Vulnerability catalogue |
| FR5 workflow | `workflow.py`: `ALLOWED_TRANSITIONS`, `change_status()` | Remediation board |
| FR6 dashboard | `analytics.py`: `kpis()`, `severity_priority()`; `app.js`: `dashboard()` | Dashboard (light and dark) |
| FR7 reassessment | `workflow.py`: `verify_finding()`; rescan section of `run_import()` | Reassessment page |
| Security | `security.py`: `authenticate()`, CSRF check, security headers | Login / Create account, Users (approval), Audit log |
| Dataset | `generate_dataset.py`: `TYPE_SPEC`, `HUMAN_ROLES`, `CATEGORIES` | `data/assets.csv` in Excel |
| Testing | `test_owner_role_changes_priority`, `test_rescan_closes_and_reopens` | terminal output of the test run |
