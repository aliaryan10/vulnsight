# VulnSight: Risk-Based Vulnerability Management and Prioritization System

VulnSight is a web-based system that **collects, analyses, prioritises and tracks vulnerability findings across many assets**.
Instead of ranking by CVSS alone, it scores every finding with a **contextual risk model** that adds the asset's business
impact, its network exposure, real-world exploitation (CISA KEV and FIRST EPSS) and, following mentor feedback,
**who uses the device**: owner role (CEO, finance officer, employee, intern…), privilege level, business function and environment.
Each finding is then managed through a remediation workflow that only closes after a **verified reassessment**, so
improvement can be measured before and after.

> All data is **synthetic** or public. The 1,000 real CVEs come from the public NVD, EPSS and CISA KEV feeds. Every asset,
> person, product and finding is fictional. No real organisational data is used.

## 1. Features mapped to the functional requirements

| # | Requirement | What the system does | Main code |
|---|---|---|---|
| FR1 | Data collection & integration | Import CSV (findings or assets), JSON, **Greenbone/OpenVAS XML** and **Nmap XML**; auto-detects the format; matches assets and vulnerabilities; every import is a recorded scan | `core/importer.py`, `routes/imports.py` |
| FR2 | Analysis & enrichment | **NVD API 2.0** (description, CVSS vector, CWE, vendor/product), **FIRST EPSS** (exploitation probability) and **CISA KEV**, each online with an offline fallback; CVSS v3.1 calculator | `core/enrichment.py`, `core/cvss.py`, `routes/intel.py` |
| FR3 | Risk-based prioritisation | Six-component model plus guard-rails gives a score from 0 to 100, a priority from P1 to P4, an SLA due date, a full explanation and evidence gaps. Admins can tune it, and a live calculator shows the effect | `core/risk_engine.py`, `routes/admin.py` |
| FR4 | Asset & vulnerability management | 10,000 assets with owner and business context; a 5,000-entry **vulnerability catalogue** with an intelligence view and **Add Vulnerability** (NVD lookup or CVSS builder); findings list with exact-ID search, filters, sorting, bulk actions and CSV/JSON export | `routes/assets.py`, `routes/vulnerabilities.py`, `routes/findings.py` |
| FR5 | Remediation tracking | Workflow Open → In Progress → Fixed → Retest → Closed, a drag-and-drop **Kanban board**, team assignment, SLA and overdue tracking, team workload and full history | `core/workflow.py`, `routes/remediation.py` |
| FR6 | Dashboard & reporting | KPIs, trend, priority mix, CVSS-vs-risk evaluation, owner-role analysis, printable **executive summary** | `core/analytics.py`, `routes/dashboard.py`, `routes/reports.py` |
| FR7 | Verification & reassessment | A manual retest or a **rescan import** closes verified fixes and reopens failed ones; reassessment log; before/after evidence from the baseline scan | `core/workflow.py`, `core/importer.py`, `routes/remediation.py` |

**Security of the application itself:**
- salted PBKDF2 password hashes, a password policy and account lock-out
- **self-registration with administrator approval**
- role-based access (admin / analyst / viewer)
- CSRF tokens, a Content-Security-Policy with nonces and security headers
- parameterised SQL, XXE-safe XML parsing, upload validation and CSV-injection protection
- an audit log

## 2. Technology stack

| Layer | Technology |
|---|---|
| Backend | Python 3.12, Flask 3.1 (blueprints) |
| Database | SQLite (WAL mode, indexed for 500,000 findings, cached analytics) |
| Frontend | HTML, CSS (light theme by default, with an optional dark theme), Bootstrap 5.3, Bootstrap Icons, Chart.js 4.4, all served locally |
| Data sources | Synthetic dataset generator, NVD API 2.0, FIRST EPSS API, CISA KEV JSON, Greenbone/OpenVAS, Nmap |

## 3. Installation (Windows 11)

**One click:** double-click `run.bat`. The first run creates a virtual environment, installs the packages, generates the dataset and builds the database, which takes about a minute.

**Manual setup:**

```bat
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
flask --app app seed-demo
python app.py
```

Open <http://127.0.0.1:5000>. Accounts:

| Username | Password | Role |
|---|---|---|
| `admin` | `Admin@123` | Everything, including users, the risk-model settings and the audit log |
| `analyst` | `Analyst@123` | Import, triage, remediate and verify |
| `viewer` | `Viewer@123` | Read-only |

New people can use **Create account** on the sign-in page. Their account stays *pending* until an admin approves it under **Users**.

Useful commands:

```bat
flask --app app seed-demo            :: regenerate the dataset and rebuild the database
flask --app app recalc               :: rescore every finding with the current model
flask --app app sync-intel           :: refresh KEV, EPSS and NVD (use --offline for the bundled snapshots)
python -m unittest -v                :: run the 38 automated tests
python scripts/export_excel.py       :: export the whole dataset with risk scores to VulnSight_Dataset.xlsx
```

**Optional:** set `NVD_API_KEY` in the environment to raise the NVD rate limit.

## 4. The dataset

`scripts/generate_dataset.py` writes the following CSV files to `data/`. They are reproducible because the generator uses a fixed random seed.

| File | Rows | Content |
|---|---|---|
| `assets.csv` | 10,000 | 29 asset types in 6 device classes, 21 owner roles, privilege, 21 business functions, 7 environments, criticality, data sensitivity, exposure, EDR/WAF/segmentation state |
| `vulnerabilities.csv` | 5,000 | **1,000 real CVEs** with NVD data, EPSS and CISA KEV (52 known exploited), plus **4,000 synthetic** vulnerabilities in 44 fictional products and 39 configuration checks |
| `findings.csv` | 500,000 | Findings matched to software that is plausible on each asset type. A CVE never appears before its publication date. Findings are spread over 13 scans, four weeks apart |
| `scans.csv` | 13 | The baseline scan, then scheduled scans |

`scripts/seed_demo.py` loads these files and **simulates one year of remediation**:
- higher priorities are fixed faster
- about 7% of fixes fail verification and are reopened
- rescans verify fixes automatically

The result contains real history, reassessments and before/after evidence.

## 5. Project structure

```
app.py                 application factory, template helpers, CLI commands
config.py              settings (feeds, upload limits, page size)
core/
  risk_engine.py       contextual risk model (FR3)
  cvss.py              CVSS v3.1 base-score calculator
  reference.py         reference lists: asset types, owner roles, functions, factors
  importer.py          CSV / JSON / OpenVAS / Nmap import, rescan verification (FR1, FR7)
  enrichment.py        NVD, EPSS, CISA KEV clients with offline fallback (FR2)
  workflow.py          remediation state machine and verification (FR5, FR7)
  analytics.py         KPIs, distributions, evaluation metrics (FR6), cached
  database.py          SQLite connection, schema, cache invalidation
  security.py          authentication, RBAC, CSRF, CSP, audit
  schema.sql           database schema
routes/                one Flask blueprint per area (dashboard, findings, assets, vulnerabilities,
                       remediation, imports, intel, reports, admin, auth)
templates/             Jinja2 pages (_macros.html holds the reusable components)
static/css/style.css   design system: light theme by default, optional dark theme
static/js/app.js       charts, theme switch, sidebar, Kanban, calculator, CVSS builder
scripts/               dataset generator and demo seeding
data/                  dataset, NVD/EPSS/KEV snapshots, sample import files
tests/test_system.py   automated tests
docs/THESIS_GUIDE.md   architecture, ERD, model and the screenshots to use in the thesis
```
