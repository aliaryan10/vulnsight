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
| FR1 | Data collection & integration | Import CSV (findings or assets), JSON, **Greenbone/OpenVAS XML** and **Nmap XML**; auto-detects the format; matches assets and vulnerabilities; every import is a recorded scan. Generated scans have source **Scheduled scan** (no badge); real imports show **Lab scan**. **Nmap discovery** sets each host's last-scanned/last-discovered date, derives its exposure from its address and open ports, links open ports to the asset's findings and rescores them | `core/importer.py`, `routes/imports.py` |
| FR2 | Analysis & enrichment | **NVD API 2.0** (description, NVD's primary NIST CVSS v3.1 score with the CNA's as fallback, CWE with its MITRE name, vendor/product chosen from KEV, CNA and CPEs), **FIRST EPSS** (exploitation probability) and the full **CISA KEV** catalogue with ransomware use, each online with a bundled offline snapshot. **Check for updates** asks NVD which catalogue CVEs changed since the last check (`lastModStartDate`/`lastModEndDate`) and rescores the affected findings. Every feed card shows last sync, source (live API / offline snapshot), records loaded and changed, findings rescored and the last result; refreshes run in the background and update the card without a page reload; CVSS v3.1 calculator | `core/enrichment.py`, `core/cvss.py`, `routes/intel.py` |
| FR3 | Risk-based prioritisation | Six-component model plus guard-rails gives a score from 0 to 100, a priority from P1 to P4, an SLA due date, a full explanation and evidence gaps. Hovering any P1–P4 badge shows its band and SLA from the current model, and Findings links to **How priority works**. Admins can tune it, and a live calculator shows the effect. A **Methodology & references** section justifies every weight and rule (CVSS v3.1, FIRST EPSS, CISA KEV, BOD 22-01, CISA SSVC, NIST SP 800-40 Rev. 4) | `core/risk_engine.py`, `core/methodology.py`, `routes/admin.py` |
| FR4 | Asset & vulnerability management | 10,000 assets with owner and business context; a 5,000-entry **vulnerability catalogue** with an intelligence view and **Add Vulnerability** (NVD lookup or CVSS builder); findings list with exact-ID search, **field search** on every visible column (`priority:p1 env:prod criticality:high..critical risk:>80 due:<2026-12-31 epss:>0.5`), words as shown on screen or numbers, comparisons and ranges, a clear message for any term that is ignored, and a help menu next to every search box whose examples insert themselves, filters with Apply / Reset, sorting on every column, bulk actions, **saved filters**, **comments** on findings and CSV/JSON export; a global search groups results by findings, assets, vulnerabilities and scans | `routes/assets.py`, `routes/vulnerabilities.py`, `routes/findings.py` |
| FR5 | Remediation tracking | Workflow Open → In Progress → Fixed → Retest → Closed, a drag-and-drop **Kanban board**, team assignment plus a named **person responsible**, a **My work** card on the dashboard and a **notifications bell** (assigned to you, SLA due within 3 days or breached, risk acceptance awaiting approval or expiring, refresh finished), SLA and overdue tracking, team workload and full history; **risk acceptance**: a time-limited exception with reason, compensating control and expiry, approved by a different administrator, which pauses the SLA and reopens the finding automatically when it expires | `core/workflow.py`, `routes/remediation.py` |
| FR6 | Dashboard & reporting | KPIs, 12-month trend, priority mix, highest-risk assets (by P1 count then highest single risk, or by total risk), CVSS-vs-risk evaluation, owner-role analysis, printable **executive summary**, **evaluation metrics export (CSV and Excel)** | `core/analytics.py`, `core/metrics_export.py`, `routes/dashboard.py`, `routes/reports.py` |
| FR7 | Verification & reassessment | A manual retest or a **rescan import** verifies fixes: Fixed/Retest findings the rescan no longer reports are closed, findings it still reports are reopened, and Open findings it does not report are flagged **Not re-detected – needs review** for an analyst to confirm or keep open; reassessment log; before/after evidence from the baseline scan; **Scan comparison** of two scans for one asset (fixed / still open / new, risk before and after, CSV) | `core/workflow.py`, `core/importer.py`, `core/comparison.py`, `routes/remediation.py` |

`docs/THESIS_GUIDE.md` (section 9.1) maps FR1–FR7 and the seven proposal objectives to the screens that demonstrate them.

**Help:** a **Help** page (sidebar, bottom, and the user menu) explains the workflow (import → prioritise → assign and remediate → rescan to verify → compare scans), what P1–P4 mean with the thresholds and fix deadlines read from the current model, the statuses and the *needs review* flag, the search fields of every page with examples, the import types and file formats, each threat-intelligence feed, the three roles, two-factor setup and risk acceptance.

**Security of the application itself:**
- salted PBKDF2 password hashes, a password policy and account lock-out (kept in the database, so a restart does not reset it)
- accounts that still have their installation password must **set a new password at the first sign-in**
- optional **two-factor sign-in** (TOTP authenticator app, QR code generated offline, ten single-use recovery codes); admins see who uses it and can reset or unlock accounts
- sign-out after 30 minutes without activity
- **My profile**: name, email, password, 2FA and recent account activity
- admin **Export data**: every table as CSV in one ZIP, logged in the audit trail
- **self-registration with administrator approval**
- role-based access (admin / analyst / viewer)
- CSRF tokens, a Content-Security-Policy with nonces and security headers
- parameterised SQL, XXE-safe XML parsing, upload validation and CSV-injection protection
- an audit log

## 2. Technology stack

| Layer | Technology |
|---|---|
| Backend | Python 3.12, Flask 3.1 (blueprints) |
| Database | SQLite (WAL mode, indexed for 500,000 findings, cached analytics refreshed in the background) |
| Frontend | HTML, CSS (light theme by default, with an optional dark theme; solid navy sidebar), Bootstrap 5.3, Bootstrap Icons, Chart.js 4.4, Inter and JetBrains Mono (self-hosted, SIL OFL), all served locally: the browser never contacts another host |
| Data sources | Synthetic dataset generator, NVD API 2.0, FIRST EPSS API, CISA KEV JSON, Greenbone/OpenVAS, Nmap |
| Export | CSV, JSON and Excel (`xlsxwriter`) |
| Server | Waitress (production WSGI server, `python app.py`); Flask's development server only for `flask run` |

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

`python app.py` (and `run.bat`) serve VulnSight with **Waitress**, a production WSGI server, and print the address to open:

```text
VulnSight is running on Waitress. Open http://127.0.0.1:5000 in your browser (Ctrl+C to stop).
```

`PORT`, `HOST` (default `127.0.0.1`; use `0.0.0.0` to accept connections from other machines) and `WAITRESS_THREADS` (default 8) can be set in the environment. For development with automatic reloading, use Flask's own server instead: `flask --app app run --debug`.

Open <http://127.0.0.1:5000>. Default accounts (they are listed only here, not on the sign-in page):

| Username | Password | Role |
|---|---|---|
| `admin` | `Admin@123` | Everything, including users, the risk-model settings and the audit log |
| `analyst` | `Analyst@123` | Import, triage, remediate and verify |
| `viewer` | `Viewer@123` | Read-only |

**First sign-in:** an account that still has its default password (the three above, and the named analysts `m.haddad`, `s.costa`, `r.novak` and `l.okafor`, who start with `Analyst@123`) is taken to **Set a new password** the first time it signs in, and no other page opens until a new password is set. The usual rules apply: at least 10 characters with upper- and lower-case letters, a number and a symbol, not containing the username, and not a default password. After that the account signs in normally with its new password. Accounts with two-factor sign-in are asked after the second factor.

New people can use **Request access** on the sign-in page. Their account stays *pending* until an admin approves it under **Users**.

Useful commands:

```bat
flask --app app seed-demo            :: regenerate the dataset (as of SEED_AS_OF) and rebuild the database
flask --app app seed-demo --as-of 2027-01-15   :: the same, as of another date
flask --app app recalc               :: rescore every finding with the current model
flask --app app sync-intel           :: refresh KEV, EPSS and NVD (use --offline for the bundled snapshots)
python -m unittest -v                :: run the 175 automated tests (6 of them in a real browser; skipped without Playwright)
python scripts/export_excel.py       :: export the whole dataset with risk scores to VulnSight_Dataset.xlsx
```

**Optional:** set `NVD_API_KEY` in the environment to raise the NVD rate limit.

### Settings in `config.py`

| Setting | Default | Meaning |
|---|---|---|
| `TIMEZONE` | `Asia/Bahrain` | Time zone used to display every date and time (UTC+3). Timestamps are stored in UTC; SLA "today" uses this zone. Any IANA name works, e.g. `UTC` or `Europe/London`. The `tzdata` package supplies the zone database on Windows |
| `SEED_AS_OF` | `2026-12-07` | Reference date of the seeded dataset. `seed-demo` always builds exactly the same data for the same date; override per run with `--as-of YYYY-MM-DD` |
| `FREEZE_TODAY_TO_SEED` | `1` | Read a seeded database as of its seed date: overdue, SLA, due-soon, notifications and the **Data as of …** label on the dashboard and reports use that date as "today", so every page, export and screenshot gives the same figures on any day. Applies only to a database built by `seed-demo`; scans imported later keep their real import time. `0` measures everything against the real date |
| `SECRET_KEY` | generated | Signs sessions and pending two-factor setups. If it is not set, a random key is generated once and kept in `instance/secret_key` (not in Git), so sign-ins survive a restart |
| `DMZ_SUBNETS` | `172.20.0.0/16` | Hosts found by Nmap in these subnets are classed as DMZ |
| `LAB_SUBNETS` | `192.168.56.0/24` | Lab network. Hosts here are always Exposure = Isolated and Environment = Lab / Sandbox, whatever brings them in (Nmap, Greenbone/OpenVAS, CSV, JSON or the asset form), and are never raised to Internal |
| `PUBLIC_SUBNETS` | documentation ranges (`203.0.113.0/24` …) | Treated as public (Internet-facing) in addition to real public addresses; the synthetic dataset uses these ranges instead of real public IPs |
| `ALLOW_REGISTRATION` | `1` | Show **Request access** on the sign-in page |
| `FEEDS_ONLINE` | `1` | `0` keeps every intelligence refresh on the bundled snapshots in `data/`, so the server never contacts NVD, FIRST or CISA (networks without internet access) |

Each can also be set as an environment variable of the same name.

### Exports

| Where | What |
|---|---|
| Findings, Assets, Vulnerabilities | Filtered list as CSV (findings also JSON) |
| Reports & Evaluation → **Metrics CSV / Metrics Excel** | Escalated / de-escalated vs CVSS, re-prioritised %, risk reduction, MTTR, time to verify, SLA compliance and overdue, fix success rate, KEV recall, baseline-vs-today table, CVSS × priority matrix, risk by business function, monthly reassessments |
| **Scan comparison** → Export CSV | Every finding of the asset grouped as fixed, still open or new |
| `python scripts/export_excel.py` | The whole dataset with risk scores |

## 4. The dataset

`scripts/generate_dataset.py` writes the following CSV files to `data/`. They are reproducible because the generator uses a fixed random seed.

| File | Rows | Content |
|---|---|---|
| `assets.csv` | 10,000 | 29 asset types in 6 device classes, 21 owner roles, privilege, 21 business functions, 7 environments, criticality, data sensitivity, exposure, EDR/WAF/segmentation state |
| `vulnerabilities.csv` | 5,000 | **1,000 real CVEs** with NVD data (NIST CVSS v3.1 first, CNA as fallback), EPSS and CISA KEV (52 known exploited), each placed only on assets running a product it affects, plus **4,000 synthetic** vulnerabilities (source **Non-CVE** in the app) in 44 fictional products and 39 configuration checks |
| `findings.csv` | 500,000 | Findings matched to software that is plausible on each asset type. A CVE never appears before its publication date. Findings are spread over 13 scans, four weeks apart; most of the existing backlog is already present at the baseline scan |
| `scans.csv` | 13 | The baseline scan, then monthly scans. They are generated; the UI shows their source as **Scheduled scan** (no real scanner is named). Real imports keep their own source (Nmap, Greenbone/OpenVAS) and show a **Lab scan** badge |

**Real lab scans** are in `data/samples/real/`: an Nmap discovery (`nmap_lab.xml`), a Greenbone/OpenVAS baseline (`openvas_baseline.xml`, 59 results) and the rescan after four services were remediated (`openvas_rescan.xml`, 53 results), all of Metasploitable 2 (an intentionally vulnerable Ubuntu 8.04 training VM) on the isolated host-only network `192.168.56.0/24`. They are unedited tool output, can be downloaded from the Import Center, and are imported end to end by `LabEndToEndTests`. The results are in `docs/THESIS_GUIDE.md` section 8.1.

`scripts/seed_demo.py` loads these files and **simulates one year of remediation** of a programme that is working:
- time to fix is drawn around a share of each priority's SLA, so about **82% of fixes meet the SLA** (shown as SLA compliance, 75–85%)
- only a small share of findings is never fixed, so about **20% of active findings are overdue** on the reference date (15–25%)
- active findings and open risk **fall over the year** (132,478 → 31,635 findings and 7.2 M → 1.6 M risk points)
- about 7% of fixes fail verification and are reopened
- most fixes are verified by a manual retest, the rest by the next monthly rescan

The tuning constants (`BACKLOG`, `SPEED`, `TTF_SIGMA`, `MANUAL_SHARE`, `VERIFY_FAIL`) are at the top of the script. The data is built as of `SEED_AS_OF`, and with `FREEZE_TODAY_TO_SEED` on (the default) the app reads it as of that date, so the figures are the same whatever day you open it.

## 5. Project structure

```
app.py                 application factory, template helpers, CLI commands
config.py              settings (feeds, upload limits, page size, time zone, Nmap subnets)
core/
  risk_engine.py       contextual risk model (FR3)
  cvss.py              CVSS v3.1 base-score calculator
  reference.py         reference lists: asset types, owner roles, functions, factors
  importer.py          CSV / JSON / OpenVAS / Nmap import, rescan verification (FR1, FR7)
  enrichment.py        NVD, EPSS, CISA KEV clients with offline fallback (FR2)
  jobs.py              background jobs for the feed refreshes
  workflow.py          remediation state machine and verification (FR5, FR7)
  analytics.py         KPIs, distributions, evaluation metrics (FR6), cached
  metrics_export.py    evaluation metrics as CSV / XLSX
  comparison.py        two-scan comparison for one asset (Objective 7)
  methodology.py       justification and references for the risk model
  timeutil.py          UTC storage, local-time display
  database.py          SQLite connection, schema, cache invalidation
  security.py          authentication, RBAC, CSRF, CSP, lock-out, idle timeout, audit
  totp.py, qr.py       two-factor sign-in (RFC 6238) and an offline QR-code encoder
  exceptions.py        risk acceptance workflow (request, approve, revoke, expire)
  search.py            field:value search syntax shared by every search box
  schema.sql           database schema
routes/                one Flask blueprint per area (dashboard, findings, assets, vulnerabilities,
                       remediation, imports, intel, reports incl. scan comparison and metrics export,
                       admin incl. risk model and data export, auth, profile, saved filters)
templates/             Jinja2 pages (_macros.html holds the reusable components)
static/css/style.css   design system: light theme by default, optional dark theme
static/js/app.js       charts, theme switch, sidebar, Kanban, calculator, CVSS builder
scripts/               dataset generator, CVE catalogue rebuild from NVD (rebuild_cve_catalog.py) and seeding
data/                  dataset, NVD / EPSS / full CISA KEV snapshots, MITRE CWE names, sample import files
data/samples/real/     real Nmap and OpenVAS scans of the lab target (baseline and rescan)
tests/test_system.py   automated tests (engine, CVSS, workflow, importer, enrichment, web security)
tests/test_improvements.py  sign-in, time zone, scan labels, dashboard, Nmap, comparison, exports
tests/test_round3.py   exports, sorting, lab subnet, rescan review, performance, filters, search,
                       profile, 2FA, lock-out, risk acceptance, comments, saved filters, lab end-to-end
docs/THESIS_GUIDE.md   architecture, ERD, model and the screenshots to use in the thesis
```
