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
                      text vuln_ref UK "CVE- / VSA- / SCN-"
                      text source "NVD/Non-CVE/Scanner"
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
* **`analytics_cache`** stores dashboard aggregates keyed by a data version, which is bumped on every change, and by the reference date, so the pages stay fast at 500,000 rows. After a change the last figures are served at once and recomputed in the background (stale-while-revalidate); the cache is warmed at start-up and each page shows *Figures as of …* (or *Data as of …* for a seeded dataset read as of its seed date). Every page loads in under 100 ms on the full dataset, cold or warm.
* **No page waits on the internet.** NVD, EPSS and KEV refreshes are started on demand from Threat Intelligence and run as background jobs (`core/jobs.py`); the page shows the job's state and the time of the last update. Adding a CVE uses the offline snapshot at once and queues the live NVD lookup.
* **Pagination before joins.** Long lists such as the 501,000-row reassessment log page their own table first and join only the rows shown; ascending indexes serve both sort directions.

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

### 3.1 Methodology & references

The same text is shown on the **Risk Model** page under *Methodology & references* (source: `core/methodology.py`).
The weights are set by expert judgement rather than fitted to data. Each value is published, an administrator can change it, and the Reports page measures its effect (re-prioritisation, KEV recall, before/after risk).

| Component | Weight | Justification | Sources |
|---|---|---|---|
| **S** Technical severity | 40 | Largest single part because a flaw's impact is a precondition for harm and CVSS is the shared scale of NVD and every scanner. Kept below half: CVSS 10 alone gives 40 points, under the P3 threshold of 50, so a finding only reaches P1 or P2 when context or threat evidence agrees (CVSS is severity, not risk). | CVSS, SSVC |
| **B** Business impact | 20 | Second largest context factor: NIST SP 800-40r4 and the SSVC Mission & Well-being decision point both rank by what the asset supports. max(criticality, data sensitivity) avoids counting the same concern twice; the environment multiplier lowers test, development and lab systems. | SSVC, NIST SP 800-40r4 |
| **E** Exposure | 12 | Reachability: the Exposure decision point of the SEI SSVC deployer tree and CISA's Automatable. Smaller than B because exposure also drives guard-rail R1 and the WAF control. Levels step by roughly a third (1.0, 0.67, 0.33); Isolated is 0.08, not zero, because air gaps are bridged by removable media and admin access. | SSVC |
| **X** Exploitation | 18 | Evidence of real attack is the strongest predictor that a finding matters: only a small share of published CVEs is ever exploited (EPSS research). KEV = 1.0; EPSS tiers (≥50%, 10–50%, 1–10%, <1%) map to 0.83, 0.61, 0.33 and 0.17, the same values as exploit maturity (High, Functional, PoC, Unproven), so CVEs and synthetic vulnerabilities share one scale. | KEV, EPSS, SSVC |
| **A** Access & targeting | 10 | Who uses the device matters (raised in mentor feedback). max(privilege, owner-role targeting) reflects that administrators and executives are targeted more (phishing, whaling). Smallest weight because it is the most subjective input. | Expert judgement (mentor feedback) |
| **C** Verified controls | −8 max | Verified controls deduct up to 8 points (EDR 3, segmentation 3 on internal assets, WAF 4 on web ports of exposed assets). NIST SP 800-40r4 treats mitigation as the fallback when patching must wait, so a control lowers the score but never removes the finding. The cap of 8 is below the smallest gap between priority thresholds (10 points, P3 50 to P2 60), so controls can move a finding by at most one band, and guard-rails are applied after the deduction, so a control can never hide a known-exploited vulnerability. Only verified controls count: a claimed control is an evidence gap. | NIST SP 800-40r4 |

Together: technical severity 40, threat evidence 18 and context 42 (B + E + A). Threat and context (60) outweigh CVSS (40), which is the hypothesis the evaluation tests.

**Guard-rail rules**

| Rule | Justification | Sources |
|---|---|---|
| **R1** CISA KEV on an Internet-facing or DMZ asset: at least 90 | Exploited in the wild and reachable by the attacker is the highest-likelihood case. BOD 22-01 sets fixed deadlines for KEV items; 90 places them at the top of P1 whatever the other factors are. | KEV, BOD 22-01 |
| **R2** CISA KEV on any other asset: at least 75 | Every KEV finding is P1 (7-day SLA), in line with BOD 22-01 which puts KEV remediation ahead of other work. Internal KEV findings rank below exposed ones because of R1. | KEV, BOD 22-01 |
| **R3** Informational (CVSS 0): at most 15 | No security impact to prioritise; context alone must not turn an informational note into work. | CVSS |
| **R4** CVSS below 4 and not in KEV: at most 55 | Context can raise a low-severity flaw to P3 but not to P2 or P1 without exploitation evidence, so asset context cannot overwhelm the technical facts (SSVC: technical impact still gates the decision). | CVSS, SSVC |

Priority thresholds (P1 ≥ 75, P2 ≥ 60, P3 ≥ 50) and SLAs (7, 30, 60, 90 days) are the defined maintenance time frames NIST SP 800-40r4 asks organisations to set; they are common practice values and can be changed under Model settings.

**References**

1. FIRST (2019). Common Vulnerability Scoring System v3.1: Specification Document. Forum of Incident Response and Security Teams. <https://www.first.org/cvss/v3.1/specification-document>. *Used for:* Technical severity (S). The specification describes the Base score as intrinsic severity and expects consumers to add environmental and threat context, which this model does.
2. Jacobs, J., Romanosky, S., Edwards, B., Adjerid, I. and Roytman, M. (2021). Exploit Prediction Scoring System (EPSS). Digital Threats: Research and Practice, 2(3). FIRST EPSS model and API. <https://www.first.org/epss/>. *Used for:* Exploitation (X) for CVEs not in KEV: the probability of exploitation activity in the next 30 days.
3. CISA. Known Exploited Vulnerabilities Catalog. Cybersecurity and Infrastructure Security Agency. <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>. *Used for:* Strongest exploitation evidence (X = 1.0) and guard-rails R1 and R2.
4. CISA (2021). Binding Operational Directive 22-01: Reducing the Significant Risk of Known Exploited Vulnerabilities. <https://www.cisa.gov/news-events/directives/bod-22-01-reducing-significant-risk-known-exploited-vulnerabilities>. *Used for:* Requires KEV entries to be remediated within fixed deadlines ahead of other work; basis for R1 and R2.
5. CISA (2022). Stakeholder-Specific Vulnerability Categorization (SSVC) Guide; based on Spring, J. et al., Carnegie Mellon University Software Engineering Institute. <https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc>. *Used for:* Decision points Exploitation, Technical Impact, Automatable and Mission & Well-being map to X, S, E and B: the model is a numeric, explainable variant of the same idea.
6. Souppaya, M. and Scarfone, K. (2022). NIST SP 800-40 Rev. 4: Guide to Enterprise Patch Management Planning: Preventive Maintenance for Technology. National Institute of Standards and Technology. <https://doi.org/10.6028/NIST.SP.800-40r4>. *Used for:* Risk-based patch prioritisation by asset importance, defined maintenance time frames (the SLA per priority) and mitigation when a patch cannot be applied (verified controls).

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

A rescan of an asset has three outcomes for that asset's active findings:

| Finding before the rescan | Reported again? | Outcome |
|---|---|---|
| Fixed or Retest | no | **Verified fixed**: closed with a Rescan reassessment |
| any active status | yes | **Still vulnerable**: a Fixed/Retest finding is reopened |
| Open or In Progress | no | **Not re-detected – needs review**: stays open, flagged with the rescan as evidence |

The third case matters because a scanner can miss a vulnerability that is still there (a false negative). An analyst reviews the flagged findings on the Reassessment page (*Needs review* tab) and either confirms closure or keeps the finding open. A later scan that reports the finding again clears the flag. The lab rescan in §8.1 produced exactly this case.

**Risk acceptance (`core/exceptions.py`).** When a finding cannot be fixed within its SLA, an analyst requests a time-limited risk acceptance: a reason (at least 20 characters), an optional compensating control, an expiry date at most 365 days ahead and optionally a named approver. An administrator *other than the requester* approves or rejects it (segregation of duties). While approved, the finding keeps its status and risk score and stays visible (badge *Accepted to …*, filter *Risk accepted*), but it is not counted as overdue. On the expiry date the acceptance ends automatically and the finding is reopened with a due date of that day, so it returns to the queue. Administrators can revoke an acceptance early. Every step is written to `remediation_history` and the audit log; the *Risk acceptance* page lists pending requests, acceptances in force and history. Accepted risk is an overlay (`findings.exception_id`, `exception_until`) rather than a new status, so the five-state workflow above is unchanged.

**Collaboration.** Analysts can comment on a finding (hand-over notes, change-ticket numbers); authors and administrators can delete comments, and both actions are audited. Every user can save the current filters of the Findings, Assets and Vulnerabilities lists under a name (up to 20 per list).

## 5. Dataset (`scripts/generate_dataset.py`, `scripts/seed_demo.py`)

| | Count | Notes |
|---|---|---|
| Assets | 10,000 | 29 types, 21 owner roles, 21 business functions, 7 environments; owner role and privilege are correlated (for example, interns rarely have admin rights) |
| Vulnerabilities | 5,000 | 1,000 real CVEs (NVD data, EPSS, 52 in CISA KEV) and 4,000 synthetic vulnerabilities (44 fictional products, 39 configuration checks) |
| Findings | 500,000 | matched to software plausible for each asset type; no CVE appears before its publication date; 13 scans, four weeks apart |

The seeding script simulates a year of remediation of a programme that is working. Time to fix is drawn around a share of each priority's SLA, so about 82% of fixes meet the SLA and about 20% of active findings are overdue on the reference date. Active findings fall from 132,478 after the baseline scan to 31,635 on the reference date. About 7% of fixes fail verification and are reopened; fixes are verified by a manual retest or by the next monthly rescan. This produces real history (about 1.9 million events), about 501,000 reassessments, MTTR, SLA compliance and the before/after figures.

**Reproducible data.** The dataset is built as of a fixed reference date, `SEED_AS_OF = "2026-12-07"` in `config.py` (the last monthly scan runs that day; the simulation stops at 18:00 UTC). `flask --app app seed-demo` therefore produces exactly the same assets, vulnerabilities, findings, history and reassessments on every run and on every machine; only the user accounts (salted password hashes, creation time) differ. To build the data as of another day use `flask --app app seed-demo --as-of 2027-01-15`. The generator sorts the tag sets it iterates, so the result does not depend on Python's per-process hash seed (`SeedReproducibilityTests`).

**Which assets carry a CVE.** `data/cve_catalog.json` is rebuilt from the NVD records by `scripts/rebuild_cve_catalog.py`: the CVSS score is NVD's primary NIST v3.1 score (the CNA's when NIST has not scored it; 263 NIST, 737 CNA), and the vendor comes from the CISA KEV entry, the CNA and the description (`core/cpe.py`), not from the first CPE, which is often a Linux distribution re-listing an upstream issue. Each CVE lists every product of the asset model it affects (`products`, e.g. Windows Server 2016 and 2019 for Zerologon), and the generator places it only on assets running one of them; a CVE that affects none of them (2 of 1,000) has no findings. `DataRealismTests` checks this on generated data.

**Scan labelling.** The 13 scans are generated by `scripts/generate_dataset.py`. The interface shows their source as **Scheduled scan** and deliberately names no real scanner; they are disclosed as generated here and in the README, not in the interface. Files imported from the lab keep their real source (Nmap, Greenbone/OpenVAS) and show a **Lab scan** badge.

**Non-CVE vulnerabilities.** The generated vulnerabilities in fictional products are stored with source **Non-CVE** (reference prefix `VSA-`). The interface calls them Non-CVE everywhere (filters, KPI cards, badges, the Add Vulnerability form, the risk-model calculator). A database created before this change is migrated automatically on start-up.

**Time zone.** Timestamps are stored in UTC and shown in `config.TIMEZONE` (Asia/Bahrain, UTC+3). Calendar dates such as SLA due dates are not shifted.

**Nmap discovery and prioritisation.** An Nmap import sets each host's *last scanned* and *last discovered* dates. It derives exposure from the address and open ports: a host in `LAB_SUBNETS` (default `192.168.56.0/24`, the lab network) is always Isolated with environment Lab / Sandbox and is never raised to Internal, whatever ports are open. The same rule applies to every other source (Greenbone/OpenVAS, CSV, JSON and the asset form), so importing an OpenVAS report first no longer makes a lab host Production / Internal; otherwise a public address is Internet-facing, an address in `DMZ_SUBNETS` is DMZ, any other private address is Internal, and a host with no open ports is Isolated. Nmap can raise an asset's exposure but never lowers one an analyst set. Each open port is then linked to the asset's findings on that port, and the findings are rescored (`core/importer.py: exposure_from_scan, nmap_feed`).

## 6. Security of the application

| Threat | Control | Where |
|---|---|---|
| Password theft | Salted hashes (Werkzeug), password policy | `security.py: hash_password, password_problems` |
| Published default passwords | An account that still has its installation password (admin, analyst, viewer and the named analysts) must set a new one at its first sign-in (*Set a new password*, same password rules); every other page redirects there until it is done | `security.py: uses_default_password, require_new_password`, `routes/auth.py: new_password` |
| Brute force | Lock-out after 5 failures for 5 minutes, stored in the database (survives restarts); admins can unlock | `security.py: authenticate, record_failure` |
| Stolen password | Optional TOTP two-factor sign-in (RFC 6238, ±1 step, a code cannot be reused), QR code generated offline, ten hashed single-use recovery codes; admins see 2FA status and can reset it | `core/totp.py, core/qr.py, routes/auth.py: two_factor, routes/profile.py` |
| Forged or lost sessions | Session cookies are signed with `SECRET_KEY` (HttpOnly, SameSite=Lax). Without one in the environment a 256-bit random key is generated once and kept in `instance/secret_key` (owner-only, not in Git), so sessions and pending two-factor setups survive a restart | `security.py: load_secret_key`, `app.py: create_app` |
| Unattended session | Signed out after 30 minutes without activity (`IDLE_TIMEOUT_MINUTES`) and after 8 hours | `security.py: load_current_user` |
| Unauthorised sign-up | Self-registration creates a **pending** viewer; an admin must approve it | `routes/auth.py: register`, `routes/admin.py: user_action` |
| Privilege abuse | RBAC decorators `@role_required('analyst')` | `security.py: role_required` |
| CSRF | Per-session token on every POST (also on the Kanban AJAX call) | `security.py` |
| XSS | Jinja2 auto-escaping, CSP with per-request nonce | `security.py` |
| SQL injection | Parameterised queries; sort columns from a whitelist | `routes/findings.py: SORTS` |
| XXE / XML bombs | `defusedxml` | `core/importer.py` |
| Malicious uploads | Extension whitelist, `secure_filename`, 16 MB limit | `routes/imports.py` |
| CSV/formula injection | `=+-@` cells prefixed on export | `routes/__init__.py: safe_cell` |
| Accountability | Audit log of logins, imports, changes, exports, data export, risk acceptance decisions, comments, model changes | `security.py: audit` |

## 7. Testing (`tests/test_system.py`)

Run with `python -m unittest -v`. All **210 tests** pass (38 in `tests/test_system.py`, 31 in `tests/test_improvements.py`, 66 in `tests/test_round3.py`, 34 in `tests/test_round4.py`, 20 in `tests/test_round5.py`, 14 in `tests/test_round6.py` and 7 in-browser tests in `tests/test_browser.py`, which use Playwright with Chromium and are skipped when it is not installed: `pip install -r requirements-dev.txt`).

| Group | Examples | Requirement |
|---|---|---|
| RiskEngineTests (14) | components add up, **owner role changes priority**, admin privilege, only verified controls count, WAF only on web ports, R1–R4, EPSS tiers, evidence gaps, budget normalisation, bands and SLA | FR3 |
| CvssTests (2) | known vectors; **all 1,000 catalogue CVEs reproduce their NVD score** | FR2 |
| WorkflowTests (5) | path to Closed, cannot close without verification, invalid jump blocked, reopen on failure, history logged | FR5, FR7 |
| ImporterTests (6) | CSV detection, de-duplication, OpenVAS and Nmap parsing, **XXE blocked**, rescan closes and reopens | FR1, FR7 |
| RescanReviewTests (6) | the three rescan outcomes and counts, review confirm / keep, flag cleared on re-detection, web flow, viewer cannot review | FR7 |
| EnrichmentTests (2) | NVD API 2.0 and KEV parsing | FR2 |
| WebSecurityTests (9) | login required, wrong password, CSRF, viewer gets 403, headers, all pages load, **exact finding-ID search**, registration needs approval, calculator API | Security, FR4, FR6 |
| SignInPageTests (3) | monitoring notice, no demo accounts on the page, request-access page matches, default accounts in the README | Security |
| TimezoneTests (5) | UTC → Asia/Bahrain, date-only values unchanged, zone configurable, scan history sorted by real time | FR6 |
| ScanLabelTests (2) | generated scans labelled *Scheduled scan* (no badge), lab imports *Lab scan* | FR1 |
| UiWordingTests (3) | no synthetic / demo / research / thesis wording in templates or JS; source shown as *Non-CVE*; old databases migrated | NFR |
| SeedReproducibilityTests (3) | `SEED_AS_OF` and `--as-of`; generated data independent of the Python hash seed | NFR |
| DashboardTests (3) | highest-risk assets by P1 then max risk, total-risk toggle, "None of the 15" wording | FR6 |
| NmapFeedTests (4) | exposure rules, last scanned/discovered, service linked to finding, lab subnet hosts stay Isolated / Lab / Sandbox, exposure never lowered | FR1, FR3 |
| AssetPageTests (1) | "Not assigned" owner, inactive controls, zero deduction explained | FR4 |
| MethodologyTests (2) | weights match the engine; page and guide cite all six sources | FR3 |
| ScanComparisonTests (2) | fixed / still open / new, risk before and after, CSV | FR7 |
| MetricsExportTests (2) | evaluation metrics as CSV and as a five-sheet Excel workbook | FR6, FR7 |
| ExportTests (6), DataExportTests (1) | every list export streams all filtered rows; admin data ZIP | FR4, FR6 |
| SortTests (6), FilterTests (4) | every sortable column toggles; Apply / Reset keep the sort | FR4 |
| LabSubnetTests (6) | lab subnet applies to every import source | FR1 |
| PerformanceTests (5) | no live feed call on any page; background jobs; cached analytics | NFR |
| SearchSyntaxTests (7), PrefixTests (2) | field search, grouped global search, VSA- references | FR4 |
| ProfileTests (3), TwoFactorTests (5), AccountSecurityTests (2), PolishTests (1) | profile, TOTP enrol / sign-in / recovery codes, lock-out, idle timeout | Security |
| RiskAcceptanceTests (6), CommentTests (1), SavedFilterTests (2) | request validation, approval pauses the SLA, segregation of duties, expiry reopens; comments; saved filters | FR5, FR4 |
| NoExternalRequestTests (3) | no template, CSS or JS loads anything from another host; fonts self-hosted; CSP allows only the app itself | NFR, Security |
| SearchFieldTests (8) | every help example works on its page; every typed field explains a bad value; words, numbers, comparisons, ranges on assets, findings, vulnerabilities, scans and the global search | FR4 |
| ThreatIntelTests (8) | full KEV catalogue with ransomware use; EPSS snapshot date; feed cards record loaded / changed / rescored; NVD **Check for updates** asks for the lastMod window and rescores; viewer sees no buttons; CWE names | FR2 |
| PriorityExplanationTests (3) | badge tooltips use the saved bands and SLAs; How priority works link | FR3 |
| NotificationTests (6), MyWorkAndEmptyStateTests (2) | assigned to you, SLA due / breached, risk acceptance pending / expiring, refresh finished, mark read, bulk assign; My work counts; empty states | FR5, FR6 |
| DataRealismTests (4) | every CVE finding sits on an asset running an affected product; Zerologon only on Windows Server with NIST 10.0; NIST scores first | FR2, NFR |
| ChartTooltipTests, LayoutAndConsoleTests, InteractionTests (7, browser) | every chart shows a tooltip; every page for admin, analyst and viewer at 1366 and 1920 px without console errors, external requests or overflow; bell, priority tooltip, refresh without reload, button spinners | FR4–FR6, NFR |
| **LabEndToEndTests (3)** | **real Nmap → OpenVAS baseline → 4 fixed → rescan: 4 verified fixed, Ghostcat and phpinfo flagged, 53 open** | FR1, FR7 |
| ScanComparisonDefaultTests (6) | Compare scans defaults to the asset's own baseline and latest scan: lab AST-10001 shows 4 fixed, 53 still open, 2 needs review, 0 new; the asset's scans are listed first | FR7 |
| FrozenReferenceDateTests (8) | Overdue, SLA, My work, notifications and labels use the seed date while `FREEZE_TODAY_TO_SEED` is on and the real date when off; later imports keep their real time | FR5, FR6 |
| PersistentSecretKeyTests (6) | Without `SECRET_KEY` a key is generated once in `instance/secret_key`; sessions and pending two-factor setups survive a restart | NFR security |
| WaitressServerTests (2) | `python app.py` serves with Waitress, prints the address, no development-server warning | NFR deployment |
| FirstSignInPasswordTests (6) | default accounts must set a new password (password rules apply, defaults refused) before any other page opens; also after two-factor sign-in; other accounts are not asked | NFR security |
| HelpPageTests (6) | Help in the sidebar and user menu for every role; priorities read from the model; search fields of every page; every link works | Usability |

## 8. Evaluation (Reports & Evaluation page)

These are the numbers for the evaluation chapter, for the data as of **7 December 2026** (`SEED_AS_OF`). `seed-demo` uses fixed random seeds and that fixed date, and with `FREEZE_TODAY_TO_SEED` on (the default) the app reads the data as of that date, so these are exactly the figures the dashboard, reports and metric exports show, on every run and on any day:

* **Severity × priority matrix:** **80.5%** of active findings change level once context is applied (mostly de-escalated: 746 escalated and 24,712 de-escalated of 31,635; 6,177 unchanged).
* **Top-ranking comparison:** none of the top 15 findings are the same in the CVSS ranking and the risk ranking. When you take as many findings from the top as there are active known-exploited findings, those ranked by risk include **59.6%** of the 260 known-exploited ones, while CVSS ranking includes only **9.2%**. In the top 15, all 15 risk-ranked findings are known-exploited and 14 are exposed (Internet-facing or DMZ), against 15 known-exploited and none exposed in the CVSS top 15.
* **Owner-role effect:** executives and administrators average a higher risk than interns for comparable vulnerabilities.
* **Before/after (baseline cohort):** 132,478 baseline findings → 575 still open (99.6% reduction); risk 7,212,589 → 29,433 (99.6%); P1 6,654 → 9; known-exploited 5,064 → 7 (99.9%).
* **Remediation performance:** 31,635 active findings (365 P1, 2,665 P2, 260 known-exploited) on 8,576 of 10,000 assets; **6,326 overdue (20.0%)**; MTTR **45.2 days**; mean time to verify 7.3 days; SLA compliance **82.3%**; risk reduction **94.2%**. Active findings fall from 132,478 to 31,635 over the year.
* **Verification:** 501,150 reassessments, 468,365 verified fixed and 32,785 still vulnerable: **93.5%** success. Failed fixes are reopened automatically.
* **Per asset:** the **Scan comparison** page shows, for any asset, what was fixed, what is still open and what is new between the baseline and a later scan, with risk before and after (Objective 7).
* **Export:** *Metrics CSV* and *Metrics Excel* on the Reports page contain all of the above as tables for the thesis.

**Reference date.** Overdue, SLA, due-soon reminders, "new / closed in the last 30 days" and the weekly trend are measured against a reference date, available in SQL as `vs_today()` (`core/database.py`). For a database built by `seed-demo` (which records `data_as_of`) and with `FREEZE_TODAY_TO_SEED` on, it is the seed date, shown as **Data as of 07 Dec 2026** on the dashboard, the reports, the executive summary and the metric exports. Otherwise it is the real date in `TIMEZONE`. Events always keep their real time: the lab scans of §8.1 are recorded with their real import time even though the figures are read as of 7 December (the trend is extended to the latest scan so they still appear). With `FREEZE_TODAY_TO_SEED=0` open findings keep ageing after 7 December and the overdue share rises day by day; the other figures above (counts, MTTR, risk reduction, verification) do not depend on the date (`FrozenReferenceDateTests`).

### 8.1 Lab validation with real scans (`data/samples/real/`)

The generated dataset demonstrates scale; the lab validates the pipeline against output from real tools. All three files in `data/samples/real/` are unedited exports from the isolated lab and are imported exactly as a user would import them.

**Lab setup**

| Item | Value |
|---|---|
| Network | VirtualBox host-only network `192.168.56.0/24` (no route to the internet or the campus network); listed in `LAB_SUBNETS`, so the target is always *Lab / Sandbox, Isolated* |
| Target | Metasploitable 2 (an intentionally vulnerable Ubuntu 8.04 training VM), `192.168.56.101` (Nmap OS guess Linux 2.6.9 – 2.6.33) |
| Discovery | Nmap 7.99, `nmap -sV -O 192.168.56.101` (top 1,000 TCP ports): 23 open services in 15.7 s → `nmap_lab.xml` |
| Assessment | Greenbone Community Edition (OpenVAS, GMP 22.7), scan config *Full and fast*, results with QoD ≥ 70, levels Critical/High/Medium/Low (Log excluded) |
| Baseline | Task *CLP-Lab-Baseline*, 9 Dec 2026 06:17–07:30 UTC → `openvas_baseline.xml` |
| Rescan | Same task and the same *Full and fast* config, re-run after remediation, 9 Dec 2026 08:46–10:05 UTC → `openvas_rescan.xml` |

**Procedure**

1. Import `nmap_lab.xml` (recorded as a *discovery* scan): one asset and its 23 services; the host is placed in the lab subnet as *Isolated*.
2. Import `openvas_baseline.xml` with scan type **Baseline**: 59 findings.
3. Remediate four services on the target and mark their findings **Fixed** in VulnSight: rexec (512/tcp), rsh (514/tcp), Telnet (23/tcp) and distccd (3632/tcp). On the target, `/etc/inetd.conf` was backed up and the `telnet`, `shell` (rsh), `login` (rlogin), `exec` (rexec) and `ingreslock` (port 1524 root shell) entries were commented out with `sed`. The xinetd service, which serves these entries on this VM, was restarted with `/etc/init.d/xinetd restart`. distccd was stopped (`killall distccd`) and removed from start-up (`update-rc.d -f distcc remove`). `netstat -tlnp` confirmed that ports 23, 512, 513, 514, 1524 and 3632 were closed. Ingreslock and rlogin were not in the filtered baseline report, so only four findings could be verified.
4. Import `openvas_rescan.xml` with scan type **Rescan**.

The baseline and the rescan were both run with the *Full and fast* scan config on the same task (*CLP-Lab-Baseline*), so the two reports are directly comparable. Two earlier rescan attempts were discarded: one ran in parallel with another scan and lost the PostgreSQL checks, and one hit 18 scanner timeouts because the target stopped responding.

**Results**

| | Baseline | Rescan |
|---|---|---|
| OpenVAS results (Critical / High / Medium / Low) | **59** (10 / 6 / 38 / 5) | **53** |
| Findings marked Fixed before the rescan | – | 4 |
| Verified fixed → Closed | – | **4** (rexec, rsh, Telnet, distcc RCE CVE-2004-2687) |
| Still vulnerable → reopened | – | 0 |
| Not re-detected – needs review | – | **2** |
| Still open | 59 | 53 |

The 53 rescan results are exactly the 59 baseline results minus the four remediated services and the two results described below, so every result is matched to its existing finding on *asset + vulnerability + port* and no duplicates are created.

**Scanner false negatives.** Two findings that were *not* remediated were missing from the rescan: *Apache Tomcat AJP RCE (Ghostcat)* on 8009/tcp and *phpinfo() Output Reporting* on 80/tcp. Both services were still running, so these are false negatives of the rescan, not fixes. A naive "missing means fixed" rule would have closed two real vulnerabilities, one of them Critical. VulnSight only closes a missing finding if an analyst had marked it Fixed or Retest; an Open finding that disappears stays **Open** and is flagged **Not re-detected – needs review**, so an analyst confirms or rejects the closure (§4, RescanReviewTests). This lab result is the practical justification for that rule. Note also that distcc (3632/tcp) lies outside Nmap's top 1,000 ports and was found only by OpenVAS, which shows why discovery and assessment are both used.

The whole sequence is an automated test (`LabEndToEndTests` in `tests/test_round3.py`), so the results above are checked on every test run. The files can also be downloaded from the Import Center (*Nmap discovery XML*, *OpenVAS baseline XML*, *OpenVAS rescan XML*) and imported by hand to reproduce the screenshots.

## 9. What to screenshot for each chapter

| Thesis section | Code | UI |
|---|---|---|
| Design: database | `core/schema.sql` (assets, vulnerabilities, findings) + ERD | – |
| Design: architecture | diagram above + folder tree in README | – |
| FR1 import | `importer.py`: `upsert_finding()`, `run_import()` | Import Center |
| FR2 enrichment | `enrichment.py`: `parse_nvd_cve()`, `pick_cvss()`, `check_nvd_updates()`, `refresh_epss()`, `sync_kev()`; `cpe.py`: `primary_vendor()`; `cvss.py`: `base_score()` | Threat Intelligence, Vulnerability detail, Add Vulnerability |
| FR3 risk model | `risk_engine.py`: `asset_factors()`, `exploit_factor()`, `combine()` | Finding detail "Why this finding is P1", Risk Model scenarios + calculator |
| FR4 management | `routes/findings.py`: `interpret_search()`, `build_filters()` | Findings list, Assets list, Vulnerability catalogue |
| FR5 workflow | `workflow.py`: `ALLOWED_TRANSITIONS`, `change_status()`, `assign()`; `notifications.py`: `derive()` | Remediation board, My work, notifications bell |
| FR6 dashboard | `analytics.py`: `kpis()`, `severity_priority()`; `app.js`: `dashboard()` | Dashboard (light and dark) |
| FR7 reassessment | `workflow.py`: `verify_finding()`; rescan section of `run_import()`; `comparison.py`: `compare()` | Reassessment page, Scan comparison |
| Evaluation export | `metrics_export.py`: `collect()`, `to_xlsx()` | Reports page, the Excel workbook |
| Methodology | `methodology.py` | Risk Model → Methodology & references |
| Security | `security.py`: `authenticate()`, CSRF check, security headers | Sign in / Request access, Users (approval), Audit log |
| Dataset | `generate_dataset.py`: `TYPE_SPEC`, `HUMAN_ROLES`, `CATEGORIES` | `data/assets.csv` in Excel |
| Testing | `test_owner_role_changes_priority`, `test_rescan_closes_and_reopens` | terminal output of the test run |

### 9.1 Requirements traceability

How each functional requirement and each proposal objective is demonstrated in the system. The paths are relative to the running application (for example `http://127.0.0.1:5000/findings/`).

**Functional requirements**

| ID | Requirement | Shown in | Code |
|---|---|---|---|
| **FR1** | **Data collection & integration**: Import vulnerability findings and asset data from synthetic datasets and controlled tools. | Import Center (`/import/`)<br>Scan history: scheduled scans and lab scans (Lab scan badge) (`/import/`)<br>Real lab scans: Nmap, OpenVAS baseline and rescan (§8.1)<br>Nmap discovery sets exposure and links services (`/assets/`) | `core/importer.py, routes/imports.py` |
| **FR2** | **Analysis & enrichment**: Enrich vulnerabilities with NVD, FIRST EPSS and CISA KEV; calculate CVSS v3.1. | Threat Intelligence: feed cards with sync time, source, records loaded / changed, findings rescored; NVD **Check for updates** (`/intel/`)<br>Vulnerability catalogue (`/vulnerabilities/`)<br>Add vulnerability (NVD lookup / CVSS builder) (`/vulnerabilities/new`) | `core/enrichment.py, core/cvss.py, routes/intel.py` |
| **FR3** | **Risk-based prioritisation**: Score each finding with technical severity and contextual factors; assign priority and SLA. | Risk Model, calculator and methodology (`/risk-model`)<br>Findings ranked by risk (`/findings/?status=active`) | `core/risk_engine.py, core/methodology.py` |
| **FR4** | **Asset & vulnerability management**: Manage assets with owner and business context, the vulnerability catalogue and findings. | Assets (`/assets/`)<br>Vulnerabilities (`/vulnerabilities/`)<br>Findings (`/findings/`) | `routes/assets.py, routes/vulnerabilities.py, routes/findings.py` |
| **FR5** | **Remediation tracking**: Track findings from identification to closure with assignment, SLA and history. | Remediation board (`/remediation/`)<br>Overdue findings (`/findings/?overdue=1`)<br>Risk acceptance (`/remediation/exceptions`)<br>My work on the dashboard and the notifications bell (`/`, `/notifications/`) | `core/workflow.py, routes/remediation.py` |
| **FR6** | **Dashboard & reporting**: Show risk levels, affected assets and remediation progress; produce reports. | Dashboard (`/`)<br>Reports & Evaluation (`/reports/`)<br>Executive summary (`/reports/executive`) | `core/analytics.py, routes/dashboard.py, routes/reports.py` |
| **FR7** | **Verification & reassessment**: Reassess remediated findings by retest or rescan; measure before and after. | Reassessment (`/remediation/reassessment`)<br>Scan comparison (`/reports/compare`)<br>Lab rescan: 4 verified fixed, 2 flagged for review (§8.1)<br>Evaluation metrics (Excel) (`/reports/metrics.xlsx`) | `core/workflow.py, core/importer.py, core/comparison.py` |

**Proposal objectives**

| ID | Objective | Requirements | Evidence |
|---|---|---|---|
| **O1** | Research vulnerability management, vulnerability assessment and risk-based prioritisation approaches. | FR3 | Methodology & references (`/risk-model#methodology`)<br>Thesis guide: docs/THESIS_GUIDE.md section 3.1 |
| **O2** | Design and develop a centralised system for managing vulnerability findings across multiple assets. | FR1, FR4 | Findings (500,000) (`/findings/`)<br>Assets (10,000) (`/assets/`) |
| **O3** | Develop a risk-based prioritisation method that considers technical severity together with relevant contextual risk factors. | FR3 | Risk Model (`/risk-model`)<br>CVSS vs risk priority (`/reports/`) |
| **O4** | Collect, import and analyse vulnerability findings from synthetic datasets and controlled cybersecurity tools. | FR1, FR2 | Import Center (CSV, JSON, Nmap, OpenVAS) (`/import/`)<br>Threat Intelligence (`/intel/`) |
| **O5** | Provide a remediation workflow for tracking vulnerabilities from identification until resolution and verification. | FR5, FR7 | Remediation board (`/remediation/`)<br>Reassessment (`/remediation/reassessment`) |
| **O6** | Develop a security dashboard that provides clear information about vulnerabilities, risk levels, affected assets and remediation progress. | FR6 | Dashboard (`/`)<br>Executive summary (`/reports/executive`) |
| **O7** | Reassess selected remediated vulnerabilities and evaluate the system using before-and-after results. | FR7, FR6 | Scan comparison (`/reports/compare`)<br>Reports & Evaluation (`/reports/`)<br>Evaluation metrics (CSV) (`/reports/metrics.csv`) |
