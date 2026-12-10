-- =============================================================================
-- VulnSight database schema (SQLite)
--
--   users ─┐                         ┌─ kev_catalog (CISA KEV feed)
--          │                         │
--   assets ──< findings >── vulnerabilities
--     │          │   │
--  services      │   └──< remediation_history
--                │   └──< reassessments >── scans
--                └── scans
--   settings · analytics_cache · audit_log
--
-- A FINDING is one vulnerability detected on one asset (and port).
-- Vulnerability facts (CVSS, EPSS, KEV...) live once in `vulnerabilities`;
-- business context (owner, privilege, sensitivity...) lives once in `assets`.
-- =============================================================================
PRAGMA foreign_keys = ON;

-- Users who can sign in. Passwords are stored only as salted hashes.
-- Self-registered accounts start as 'pending' until an admin approves them.
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    full_name     TEXT    NOT NULL,
    email         TEXT,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin', 'analyst', 'viewer')),
    status        TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending', 'disabled')),
    last_login    TEXT,
    created_at    TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- Assets: devices and systems with their business context.
-- The f_* / ded_* columns cache the asset's risk factors (see risk_engine.py)
-- and open_findings / risk_total are kept up to date for fast list pages.
CREATE TABLE IF NOT EXISTS assets (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_tag          TEXT    NOT NULL UNIQUE,              -- AST-00001
    hostname           TEXT    NOT NULL,
    ip_address         TEXT,
    asset_type         TEXT    NOT NULL,                     -- 29 types (reference.py)
    device_class       TEXT    NOT NULL,                     -- Endpoint, Server, Network...
    operating_system   TEXT,
    site               TEXT,
    owner_name         TEXT,
    owner_role         TEXT    NOT NULL DEFAULT 'Employee',  -- who uses / owns it (mentor feedback)
    privilege_level    TEXT    NOT NULL DEFAULT 'Standard' CHECK (privilege_level IN ('Standard', 'Elevated', 'Administrator')),
    business_function  TEXT,
    environment        TEXT    NOT NULL DEFAULT 'Production',
    criticality        INTEGER NOT NULL DEFAULT 2 CHECK (criticality BETWEEN 1 AND 4),
    data_sensitivity   TEXT    NOT NULL DEFAULT 'Internal' CHECK (data_sensitivity IN ('Public', 'Internal', 'Confidential', 'Restricted')),
    exposure           TEXT    NOT NULL DEFAULT 'Internal' CHECK (exposure IN ('Internet-facing', 'DMZ', 'Internal', 'Isolated')),
    ctl_edr            TEXT    NOT NULL DEFAULT 'None' CHECK (ctl_edr IN ('None', 'Claimed', 'Verified')),
    ctl_waf            TEXT    NOT NULL DEFAULT 'None' CHECK (ctl_waf IN ('None', 'Claimed', 'Verified')),
    ctl_segmentation   TEXT    NOT NULL DEFAULT 'None' CHECK (ctl_segmentation IN ('None', 'Claimed', 'Verified')),
    description        TEXT,
    -- cached risk factors
    f_business         REAL    NOT NULL DEFAULT 0,
    f_exposure         REAL    NOT NULL DEFAULT 0,
    f_access           REAL    NOT NULL DEFAULT 0,
    ded_base           REAL    NOT NULL DEFAULT 0,
    ded_web            REAL    NOT NULL DEFAULT 0,
    gaps               INTEGER NOT NULL DEFAULT 0,
    -- cached statistics
    open_findings      INTEGER NOT NULL DEFAULT 0,
    p1_findings        INTEGER NOT NULL DEFAULT 0,
    risk_total         REAL    NOT NULL DEFAULT 0,
    max_risk           REAL    NOT NULL DEFAULT 0,
    last_scanned       TEXT,
    last_discovered    TEXT,                 -- last Nmap discovery that saw the host
    created_at         TEXT    NOT NULL DEFAULT (datetime('now')),
    updated_at         TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_assets_risk     ON assets(risk_total DESC);
CREATE INDEX IF NOT EXISTS idx_assets_hostname ON assets(hostname);
CREATE INDEX IF NOT EXISTS idx_assets_ip       ON assets(ip_address);

-- Network services discovered on an asset (Nmap discovery data).
CREATE TABLE IF NOT EXISTS services (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id      INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    port          INTEGER NOT NULL,
    protocol      TEXT    NOT NULL DEFAULT 'tcp',
    service       TEXT,
    product       TEXT,
    version       TEXT,
    state         TEXT    NOT NULL DEFAULT 'open',
    discovered_at TEXT    NOT NULL DEFAULT (datetime('now')),
    UNIQUE (asset_id, port, protocol)
);

-- Vulnerability catalogue: real CVEs (enriched from NVD, EPSS and CISA KEV)
-- and vulnerabilities without a CVE (source Non-CVE).
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    vuln_ref         TEXT    NOT NULL UNIQUE,         -- CVE-2026-12345 or VSA-2026-00001 (no CVE)
    source           TEXT    NOT NULL DEFAULT 'Non-CVE' CHECK (source IN ('NVD', 'Non-CVE', 'Scanner')),
    cve_id           TEXT    UNIQUE,                  -- only for real CVEs
    title            TEXT    NOT NULL,
    description      TEXT,
    solution         TEXT,
    category         TEXT,                            -- e.g. SQL Injection
    technology       TEXT,                            -- technology family
    vendor           TEXT,
    product          TEXT,
    fixed_version    TEXT,
    cwe              TEXT,
    cvss_score       REAL    NOT NULL DEFAULT 0,
    cvss_vector      TEXT,
    severity         TEXT    NOT NULL DEFAULT 'Info' CHECK (severity IN ('Critical', 'High', 'Medium', 'Low', 'Info')),
    default_port     INTEGER NOT NULL DEFAULT 0,
    protocol         TEXT,
    service          TEXT,
    published        TEXT,
    epss             REAL,                            -- FIRST EPSS probability 0-1
    epss_percentile  REAL,
    epss_date        TEXT,
    in_kev           INTEGER NOT NULL DEFAULT 0,
    kev_date_added   TEXT,
    kev_due_date     TEXT,
    kev_action       TEXT,
    kev_ransomware   TEXT,
    exploit_maturity TEXT    NOT NULL DEFAULT 'Unknown',
    intel_status     TEXT    NOT NULL DEFAULT 'Not applicable',  -- Enriched / Pending / Not found / Not applicable
    intel_source     TEXT,
    intel_updated    TEXT,
    -- cached risk factors
    f_severity       REAL    NOT NULL DEFAULT 0,
    f_exploit        REAL    NOT NULL DEFAULT 0,
    gaps             INTEGER NOT NULL DEFAULT 0,
    -- cached statistics
    open_findings    INTEGER NOT NULL DEFAULT 0,
    affected_assets  INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_vuln_kev ON vulnerabilities(in_kev);

-- Local copy of the CISA Known Exploited Vulnerabilities catalogue.
CREATE TABLE IF NOT EXISTS kev_catalog (
    cve_id         TEXT PRIMARY KEY,
    vendor         TEXT,
    product        TEXT,
    name           TEXT,
    date_added     TEXT,
    due_date       TEXT,
    required_action TEXT,
    ransomware     TEXT
);

-- Every import (baseline scan, monthly scan, rescan, CSV upload...) is a scan.
CREATE TABLE IF NOT EXISTS scans (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT    NOT NULL,
    scan_type        TEXT    NOT NULL DEFAULT 'import' CHECK (scan_type IN ('baseline', 'scheduled', 'import', 'rescan', 'discovery')),
    source           TEXT    NOT NULL,
    filename         TEXT,
    imported_by      TEXT,
    imported_at      TEXT    NOT NULL DEFAULT (datetime('now')),
    records_total    INTEGER NOT NULL DEFAULT 0,
    records_new      INTEGER NOT NULL DEFAULT 0,
    records_updated  INTEGER NOT NULL DEFAULT 0,
    records_closed   INTEGER NOT NULL DEFAULT 0,
    records_reopened INTEGER NOT NULL DEFAULT 0,
    records_review   INTEGER NOT NULL DEFAULT 0,    -- open findings not re-detected (needs review)
    notes            TEXT
);

-- Which assets each scan reported findings for, and how many. Lets a comparison pick the
-- scans that actually covered an asset instead of the first and last scans of the estate.
CREATE TABLE IF NOT EXISTS scan_assets (
    scan_id   INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    asset_id  INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    findings  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (asset_id, scan_id)
) WITHOUT ROWID;

-- A finding: one vulnerability on one asset/port, with its contextual risk.
-- The c_* columns hold the points each risk component contributed, so the
-- score can always be explained ("why is this P1?").
CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id      INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    vuln_id       INTEGER NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    scan_id       INTEGER REFERENCES scans(id) ON DELETE SET NULL,
    port          INTEGER NOT NULL DEFAULT 0,       -- 0 = local / host-level
    protocol      TEXT,
    service       TEXT,
    source        TEXT,                             -- scanner that reported it
    evidence      TEXT,                             -- scanner output / detection proof
    status        TEXT    NOT NULL DEFAULT 'Open' CHECK (status IN ('Open', 'In Progress', 'Fixed', 'Retest', 'Closed')),
    cvss_score    REAL    NOT NULL DEFAULT 0,       -- copied from the vulnerability for fast sorting
    is_kev        INTEGER NOT NULL DEFAULT 0,
    risk_score    REAL    NOT NULL DEFAULT 0,
    risk_base     REAL    NOT NULL DEFAULT 0,       -- before guard-rail rules
    priority      TEXT    NOT NULL DEFAULT 'P4' CHECK (priority IN ('P1', 'P2', 'P3', 'P4')),
    c_severity    REAL    NOT NULL DEFAULT 0,
    c_business    REAL    NOT NULL DEFAULT 0,
    c_exposure    REAL    NOT NULL DEFAULT 0,
    c_exploit     REAL    NOT NULL DEFAULT 0,
    c_access      REAL    NOT NULL DEFAULT 0,
    c_controls    REAL    NOT NULL DEFAULT 0,       -- negative (risk reduction)
    rules         TEXT,                             -- guard-rails applied, e.g. 'R1'
    gaps          INTEGER NOT NULL DEFAULT 0,       -- number of evidence gaps
    assigned_to   TEXT,
    due_date      TEXT,
    first_seen    TEXT    NOT NULL DEFAULT (datetime('now')),
    last_seen     TEXT    NOT NULL DEFAULT (datetime('now')),
    fixed_at      TEXT,
    closed_at     TEXT,
    reopen_count  INTEGER NOT NULL DEFAULT 0,
    updated_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    review_flag   TEXT,                             -- 'Not re-detected': open finding missing from a rescan
    review_scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,   -- the rescan that raised the flag
    review_since  TEXT,
    UNIQUE (asset_id, vuln_id, port)                -- de-duplication
);
DROP INDEX IF EXISTS idx_f_status_risk;          -- was DESC: unusable for 'risk DESC, id DESC'
CREATE INDEX IF NOT EXISTS idx_f_status_score ON findings(status, risk_score);
-- ascending indexes serve both sort directions (read backwards for DESC, id tie-break included)
DROP INDEX IF EXISTS idx_f_risk;
CREATE INDEX IF NOT EXISTS idx_f_risk_score  ON findings(risk_score);
CREATE INDEX IF NOT EXISTS idx_f_prio_status ON findings(priority, status);
CREATE INDEX IF NOT EXISTS idx_f_vuln        ON findings(vuln_id, status);
CREATE INDEX IF NOT EXISTS idx_f_asset       ON findings(asset_id, status);
CREATE INDEX IF NOT EXISTS idx_f_closed      ON findings(closed_at);
-- sortable columns of the findings list (500,000 rows): each sort, in either direction, reads an index
CREATE INDEX IF NOT EXISTS idx_f_cvss        ON findings(cvss_score);
CREATE INDEX IF NOT EXISTS idx_f_due         ON findings(due_date);
CREATE INDEX IF NOT EXISTS idx_f_first_seen  ON findings(first_seen);
CREATE INDEX IF NOT EXISTS idx_f_status      ON findings(status, due_date);
CREATE INDEX IF NOT EXISTS idx_f_status_closed ON findings(status, closed_at);
CREATE INDEX IF NOT EXISTS idx_f_status_seen ON findings(status, first_seen);
CREATE INDEX IF NOT EXISTS idx_f_priority    ON findings(priority);
CREATE INDEX IF NOT EXISTS idx_f_unassigned  ON findings(status) WHERE assigned_to IS NULL;

-- Full audit trail of the remediation workflow.
CREATE TABLE IF NOT EXISTS remediation_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id  INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    from_status TEXT,
    to_status   TEXT    NOT NULL,
    changed_by  TEXT    NOT NULL,
    note        TEXT,
    changed_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_history_finding ON remediation_history(finding_id);

-- Verification results: did the fix actually work? (before/after evidence)
CREATE TABLE IF NOT EXISTS reassessments (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id    INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    scan_id       INTEGER REFERENCES scans(id) ON DELETE SET NULL,
    method        TEXT    NOT NULL CHECK (method IN ('Manual', 'Rescan')),
    result        TEXT    NOT NULL CHECK (result IN ('Verified Fixed', 'Still Vulnerable')),
    score_before  REAL    NOT NULL,
    score_after   REAL    NOT NULL,
    evidence      TEXT,
    performed_by  TEXT    NOT NULL,
    performed_at  TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_reassess_finding ON reassessments(finding_id);
CREATE INDEX IF NOT EXISTS idx_reassess_date    ON reassessments(performed_at DESC);
CREATE INDEX IF NOT EXISTS idx_reassess_result  ON reassessments(result, performed_at);

-- Key/value settings (risk-model budgets, priority bands, SLA days, sync times).
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Cached dashboard/report results. Invalidated whenever data changes
-- (settings.data_version is incremented), so 500,000 rows are not
-- re-aggregated on every page view.
CREATE TABLE IF NOT EXISTS analytics_cache (
    key        TEXT PRIMARY KEY,
    version    INTEGER NOT NULL,
    payload    TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
);

-- Security audit log (logins, imports, status changes, settings changes).
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT,
    action     TEXT NOT NULL,
    details    TEXT,
    ip_address TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- One-time recovery codes for two-factor sign-in (stored as salted hashes).
CREATE TABLE IF NOT EXISTS recovery_codes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT    NOT NULL,
    used_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_codes(user_id);

-- Analyst comments on a finding.
CREATE TABLE IF NOT EXISTS finding_comments (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    username   TEXT    NOT NULL,
    body       TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_comments_finding ON finding_comments(finding_id, id);

-- Named filter sets a user saved on a list page (the query string is stored).
CREATE TABLE IF NOT EXISTS saved_filters (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT    NOT NULL,
    page       TEXT    NOT NULL CHECK (page IN ('findings', 'assets', 'vulnerabilities')),
    name       TEXT    NOT NULL,
    query      TEXT    NOT NULL,
    created_at TEXT    NOT NULL DEFAULT (datetime('now')),
    UNIQUE (username, page, name)
);

-- Risk acceptance / exception workflow: requested by an analyst, approved by an
-- administrator other than the requester, in force until expires_on, then the
-- finding returns to the remediation queue automatically.
CREATE TABLE IF NOT EXISTS risk_exceptions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id    INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    reason        TEXT    NOT NULL,
    compensating  TEXT,
    requested_by  TEXT    NOT NULL,
    requested_at  TEXT    NOT NULL,
    approver      TEXT,
    expires_on    TEXT    NOT NULL,
    status        TEXT    NOT NULL DEFAULT 'Pending'
                  CHECK (status IN ('Pending', 'Approved', 'Rejected', 'Expired', 'Revoked')),
    decided_by    TEXT,
    decided_at    TEXT,
    decision_note TEXT
);
CREATE INDEX IF NOT EXISTS idx_exc_finding ON risk_exceptions(finding_id, id);
CREATE INDEX IF NOT EXISTS idx_exc_status  ON risk_exceptions(status, expires_on);

-- Bell notifications. Events (assignment, finished refresh) are written when they happen; SLA and
-- risk-acceptance reminders are derived from the data when the bell is opened. dedupe_key keeps
-- one notification per event (e.g. one per finding and due date).
CREATE TABLE IF NOT EXISTS notifications (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT    NOT NULL,
    kind        TEXT    NOT NULL,
    title       TEXT    NOT NULL,
    body        TEXT,
    link        TEXT,
    dedupe_key  TEXT,
    created_at  TEXT    NOT NULL,
    read_at     TEXT,
    UNIQUE (username, dedupe_key)
);
CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(username, read_at, id);
