"""
core/search.py - Field search syntax shared by every search box.

    priority:P1 status:open apache          fields AND free text
    criticality:high   criticality:3-4      words shown in the UI, or their numbers
    exposure:internet  env:prod              partial, case-insensitive words
    risk:>80  cvss:>=9  epss:>0.5  risk:60..75  due:<2026-12-31  first_seen:2026-11
    assigned:no  overdue:yes  accepted:yes   yes / no flags
    owner:"Finance & Accounting"             quotes for values with spaces

Each page searches its own fields (SCOPES): every column shown in that page's table has a
field. The top search bar runs the query against every scope and groups the results.

A term that cannot be used is never applied silently and never widens the result. It is
reported back with the reason and the values the field accepts, for example
"criticality accepts low, medium, high, critical or 1-4", and the rest of the search runs.
Values are always bound as SQL parameters; column names come only from the tables below.

Every builder returns (sql, params) for the scope's main table:
    findings -> alias f      assets / vulnerabilities / scans -> the bare table
"""
from __future__ import annotations

import difflib
import re
import shlex
from dataclasses import dataclass, field
from datetime import date, timedelta

from . import reference as ref
from .database import today as db_today
from .workflow import ACTIVE_STATUSES, STATUSES

TOKEN_RE = re.compile(r'^([a-z_][a-z0-9_]*):(.*)$', re.I)
REF_RE = re.compile(r"^(CVE-\d{4}-\d+|VSA-\d{4}-\d+|SCN-\d+)$", re.I)
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){0,3}\.?$")
NUM = r"\d+(?:\.\d+)?%?"
CMP_RE = re.compile(rf"^(>=|<=|>|<|=)?\s*({NUM})$")
RANGE_RE = re.compile(rf"^({NUM})\s*(?:\.\.|-|–)\s*({NUM})$")
DATE = r"\d{4}(?:-\d{1,2}(?:-\d{1,2})?)?|today"
DATE_CMP_RE = re.compile(rf"^(>=|<=|>|<|=)?\s*({DATE})$", re.I)
DATE_RANGE_RE = re.compile(rf"^({DATE})\s*\.\.\s*({DATE})$", re.I)
YES = {"1", "yes", "y", "true", "on"}
NO = {"0", "no", "n", "false", "off", "none"}
SEVERITY = {"critical": (9, 10.1), "high": (7, 9), "medium": (4, 7), "low": (0.01, 4), "info": (-1, 0.01)}
STATUS_WORDS = {"open": ["Open"], "inprogress": ["In Progress"], "progress": ["In Progress"], "fixed": ["Fixed"],
                "retest": ["Retest"], "closed": ["Closed"], "active": list(ACTIVE_STATUSES),
                "verify": ["Fixed", "Retest"], "review": None}
OVERDUE = ("f.status IN ('Open', 'In Progress', 'Fixed', 'Retest') AND f.due_date < vs_today() "
           "AND f.exception_id IS NULL")


class SearchError(ValueError):
    """A field value that cannot be understood; the message says what the field accepts."""


@dataclass
class Query:
    terms: list = field(default_factory=list)      # [(field, value)] recognised on this page
    text: str = ""                                 # free text, fields removed
    ignored: list = field(default_factory=list)    # "field:value" that exists, but not on this page
    errors: list = field(default_factory=list)     # why a term was ignored (bad value, unknown field)
    applied: list = field(default_factory=list)    # terms actually used (filled by conditions())

    @property
    def has_fields(self) -> bool:
        return bool(self.terms)


@dataclass
class Field:
    build: object             # value -> (sql, params); raises SearchError
    example: str              # inserted by the help menu: name:example
    help: str                 # what it matches / accepted values


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(s).lower())


# ---- value parsers -----------------------------------------------------------------------------
def _like(v):
    return f"%{v}%"


def _num(token: str, pct: bool):
    if token.endswith("%"):
        return float(token[:-1]) / 100 if pct else float(token[:-1])
    return float(token)


def _numeric(name, col, lo, hi, *, integer=False, pct=False, eg=None):
    """Number field: 9.8, >80, >=9, <0.1, 60..75 (also 60-75); EPSS also takes 50%."""
    cmp_eg, range_eg = eg or (f">{hi * .8:g}", f"{lo + (hi - lo) * .6:g}..{lo + (hi - lo) * .75:g}")
    msg = (f"{name} accepts a number from {lo:g} to {hi:g}" + (" (or a percentage)" if pct else "")
           + f", a comparison such as {cmp_eg} or a range such as {range_eg}")

    def build(v):
        v = v.replace(" ", "")
        m = RANGE_RE.match(v)
        try:
            if m:
                a, b = sorted((_num(m.group(1), pct), _num(m.group(2), pct)))
                if a < lo or b > hi:
                    raise SearchError(msg)
                return f"{col} BETWEEN ? AND ?", [a, b]
            m = CMP_RE.match(v)
            if m:
                op, x = m.group(1) or "=", _num(m.group(2), pct)
                if not lo <= x <= hi or (integer and op == "=" and x != int(x)):
                    raise SearchError(msg)
                return f"{col} {op} ?", [int(x) if integer else x]
        except ValueError:
            pass
        raise SearchError(msg)
    return build


def _choice(name, col, values, aliases=None, partial=True):
    """One of a fixed list of words, case-insensitive; a partial word matches every value
    containing it (exposure:internet, env:prod)."""
    aliases = {_norm(k): v for k, v in (aliases or {}).items()}
    listed = ", ".join(str(x).lower() for x in values)

    def resolve(v):
        key = _norm(v)
        if not key:
            return []
        if key in aliases:
            hit = aliases[key]
            return hit if isinstance(hit, list) else [hit]
        exact = [x for x in values if _norm(x) == key]
        if exact:
            return exact
        if partial:
            starts = [x for x in values if _norm(x).startswith(key)]
            return starts or [x for x in values if key in _norm(x)]
        return []

    def build(v):
        hits = []
        for part in v.split(","):                       # env:production,staging
            got = resolve(part)
            if not got:
                raise SearchError(f"{name} accepts {listed}")
            hits += [h for h in got if h not in hits]
        return f"{col} IN ({','.join('?' * len(hits))})", hits
    build.resolve = resolve
    return build


def _ordinal(name, col, labels: dict):
    """A ranked scale shown as words (criticality: low..critical = 1..4): words, numbers,
    comparisons (>=high, >2) and ranges (high..critical, 3-4)."""
    words = {_norm(w): n for n, w in labels.items()}
    lo, hi = min(labels), max(labels)
    msg = f"{name} accepts {', '.join(w.lower() for w in labels.values())} or {lo}–{hi}"

    def level(tok):
        tok = _norm(tok)
        if tok.isdigit() and lo <= int(tok) <= hi:
            return int(tok)
        if tok in words:
            return words[tok]
        starts = [n for w, n in words.items() if w.startswith(tok)] if tok else []
        if len(starts) == 1:
            return starts[0]
        raise SearchError(msg)

    def build(v):
        v = v.replace(" ", "")
        m = re.match(r"^([a-z0-9]+)(?:\.\.|-|–)([a-z0-9]+)$", v, re.I)
        if m:
            a, b = sorted((level(m.group(1)), level(m.group(2))))
            return f"{col} BETWEEN ? AND ?", [a, b]
        m = re.match(r"^(>=|<=|>|<|=)?([a-z0-9]+)$", v, re.I)
        if not m:
            raise SearchError(msg)
        return f"{col} {m.group(1) or '='} ?", [level(m.group(2))]
    return build


def _day(tok: str, today: date | None = None) -> tuple[date, date]:
    """'2026-12-31' / '2026-12' / '2026' / 'today' -> [start, end) of that period."""
    if tok.lower() == "today":
        d = today or date.fromisoformat(db_today())
        return d, d + timedelta(days=1)
    parts = [int(p) for p in tok.split("-")]
    if len(parts) == 1:
        return date(parts[0], 1, 1), date(parts[0] + 1, 1, 1)
    if len(parts) == 2:
        y, mo = parts
        start = date(y, mo, 1)
        return start, date(y + (mo == 12), mo % 12 + 1, 1)
    start = date(*parts)
    return start, start + timedelta(days=1)


def _date(name, col):
    """Date field: 2026-12-31, 2026-12, 2026, today, <2026-12-31, >=2026-01, 2026-01-01..2026-03-31."""
    msg = (f"{name} accepts a date (2026-12-31, 2026-12, 2026 or today), a comparison such as "
           f"<2026-12-31 or a range such as 2026-01-01..2026-03-31")

    def build(v):
        v = v.replace(" ", "")
        try:
            m = DATE_RANGE_RE.match(v)
            if m:
                a, b = sorted((_day(m.group(1)), _day(m.group(2))))
                return f"{col} >= ? AND {col} < ?", [a[0].isoformat(), b[1].isoformat()]
            m = DATE_CMP_RE.match(v)
            if m:
                op = m.group(1) or "="
                start, end = _day(m.group(2))
                s, e = start.isoformat(), end.isoformat()
                return {"=": (f"{col} >= ? AND {col} < ?", [s, e]), ">": (f"{col} >= ?", [e]),
                        ">=": (f"{col} >= ?", [s]), "<": (f"{col} < ?", [s]),
                        "<=": (f"{col} < ?", [e])}[op]
        except ValueError:                              # e.g. 2026-13-40
            pass
        raise SearchError(msg)
    return build


def _flag(name, yes_sql, no_sql):
    def build(v):
        k = v.strip().lower()
        if k in YES:
            return yes_sql, []
        if k in NO:
            return no_sql, []
        raise SearchError(f"{name} accepts yes or no")
    return build


def _text(*cols):
    return lambda v: ("(" + " OR ".join(f"{c} LIKE ?" for c in cols) + ")", [_like(v)] * len(cols))


def _id(name, col, prefix=""):
    def build(v):
        m = re.match(rf"^#?(?:{prefix}-?)?0*(\d+)$", v, re.I) if prefix else re.match(r"^#?0*(\d+)$", v)
        if not m:
            raise SearchError(f"{name} accepts a number" + (f" or {prefix}-…" if prefix else ""))
        return f"{col} = ?", [int(m.group(1))]
    return build


def _ip(v):
    if not IP_RE.match(v):
        raise SearchError("ip accepts an address such as 192.168.56.101 or a prefix such as 10.20.")
    full = v.count(".") == 3 and not v.endswith(".")
    return ("ip_address = ?", [v]) if full else ("ip_address LIKE ?", [v + "%"])


def _asset_match(v):
    """asset:AST-10001 (tag), asset:42 (id) or asset:web (hostname)."""
    if re.match(r"^AST-\d+$", v, re.I):
        return "asset_tag = ?", [v.upper()]
    if v.isdigit():
        return "id = ?", [int(v)]
    return "(hostname LIKE ? OR asset_tag LIKE ?)", [_like(v)] * 2


def _vuln_ref(v):
    if REF_RE.match(v):
        return "vuln_ref = ?", [v.upper()]
    return "vuln_ref LIKE ?", [v.upper() + "%"]


def _cve(v):
    if not v.upper().startswith("CVE-"):
        v = "CVE-" + v
    if re.match(r"^CVE-\d{4}-\d+$", v, re.I):
        return "cve_id = ?", [v.upper()]
    return "cve_id LIKE ?", [v.upper() + "%"]


def _cwe(v):
    v = v.upper()
    if not re.match(r"^(CWE-)?\d+$", v):
        raise SearchError("cwe accepts a weakness number such as CWE-79 or 79")
    return "cwe = ?", [v if v.startswith("CWE-") else f"CWE-{v}"]


def _priority(col):
    words = {"p1": "P1", "p2": "P2", "p3": "P3", "p4": "P4", "1": "P1", "2": "P2", "3": "P3", "4": "P4"}
    words.update({lab.lower(): p for p, lab in ref.PRIORITY_LABELS.items()})
    msg = "priority accepts p1, p2, p3, p4 (or critical, high, medium, low), e.g. priority:p1,p2"

    def build(v):
        out = []
        for part in v.lower().replace(" ", "").split(","):
            if part not in words:
                raise SearchError(msg)
            out.append(words[part])
        return f"{col} IN ({','.join('?' * len(out))})", out
    return build


def _statuses(v):
    out = []
    for part in v.split(","):
        key = _norm(part)
        if key in STATUS_WORDS:
            if STATUS_WORDS[key] is None:
                return None
            out += STATUS_WORDS[key]
            continue
        hit = [s for s in STATUSES if _norm(s) == key or _norm(s).startswith(key)] if key else []
        if not hit:
            raise SearchError("status accepts open, in-progress, fixed, retest, closed, active or review")
        out += hit
    return list(dict.fromkeys(out))


def _status(v):
    st = _statuses(v)
    if st is None:
        return "f.review_flag IS NOT NULL", []
    return f"f.status IN ({','.join('?' * len(st))})", st


def _severity(col):
    def build(v):
        out = []
        for part in v.lower().split(","):
            hit = [k for k in SEVERITY if k.startswith(part.strip())] if part.strip() else []
            if len(hit) != 1:
                raise SearchError("severity accepts critical, high, medium, low or info")
            out.append(hit[0])
        cond = " OR ".join(f"({col} >= ? AND {col} < ?)" for _ in out)
        return f"({cond})", [x for k in out for x in SEVERITY[k]]
    return build


def _team(v):
    if _norm(v) in {_norm(x) for x in ("none", "unassigned", "no")}:
        return "f.assigned_to IS NULL", []
    return "f.assigned_to LIKE ?", [_like(v)]


def _person(v):
    if _norm(v) in {_norm(x) for x in ("none", "nobody", "unassigned", "no")}:
        return "f.assignee IS NULL", []
    return "f.assignee = ?", [v.strip().lower()]      # usernames are exact; uses idx_f_assignee


# ---- shared field definitions -----------------------------------------------------------------
ENVIRONMENT = _choice("environment", "environment", list(ref.ENVIRONMENTS),
                      {"prod": "Production", "dr": "Disaster Recovery", "corp": "Corporate / End-User",
                       "user": "Corporate / End-User", "stage": "Staging / Pre-Production",
                       "staging": "Staging / Pre-Production", "preprod": "Staging / Pre-Production",
                       "test": "Testing / QA", "qa": "Testing / QA", "dev": "Development",
                       "lab": "Lab / Sandbox", "sandbox": "Lab / Sandbox"})
PRIVILEGE = _choice("privilege", "privilege_level", list(ref.PRIVILEGE_LEVELS),
                    {"admin": "Administrator", "high": "Administrator"})
SENSITIVITY = _choice("sensitivity", "data_sensitivity", list(ref.DATA_SENSITIVITY))
EXPOSURE = _choice("exposure", "exposure", list(ref.EXPOSURE_LEVELS),
                   {"internet": "Internet-facing", "public": "Internet-facing", "external": "Internet-facing",
                    "exposed": list(ref.EXPOSED)})
OWNER_ROLE = _choice("owner_role", "owner_role", list(ref.OWNER_ROLES),
                     {"ceo": "Chief Executive Officer (CEO)", "admin": "System Administrator",
                      "sysadmin": "System Administrator", "dba": "Database Administrator",
                      "soc": "Security Analyst (SOC)", "developer": "Software Developer",
                      "service": "Shared / Service Account", "teller": "Branch Teller",
                      "contractor": "Contractor / Third Party", "vendor": "Contractor / Third Party"})
CRITICALITY = _ordinal("criticality", "criticality", ref.CRITICALITY_LABELS)
CONTROL = {k: _choice(k, f"ctl_{c}", ref.CONTROL_STATES, {"no": "None", "yes": "Verified"}, partial=True)
           for k, c in (("edr", "edr"), ("waf", "waf"), ("segmentation", "segmentation"))}
MATURITY = _choice("exploitation", "exploit_maturity", list(ref.EXPLOIT_MATURITY),
                   {"kev": "Active (KEV)", "active": "Active (KEV)", "poc": "Proof-of-Concept",
                    "known": ["Active (KEV)", "High", "Functional", "Proof-of-Concept"]})

# (bare column builder, example, help) on the assets table, reused by findings via a subquery
ASSET_DEFS = {
    "asset": (_asset_match, "AST-00010", "asset tag, id or hostname"),
    "host": (_text("hostname"), "web-01", "hostname contains"),
    "ip": (_ip, "10.20.", "IP address or prefix"),
    "owner": (_text("owner_role", "owner_name", "business_function"), "finance",
              "owner role, owner name or business function"),
    "owner_role": (OWNER_ROLE, "admin", "who uses the device, e.g. ceo, intern, admin, contractor"),
    "function": (_text("business_function"), "payments", "business function contains"),
    "environment": (ENVIRONMENT, "prod", "production, staging, testing, development, lab… (partial words)"),
    "criticality": (CRITICALITY, "high..critical", "low, medium, high, critical or 1–4; >=high, 3-4"),
    "sensitivity": (SENSITIVITY, "restricted", "data: public, internal, confidential, restricted"),
    "privilege": (PRIVILEGE, "admin", "standard, elevated, administrator"),
    "exposure": (EXPOSURE, "internet", "internet-facing, dmz, internal, isolated (or exposed)"),
    "type": (_text("asset_type", "device_class"), "server", "asset type or device class contains"),
    "os": (_text("operating_system"), "windows", "operating system contains"),
    "site": (_text("site"), "hq", "site contains"),
}


def _on_assets(build):
    def wrapped(v):
        sql, params = build(v)
        return f"f.asset_id IN (SELECT id FROM assets WHERE {sql})", params
    return wrapped


def _on_vulns(build):
    def wrapped(v):
        sql, params = build(v)
        return f"f.vuln_id IN (SELECT id FROM vulnerabilities WHERE {sql})", params
    return wrapped


VULN_DEFS = {
    "cve": (_cve, "CVE-2021-44228", "CVE identifier or prefix"),
    "ref": (_vuln_ref, "VSA-2025-00012", "any reference: CVE-, VSA-, SCN-"),
    "title": (_text("title"), "remote", "vulnerability title contains"),
    "cwe": (_cwe, "CWE-79", "weakness class"),
    "vendor": (_text("vendor"), "microsoft", "vendor contains"),
    "product": (_text("product", "technology"), "openssh", "product or technology contains"),
    "epss": (_numeric("epss", "epss", 0, 1, pct=True, eg=(">0.5", "0.1..0.5")), ">0.5", "exploitation probability 0–1 (or 50%)"),
    "published": (_date("published", "published"), ">=2024-01", "publication date"),
    "exploitation": (MATURITY, "kev", "active (kev), high, functional, proof-of-concept, unproven, unknown"),
    "category": (_text("category"), "injection", "weakness category contains"),
}

FINDINGS = {
    "id": Field(_id("id", "f.id", "VLN"), "93", "finding number (VLN-…)"),
    **{n: Field(_on_assets(b), e, h) for n, (b, e, h) in ASSET_DEFS.items()},
    **{n: Field(_on_vulns(b), e, h) for n, (b, e, h) in VULN_DEFS.items()},
    "priority": Field(_priority("f.priority"), "p1", "p1–p4 (critical, high, medium, low); p1,p2"),
    "status": Field(_status, "open", "open, in-progress, fixed, retest, closed, active, review"),
    "severity": Field(_severity("f.cvss_score"), "critical", "CVSS band: critical, high, medium, low, info"),
    "cvss": Field(_numeric("cvss", "f.cvss_score", 0, 10, eg=(">=9", "7..8.9")), ">=9", "CVSS base score 0–10"),
    "risk": Field(_numeric("risk", "f.risk_score", 0, 100), ">80", "contextual risk score 0–100"),
    "kev": Field(_flag("kev", "f.is_kev = 1", "f.is_kev = 0"), "yes", "in the CISA KEV catalogue (yes / no)"),
    "port": Field(_numeric("port", "f.port", 0, 65535, integer=True, eg=(">1024", "8000..8999")), "443", "port number or range"),
    "team": Field(_team, "network", "assigned team contains (or none)"),
    "person": Field(_person, "analyst", "person responsible: exact username, or none"),
    "assigned": Field(_flag("assigned", "f.assigned_to IS NOT NULL", "f.assigned_to IS NULL"), "no",
                      "has a remediation team (yes / no)"),
    "due": Field(_date("due", "f.due_date"), "<2026-12-31", "SLA due date"),
    "first_seen": Field(_date("first_seen", "f.first_seen"), "2026-11", "first detected"),
    "closed": Field(_date("closed", "f.closed_at"), ">=2026-06", "verified closed on"),
    "overdue": Field(_flag("overdue", OVERDUE, f"NOT ({OVERDUE})"), "yes", "past its SLA due date (yes / no)"),
    "accepted": Field(_flag("accepted", "f.exception_id IS NOT NULL", "f.exception_id IS NULL"), "yes",
                      "risk accepted (yes / no)"),
    "review": Field(_flag("review", "f.review_flag IS NOT NULL", "f.review_flag IS NULL"), "yes",
                    "not re-detected by a rescan (yes / no)"),
    "gaps": Field(_flag("gaps", "f.gaps > 0", "f.gaps = 0"), "yes", "has evidence gaps (yes / no)"),
}

ASSETS = {
    "id": Field(_id("id", "id", "AST"), "10", "asset id"),
    **{n: Field(b, e, h) for n, (b, e, h) in ASSET_DEFS.items()},
    **{k: Field(b, "verified", f"{k.upper() if k != 'segmentation' else 'segmentation'} control: none, claimed, verified")
       for k, b in CONTROL.items()},
    "findings": Field(_numeric("findings", "open_findings", 0, 10000, integer=True, eg=(">10", "1..5")), ">10", "active findings"),
    "p1": Field(_numeric("p1", "p1_findings", 0, 10000, integer=True, eg=(">0", "1..5")), ">0", "active P1 findings"),
    "risk": Field(_numeric("risk", "max_risk", 0, 100), ">=75", "highest risk of its findings 0–100"),
    "total": Field(_numeric("total", "risk_total", 0, 1000000, eg=(">10", "1..5")), ">500", "total risk of its findings"),
    "last_scanned": Field(_date("last_scanned", "last_scanned"), "<2026-11-01", "last scanned"),
}

VULNS = {
    "id": Field(_id("id", "id"), "1", "vulnerability id"),
    **{n: Field(b, e, h) for n, (b, e, h) in VULN_DEFS.items()},
    "severity": Field(_severity("cvss_score"), "critical", "CVSS band: critical, high, medium, low, info"),
    "cvss": Field(_numeric("cvss", "cvss_score", 0, 10, eg=(">=9", "7..8.9")), ">=9", "CVSS base score 0–10"),
    "kev": Field(_flag("kev", "in_kev = 1", "in_kev = 0"), "yes", "in the CISA KEV catalogue (yes / no)"),
    "ransomware": Field(_choice("ransomware", "kev_ransomware", ["Known", "Unknown"]), "known",
                        "KEV: used in ransomware campaigns (known / unknown)"),
    "source": Field(_choice("source", "source", ref.VULN_SOURCES + ["Scanner"],
                            {"cve": "NVD", "noncve": "Non-CVE", "vsa": "Non-CVE"}), "nvd", "nvd, non-cve, scanner"),
    "findings": Field(_numeric("findings", "open_findings", 0, 100000, integer=True, eg=(">10", "1..5")), ">100", "active findings"),
    "assets": Field(_numeric("assets", "affected_assets", 0, 100000, integer=True, eg=(">10", "1..5")), ">50", "affected assets"),
    "port": Field(_numeric("port", "default_port", 0, 65535, integer=True, eg=(">1024", "8000..8999")), "443", "default port"),
}

SCANS = {
    "id": Field(_id("id", "id", "SCN"), "3", "scan id"),
    "name": Field(_text("name", "filename"), "baseline", "scan name or file name contains"),
    "type": Field(_choice("type", "scan_type", ["baseline", "scheduled", "import", "rescan", "discovery"]),
                  "rescan", "baseline, scheduled, import, rescan, discovery"),
    "source": Field(_text("source"), "openvas", "scanner or source contains"),
    "imported": Field(_date("imported", "imported_at"), ">=2026-12", "imported on"),
    "by": Field(_text("imported_by"), "analyst", "imported by"),
    "records": Field(_numeric("records", "records_total", 0, 10000000, integer=True, eg=(">10", "1..5")), ">1000", "records in the file"),
    "new": Field(_numeric("new", "records_new", 0, 10000000, integer=True, eg=(">10", "1..5")), ">0", "new findings"),
    "updated": Field(_numeric("updated", "records_updated", 0, 10000000, integer=True, eg=(">10", "1..5")), ">0", "updated findings"),
    "fixed": Field(_numeric("fixed", "records_closed", 0, 10000000, integer=True, eg=(">10", "1..5")), ">0", "verified fixed"),
    "reopened": Field(_numeric("reopened", "records_reopened", 0, 10000000, integer=True, eg=(">10", "1..5")), ">0", "reopened"),
    "review": Field(_numeric("review", "records_review", 0, 10000000, integer=True, eg=(">10", "1..5")), ">0", "flagged for review"),
}

SCOPES = {"findings": FINDINGS, "assets": ASSETS, "vulnerabilities": VULNS, "scans": SCANS}
ALIASES = {"tag": "asset", "hostname": "host", "vuln": "ref", "prio": "priority", "sev": "severity",
           "assignee": "team", "assigned_to": "team", "tech": "product", "env": "environment",
           "crit": "criticality", "role": "owner_role", "ownerrole": "owner_role", "data": "sensitivity",
           "data_sensitivity": "sensitivity", "priv": "privilege", "score": "risk", "first": "first_seen",
           "firstseen": "first_seen", "seen": "first_seen", "due_date": "due", "exception": "accepted",
           "exploit": "exploitation", "maturity": "exploitation", "class": "type", "verified": "fixed",
           "operating_system": "os", "date": "published", "segment": "segmentation"}
ALL_FIELDS = set().union(*SCOPES.values())
NAME_ORDER = list(dict.fromkeys(n for scope in SCOPES.values() for n in scope))


def parse(q: str, fields=None) -> Query:
    """Split a search string into field terms and free text. `fields` limits the known fields."""
    out = Query()
    try:
        tokens = shlex.split(q or "")
    except ValueError:                             # unbalanced quote: fall back to whitespace
        tokens = (q or "").split()
    text = []
    for tok in tokens:
        m = TOKEN_RE.match(tok)
        raw = m.group(1).lower() if m else None
        name = ALIASES.get(raw, raw)
        value = m.group(2).strip() if m else ""
        if m and name in ALL_FIELDS and value:
            if fields is None or name in fields:
                out.terms.append((name, value))
            else:
                out.ignored.append(f"{m.group(1)}:{value}")
        elif m and value and name not in ALL_FIELDS and not value.startswith("//"):
            close = difflib.get_close_matches(name, list(fields or ALL_FIELDS) + list(ALIASES), n=1, cutoff=0.75)
            if close:                              # a mistyped field name, e.g. criticalty:high
                out.errors.append(f"Ignored {tok} — “{raw}” is not a search field. Did you mean "
                                  f"{ALIASES.get(close[0], close[0])}:?")
            else:
                text.append(tok)
        else:
            text.append(tok)
    out.text = " ".join(text)
    return out


def help_rows(scope=None):
    """(name, example, description) for the help menu, every field of the page."""
    if scope:
        return [(n, f.example, f.help) for n, f in SCOPES[scope].items()]
    seen, rows = set(), []
    for fields in SCOPES.values():
        for n, f in fields.items():
            if n not in seen:
                seen.add(n)
                rows.append((n, f.example, f.help))
    return rows


def conditions(query: Query, scope: str):
    """SQL conditions for the field terms of `query` in `scope`. A term whose value cannot be
    understood is left out and explained in query.errors; the other terms still apply."""
    fields = SCOPES[scope]
    where, params = [], []
    parse_errors = [e for e in query.errors if "is not a search field" in e]
    query.errors, query.applied = parse_errors, []
    for name, value in query.terms:
        if name not in fields:
            continue
        try:
            sql, p = fields[name].build(value)
        except SearchError as exc:
            query.errors.append(f"Ignored {name}:{value} — {exc}.")
            continue
        query.applied.append((name, value))
        where.append(f"({sql})")
        params += p
    return where, params


def applies(query: Query, scope: str) -> bool:
    """True when every field term exists in this scope (used by the global search)."""
    return all(name in SCOPES[scope] for name, _ in query.terms)
