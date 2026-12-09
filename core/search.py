"""
core/search.py - Field search syntax shared by every search box.

    asset:AST-10001   id:5   cve:CVE-2011-2523   ip:192.168.56.101   priority:P1   status:open
    owner:finance     host:web   "quoted free text"   owner:"Finance & Accounting"

Terms combine with AND: `priority:P1 status:open apache` = P1, open, and "apache" anywhere.
Each page searches only its own fields (SCOPES); the top search bar runs the query against
every scope and groups the results by type. A field that a page does not know is reported
back (`ignored`) instead of being silently applied to something else. Values are always
bound as SQL parameters.

Every builder returns (sql, params) for the scope's main table:
    findings -> alias f      assets / vulnerabilities / scans -> the bare table
"""
from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

from .workflow import ACTIVE_STATUSES, STATUSES

TOKEN_RE = re.compile(r'^([a-z_]+):(.*)$', re.I)
REF_RE = re.compile(r"^(CVE-\d{4}-\d+|VSA-\d{4}-\d+|SCN-\d+)$", re.I)
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){0,3}\.?$")
STATUS_WORDS = {"open": ["Open"], "inprogress": ["In Progress"], "progress": ["In Progress"], "fixed": ["Fixed"],
                "retest": ["Retest"], "closed": ["Closed"], "active": list(ACTIVE_STATUSES),
                "verify": ["Fixed", "Retest"], "review": None}
SEVERITY = {"critical": (9, 10.1), "high": (7, 9), "medium": (4, 7), "low": (0.01, 4), "info": (-1, 0.01)}
YES = ("1", "yes", "true", "y")


class SearchError(ValueError):
    """A field value that cannot be understood (e.g. priority:P9)."""


@dataclass
class Query:
    terms: list = field(default_factory=list)      # [(field, value)]
    text: str = ""                                 # free text, fields removed
    ignored: list = field(default_factory=list)    # "field:value" not available in this scope
    errors: list = field(default_factory=list)

    @property
    def has_fields(self) -> bool:
        return bool(self.terms)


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
        name = m.group(1).lower() if m else None
        name = ALIASES.get(name, name)
        if m and name in ALL_FIELDS and m.group(2).strip():
            if fields is None or name in fields:
                out.terms.append((name, m.group(2).strip()))
            else:
                out.ignored.append(f"{m.group(1)}:{m.group(2)}")
        else:
            text.append(tok)
    out.text = " ".join(text)
    return out


# ---- value helpers ---------------------------------------------------------------------------
def _like(v):
    return f"%{v}%"


def _int(v, what="a number"):
    v = v.lstrip("#")
    m = re.match(r"^(?:VLN-?|AST-?|VSA-?)?0*(\d+)$", v, re.I)
    if not m:
        raise SearchError(f"“{v}” is not {what}.")
    return int(m.group(1))


def _priority(v):
    v = v.upper()
    if v not in ("P1", "P2", "P3", "P4"):
        raise SearchError(f"Priority must be P1, P2, P3 or P4 (not “{v}”).")
    return v


def _statuses(v):
    key = re.sub(r"[\s_-]", "", v.lower())
    if key in STATUS_WORDS:
        return STATUS_WORDS[key]
    for s in STATUSES:
        if s.lower().replace(" ", "") == key:
            return [s]
    raise SearchError(f"Unknown status “{v}”. Use open, in-progress, fixed, retest, closed, active or review.")


def _severity(v):
    if v.lower() not in SEVERITY:
        raise SearchError(f"Severity must be critical, high, medium, low or info (not “{v}”).")
    return v.capitalize()


def _ip(v):
    if not IP_RE.match(v):
        raise SearchError(f"“{v}” is not an IP address or prefix.")
    full = v.count(".") == 3 and not v.endswith(".")
    return ("ip_address = ?", [v]) if full else ("ip_address LIKE ?", [v + "%"])


def _yes(v):
    return 1 if v.lower() in YES else 0


# ---- per-scope builders ---------------------------------------------------------------------
def _asset_sub(cond, params):
    return f"f.asset_id IN (SELECT id FROM assets WHERE {cond})", params


def _vuln_sub(cond, params):
    return f"f.vuln_id IN (SELECT id FROM vulnerabilities WHERE {cond})", params


def _asset_match(v):
    """asset:AST-10001 (tag), asset:42 (id) or asset:web (hostname)."""
    if re.match(r"^AST-\d+$", v, re.I):
        return "asset_tag = ?", [v.upper()]
    if v.isdigit():
        return "id = ?", [int(v)]
    return "hostname LIKE ?", [_like(v)]


def _owner(v):
    return "(owner_role LIKE ? OR owner_name LIKE ? OR business_function LIKE ?)", [_like(v)] * 3


def _vuln_ref(v):
    if REF_RE.match(v):
        return "vuln_ref = ?", [v.upper()]
    return "vuln_ref LIKE ?", [v.upper() + "%"]


def _cve(v):
    if not v.upper().startswith("CVE-"):
        v = "CVE-" + v
    return ("cve_id = ?", [v.upper()]) if re.match(r"^CVE-\d{4}-\d+$", v, re.I) else ("cve_id LIKE ?", [v.upper() + "%"])


def _sev_range(col, v):
    lo, hi = SEVERITY[_severity(v).lower()]
    return f"{col} >= ? AND {col} < ?", [lo, hi]


FINDINGS = {
    "id": lambda v: ("f.id = ?", [_int(v, "a finding number")]),
    "asset": lambda v: _asset_sub(*_asset_match(v)),
    "host": lambda v: _asset_sub("hostname LIKE ?", [_like(v)]),
    "ip": lambda v: _asset_sub(*_ip(v)),
    "owner": lambda v: _asset_sub(*_owner(v)),
    "function": lambda v: _asset_sub("business_function LIKE ?", [_like(v)]),
    "exposure": lambda v: _asset_sub("exposure LIKE ?", [_like(v)]),
    "cve": lambda v: _vuln_sub(*_cve(v)),
    "ref": lambda v: _vuln_sub(*_vuln_ref(v)),
    "cwe": lambda v: _vuln_sub("cwe = ?", [v.upper() if v.upper().startswith("CWE-") else f"CWE-{v}"]),
    "product": lambda v: _vuln_sub("(product LIKE ? OR technology LIKE ?)", [_like(v)] * 2),
    "priority": lambda v: ("f.priority = ?", [_priority(v)]),
    "status": lambda v: (("f.review_flag IS NOT NULL", []) if _statuses(v) is None else
                         (f"f.status IN ({','.join('?' * len(_statuses(v)))})", _statuses(v))),
    "severity": lambda v: _sev_range("f.cvss_score", v),
    "kev": lambda v: ("f.is_kev = ?", [_yes(v)]),
    "port": lambda v: ("f.port = ?", [_int(v, "a port number")]),
    "team": lambda v: ("f.assigned_to LIKE ?", [_like(v)]),
}

ASSETS = {
    "id": lambda v: ("id = ?", [_int(v, "an asset id")]),
    "asset": _asset_match,
    "host": lambda v: ("hostname LIKE ?", [_like(v)]),
    "ip": _ip,
    "owner": _owner,
    "function": lambda v: ("business_function LIKE ?", [_like(v)]),
    "exposure": lambda v: ("exposure LIKE ?", [_like(v)]),
    "type": lambda v: ("(asset_type LIKE ? OR device_class LIKE ?)", [_like(v)] * 2),
    "os": lambda v: ("operating_system LIKE ?", [_like(v)]),
    "site": lambda v: ("site LIKE ?", [_like(v)]),
    "criticality": lambda v: ("criticality = ?", [_int(v, "a criticality from 1 to 4")]),
}

VULNS = {
    "id": lambda v: ("id = ?", [_int(v, "a vulnerability id")]),
    "cve": _cve,
    "ref": _vuln_ref,
    "cwe": lambda v: ("cwe = ?", [v.upper() if v.upper().startswith("CWE-") else f"CWE-{v}"]),
    "product": lambda v: ("(product LIKE ? OR technology LIKE ? OR vendor LIKE ?)", [_like(v)] * 3),
    "severity": lambda v: _sev_range("cvss_score", v),
    "kev": lambda v: ("in_kev = ?", [_yes(v)]),
    "source": lambda v: ("source LIKE ?", [_like(v)]),
    "port": lambda v: ("default_port = ?", [_int(v, "a port number")]),
}

SCANS = {
    "id": lambda v: ("id = ?", [_int(v, "a scan id")]),
    "source": lambda v: ("source LIKE ?", [_like(v)]),
    "type": lambda v: ("scan_type LIKE ?", [_like(v)]),
    "name": lambda v: ("(name LIKE ? OR filename LIKE ?)", [_like(v)] * 2),
}

SCOPES = {"findings": FINDINGS, "assets": ASSETS, "vulnerabilities": VULNS, "scans": SCANS}
ALIASES = {"tag": "asset", "hostname": "host", "vuln": "ref", "prio": "priority", "sev": "severity",
           "assignee": "team", "tech": "product"}
ALL_FIELDS = set().union(*SCOPES.values())

HELP = {
    "id": ("5", "record number (finding, asset, vulnerability or scan)"),
    "asset": ("AST-10001", "asset tag, id or hostname"),
    "host": ("web-01", "hostname contains"),
    "ip": ("192.168.56.101", "IP address, or a prefix such as 10.20."),
    "owner": ("finance", "owner role, owner name or business function"),
    "function": ("payments", "business function"),
    "exposure": ("internet", "Internet-facing, DMZ, Internal, Isolated"),
    "cve": ("CVE-2011-2523", "CVE identifier"),
    "ref": ("VSA-2025-00012", "any vulnerability reference (CVE-, VSA-, SCN-)"),
    "cwe": ("CWE-79", "weakness class"),
    "product": ("openssh", "product or technology"),
    "priority": ("P1", "P1, P2, P3 or P4"),
    "status": ("open", "open, in-progress, fixed, retest, closed, active, review"),
    "severity": ("critical", "CVSS band: critical, high, medium, low, info"),
    "kev": ("yes", "in the CISA KEV catalogue"),
    "port": ("8009", "port number"),
    "team": ("network", "assigned remediation team"),
    "type": ("server", "asset type or device class"),
    "os": ("windows", "operating system"),
    "site": ("london", "site"),
    "criticality": ("4", "business criticality 1-4"),
    "source": ("openvas", "source"),
    "name": ("baseline", "scan name or file name"),
}


def help_rows(scope=None):
    names = SCOPES[scope] if scope else sorted(ALL_FIELDS, key=list(HELP).index)
    return [(n, *HELP[n]) for n in HELP if n in names]


def conditions(query: Query, scope: str):
    """SQL conditions for the field terms of `query` in `scope`. Errors are added to query.errors
    and make the query match nothing, so a typo never widens the result."""
    builders = SCOPES[scope]
    where, params = [], []
    for name, value in query.terms:
        if name not in builders:
            continue
        try:
            sql, p = builders[name](value)
        except SearchError as exc:
            query.errors.append(str(exc))
            where.append("0")
            continue
        where.append(f"({sql})")
        params += p
    return where, params


def applies(query: Query, scope: str) -> bool:
    """True when every field term exists in this scope (used by the global search)."""
    return all(name in SCOPES[scope] for name, _ in query.terms)
