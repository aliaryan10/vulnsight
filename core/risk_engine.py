"""
core/risk_engine.py - Contextual Risk Model (risk-based prioritisation, FR3).

WHY
---
CVSS describes how severe a vulnerability is *in general*. It does not know
whether the affected device is the CEO's laptop or an intern's, an internet-
facing payment server or an isolated lab VM, whether attackers are exploiting
it right now, or whether a verified control already blocks it. This model adds
that context and produces a Risk Score (0-100) and a priority (P1-P4).

THE MODEL - a 100-point budget split over five components
---------------------------------------------------------

  Component            Points  Factor (0..1) and where it comes from
  -------------------  ------  ------------------------------------------------
  S  Technical sev.      40    CVSS base score / 10                 (NVD / vector)
  B  Business impact     20    max(criticality, data sensitivity) x environment
  E  Exposure            12    Internet-facing 1 | DMZ .67 | Internal .33 | Isolated .08
  X  Exploitation        18    KEV 1  else EPSS tier (CVE) / exploit maturity (synthetic)
  A  Access & target     10    max(privilege level, owner-role targeting value)
  C  Verified controls   -8    EDR 3 + WAF 4 (web ports) + segmentation 3, capped

      Risk = S + B + E + X + A - C            (then guard-rail rules, 0..100)

Using max() instead of adding criticality AND sensitivity (or privilege AND
role) avoids counting the same concern twice.

GUARD-RAIL RULES (shown to the user whenever they fire)
  R1  CISA KEV on an Internet-facing / DMZ asset   -> at least 90
  R2  CISA KEV on any other asset                  -> at least 75
  R3  Informational (CVSS 0)                       -> at most 15
  R4  Low severity (CVSS < 4) and not in KEV       -> at most 55

PRIORITY BANDS / SLA (editable on the Risk Model page)
  P1 >= 75 (7 days) | P2 >= 60 (30 days) | P3 >= 50 (60 days) | P4 (90 days)

EVIDENCE GAPS
Missing or unverified inputs (no EPSS, unknown exploit maturity, control
claimed but not verified, owner unknown...) are counted and listed so analysts
know which scores rest on assumptions.

PERFORMANCE
Asset factors are computed once per asset (10,000) and vulnerability factors
once per vulnerability (5,000), cached in their tables, and then combined for
each of the 500,000 findings. Rescoring everything takes a few seconds.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone

from . import reference as ref
from .cvss import severity as cvss_severity

# ---- Defaults (overridable in the settings table) ------------------------------
DEFAULT_BUDGET = {"severity": 40, "business": 20, "exposure": 12, "exploit": 18, "access": 10}
DEFAULT_CONTROLS_CAP = 8
DEFAULT_BANDS = {"P1": 75, "P2": 60, "P3": 50}
DEFAULT_SLA_DAYS = {"P1": 7, "P2": 30, "P3": 60, "P4": 90}
PRIORITY_LABELS = ref.PRIORITY_LABELS
CRITICALITY_LABELS = ref.CRITICALITY_LABELS

COMPONENTS = [  # key, label, short description (used by templates and the API)
    ("severity", "Technical severity", "CVSS base score"),
    ("business", "Business impact", "Criticality / data sensitivity x environment"),
    ("exposure", "Exposure", "Network reachability"),
    ("exploit", "Exploitation", "CISA KEV, EPSS or exploit maturity"),
    ("access", "Access & targeting", "Privilege level / owner role"),
    ("controls", "Verified controls", "EDR, WAF, segmentation (verified only)"),
]
RULE_TEXT = {
    "R1": "Actively exploited (CISA KEV) on an exposed asset: raised to at least 90",
    "R2": "Actively exploited (CISA KEV): raised to at least 75",
    "R3": "Informational finding (CVSS 0): capped at 15",
    "R4": "Low technical severity (CVSS below 4) and not exploited: capped at 55",
}


@dataclass
class Model:
    """The tunable parameters of the model."""
    budget: dict = field(default_factory=lambda: dict(DEFAULT_BUDGET))
    controls_cap: float = DEFAULT_CONTROLS_CAP
    bands: dict = field(default_factory=lambda: dict(DEFAULT_BANDS))
    sla: dict = field(default_factory=lambda: dict(DEFAULT_SLA_DAYS))

    def normalised_budget(self) -> dict:
        """Budgets are rescaled so the five positive components always total 100."""
        b = {k: max(0.0, float(self.budget.get(k, v))) for k, v in DEFAULT_BUDGET.items()}
        total = sum(b.values()) or 1.0
        return {k: 100.0 * v / total for k, v in b.items()}


# ---- Factor objects -------------------------------------------------------------
@dataclass
class AssetFactors:
    business: float
    exposure: float
    access: float
    ded_base: float      # verified EDR + segmentation points
    ded_web: float       # verified WAF points (web ports only)
    exposed: bool
    gaps: list = field(default_factory=list)


@dataclass
class VulnFactors:
    severity: float
    exploit: float
    exploit_basis: str
    cvss: float
    kev: bool
    gaps: list = field(default_factory=list)


@dataclass
class RiskResult:
    score: float
    priority: str
    base: float
    components: dict
    rules: list
    gaps: list

    def as_dict(self) -> dict:
        return asdict(self)


# ---- Step 1: asset factors (business context, mentor feedback) ------------------
def asset_factors(a: dict) -> AssetFactors:
    gaps = []
    crit = ref.CRITICALITY_FACTOR.get(int(a.get("criticality") or 2), 0.5)
    sens = ref.DATA_SENSITIVITY.get(a.get("data_sensitivity"), 0.4)
    env = ref.ENVIRONMENTS.get(a.get("environment"), 1.0)
    business = max(crit, sens) * env

    exposure_name = a.get("exposure") or "Internal"
    exposure = ref.EXPOSURE_LEVELS.get(exposure_name, ref.EXPOSURE_LEVELS["Internal"])

    priv = ref.PRIVILEGE_LEVELS.get(a.get("privilege_level"), 0.2)
    role = ref.OWNER_ROLES.get(a.get("owner_role"))
    if role is None:
        gaps.append("Owner role unknown: targeting value assumed 0.5")
        role = 0.5
    access = max(priv, role)

    device_class = a.get("device_class") or ref.ASSET_TYPES.get(a.get("asset_type"), "Server")
    ded_base = ded_web = 0.0
    edr_pts, waf_pts, seg_pts = (ref.CONTROLS[k][1] for k in ("edr", "waf", "segmentation"))
    if device_class in ("Endpoint", "Mobile", "Server", "Cloud"):
        if a.get("ctl_edr") == "Verified":
            ded_base += edr_pts
        elif a.get("ctl_edr") == "Claimed":
            gaps.append("EDR claimed but not verified: no reduction applied")
    if exposure_name in ref.EXPOSED:
        if a.get("ctl_waf") == "Verified":
            ded_web = waf_pts
        elif a.get("ctl_waf") == "Claimed":
            gaps.append("WAF claimed but not verified: no reduction applied")
    else:
        if a.get("ctl_segmentation") == "Verified":
            ded_base += seg_pts
        elif a.get("ctl_segmentation") == "Claimed":
            gaps.append("Segmentation claimed but not verified: no reduction applied")
    return AssetFactors(round(business, 4), exposure, round(access, 4), ded_base, ded_web,
                        exposure_name in ref.EXPOSED, gaps)


# ---- Step 2: vulnerability factors (technical + threat intelligence) ------------
def exploit_factor(v: dict) -> tuple[float, str, list]:
    """Return (factor, explanation, gaps) for the exploitation component."""
    if v.get("in_kev"):
        return 1.0, "Listed in CISA KEV (exploited in the wild)", []
    if v.get("source") == "NVD" or v.get("cve_id"):
        epss = v.get("epss")
        if epss is not None:
            for threshold, factor, label in ref.EPSS_TIERS:
                if float(epss) >= threshold:
                    return factor, f"{label} (EPSS {float(epss) * 100:.2f}%)", []
        maturity = v.get("exploit_maturity") or "Unknown"
        if maturity != "Unknown":
            return ref.EXPLOIT_MATURITY[maturity], f"Exploit maturity: {maturity}", ["No EPSS score for this CVE"]
        return ref.EXPLOIT_MATURITY["Unknown"], "No EPSS or exploit data: neutral value used", \
            ["No EPSS score for this CVE"]
    maturity = v.get("exploit_maturity") or "Unknown"
    factor = ref.EXPLOIT_MATURITY.get(maturity, ref.EXPLOIT_MATURITY["Unknown"])
    gaps = ["Exploit maturity unknown: neutral value used"] if maturity == "Unknown" else []
    return factor, f"Exploit maturity: {maturity}", gaps


def vuln_factors(v: dict) -> VulnFactors:
    cvss = max(0.0, min(10.0, float(v.get("cvss_score") or 0)))
    factor, basis, gaps = exploit_factor(v)
    if not v.get("cvss_vector"):
        gaps = gaps + ["No CVSS vector: base score taken as reported"]
    if v.get("intel_status") == "Pending":
        gaps = gaps + ["CVE not yet enriched from NVD"]
    return VulnFactors(cvss / 10.0, factor, basis, cvss, bool(v.get("in_kev")), gaps)


# ---- Step 3: combine for one finding --------------------------------------------
def score_to_priority(score: float, bands: dict | None = None) -> str:
    bands = bands or DEFAULT_BANDS
    for p in ("P1", "P2", "P3"):
        if score >= bands[p]:
            return p
    return "P4"


def combine(af: AssetFactors, vf: VulnFactors, port: int | None, model: Model) -> RiskResult:
    b = model.normalised_budget()
    deduction = af.ded_base + (af.ded_web if (port or 0) in ref.WEB_PORTS else 0.0)
    comp = {
        "severity": round(b["severity"] * vf.severity, 2),
        "business": round(b["business"] * af.business, 2),
        "exposure": round(b["exposure"] * af.exposure, 2),
        "exploit": round(b["exploit"] * vf.exploit, 2),
        "access": round(b["access"] * af.access, 2),
        "controls": -round(min(float(model.controls_cap), deduction), 2),
    }
    base = round(max(0.0, min(100.0, sum(comp.values()))), 1)
    score, rules = base, []
    if vf.kev and af.exposed and score < 90:
        score, rules = 90.0, ["R1"]
    elif vf.kev and score < 75:
        score, rules = 75.0, ["R2"]
    if vf.cvss == 0 and score > 15:
        score, rules = 15.0, rules + ["R3"]
    elif 0 < vf.cvss < 4.0 and not vf.kev and score > 55:
        score, rules = 55.0, rules + ["R4"]
    score = round(score, 1)
    return RiskResult(score, score_to_priority(score, model.bands), base, comp, rules,
                      af.gaps + vf.gaps)


def calculate(asset: dict, vuln: dict, port: int | None = 0, model: Model | None = None) -> RiskResult:
    """Convenience wrapper: score one (asset, vulnerability) pair - used by the calculator."""
    return combine(asset_factors(asset), vuln_factors(vuln), port, model or Model())


def due_date_for(priority: str, start: str | datetime | None = None, sla: dict | None = None) -> str:
    """Remediation deadline = first detection + SLA days of the priority."""
    sla = {**DEFAULT_SLA_DAYS, **(sla or {})}
    if start is None:
        start_dt = datetime.now(timezone.utc).replace(tzinfo=None)
    elif isinstance(start, str):
        start_dt = datetime.fromisoformat(start[:19])
    else:
        start_dt = start
    return (start_dt + timedelta(days=int(sla[priority]))).strftime("%Y-%m-%d")


# ---- Database integration ---------------------------------------------------------
def load_model(conn) -> Model:
    s = {r[0]: r[1] for r in conn.execute("SELECT key, value FROM settings")}
    return Model(
        budget={k: float(s.get(f"budget_{k}", v)) for k, v in DEFAULT_BUDGET.items()},
        controls_cap=float(s.get("controls_cap", DEFAULT_CONTROLS_CAP)),
        bands={k: float(s.get(f"band_{k}", v)) for k, v in DEFAULT_BANDS.items()},
        sla={k: int(s.get(f"sla_{k}", v)) for k, v in DEFAULT_SLA_DAYS.items()},
    )


def save_model(conn, model: Model) -> None:
    pairs = [(f"budget_{k}", v) for k, v in model.budget.items()]
    pairs += [(f"band_{k}", v) for k, v in model.bands.items()]
    pairs += [(f"sla_{k}", v) for k, v in model.sla.items()]
    pairs.append(("controls_cap", model.controls_cap))
    conn.executemany("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) "
                     "DO UPDATE SET value = excluded.value", [(k, str(v)) for k, v in pairs])
    conn.commit()


def refresh_asset_factors(conn, asset_ids=None) -> dict:
    """Recompute and cache the factors of the given assets (all when None)."""
    sql = "SELECT * FROM assets" + (f" WHERE id IN ({','.join('?' * len(asset_ids))})" if asset_ids else "")
    out, rows = {}, []
    for a in conn.execute(sql, list(asset_ids or [])):
        af = asset_factors(dict(a))
        out[a["id"]] = af
        rows.append((af.business, af.exposure, af.access, af.ded_base, af.ded_web, len(af.gaps), a["id"]))
    conn.executemany("UPDATE assets SET f_business = ?, f_exposure = ?, f_access = ?, ded_base = ?, "
                     "ded_web = ?, gaps = ? WHERE id = ?", rows)
    return out


def refresh_vuln_factors(conn, vuln_ids=None) -> dict:
    sql = "SELECT * FROM vulnerabilities" + (f" WHERE id IN ({','.join('?' * len(vuln_ids))})" if vuln_ids else "")
    out, rows = {}, []
    for v in conn.execute(sql, list(vuln_ids or [])):
        vf = vuln_factors(dict(v))
        out[v["id"]] = vf
        rows.append((vf.severity, vf.exploit, len(vf.gaps), cvss_severity(vf.cvss), v["id"]))
    conn.executemany("UPDATE vulnerabilities SET f_severity = ?, f_exploit = ?, gaps = ?, severity = ? "
                     "WHERE id = ?", rows)
    return out


def _factors_from_cache(conn, table, ids, builder):
    """Rebuild factor objects from the cached columns (fast path for bulk scoring)."""
    if table == "assets":
        q = "SELECT id, f_business, f_exposure, f_access, ded_base, ded_web, gaps, exposure FROM assets"
        rows = conn.execute(q).fetchall() if ids is None else conn.execute(
            q + f" WHERE id IN ({','.join('?' * len(ids))})", list(ids)).fetchall()
        return {r[0]: AssetFactors(r[1], r[2], r[3], r[4], r[5], r[7] in ref.EXPOSED, [None] * r[6]) for r in rows}
    q = "SELECT id, f_severity, f_exploit, cvss_score, in_kev, gaps FROM vulnerabilities"
    rows = conn.execute(q).fetchall() if ids is None else conn.execute(
        q + f" WHERE id IN ({','.join('?' * len(ids))})", list(ids)).fetchall()
    return {r[0]: VulnFactors(r[1], r[2], "", r[3], bool(r[4]), [None] * r[5]) for r in rows}


def score_findings(conn, where: str = "", params=(), model: Model | None = None,
                   refresh: bool = False, commit: bool = True) -> int:
    """
    (Re)score findings in bulk. `where` is an optional SQL filter on findings
    (e.g. "asset_id = ?"). With refresh=True the asset/vulnerability factor
    caches are rebuilt first (needed after asset, KEV or EPSS changes).
    """
    model = model or load_model(conn)
    if refresh:
        refresh_asset_factors(conn)
        refresh_vuln_factors(conn)
    assets = _factors_from_cache(conn, "assets", None, None)
    vulns = _factors_from_cache(conn, "vulnerabilities", None, None)
    sql = "SELECT id, asset_id, vuln_id, port, first_seen FROM findings" + (f" WHERE {where}" if where else "")
    sla, bands = model.sla, model.bands
    batch, n = [], 0
    cur = conn.execute(sql, params)
    while True:
        rows = cur.fetchmany(20000)
        if not rows:
            break
        for fid, aid, vid, port, first_seen in rows:
            vf = vulns[vid]
            r = combine(assets[aid], vf, port, model)
            c = r.components
            due = (datetime.fromisoformat(first_seen[:10]) + timedelta(days=sla[r.priority])).strftime("%Y-%m-%d")
            batch.append((r.score, r.base, r.priority, c["severity"], c["business"], c["exposure"],
                          c["exploit"], c["access"], c["controls"], ",".join(r.rules) or None,
                          len(r.gaps), vf.cvss, int(vf.kev), due, fid))
        n += len(rows)
        _flush(conn, batch)
        batch = []
    if commit:
        conn.commit()
    return n


def _flush(conn, batch):
    conn.executemany(
        "UPDATE findings SET risk_score = ?, risk_base = ?, priority = ?, c_severity = ?, c_business = ?, "
        "c_exposure = ?, c_exploit = ?, c_access = ?, c_controls = ?, rules = ?, gaps = ?, "
        "cvss_score = ?, is_kev = ?, due_date = ? WHERE id = ?", batch)


def refresh_stats(conn, asset_ids=None, vuln_ids=None) -> None:
    """Update the cached counters on assets and vulnerabilities."""
    def _in(col, ids):
        return (f" AND {col} IN ({','.join('?' * len(ids))})", list(ids)) if ids else ("", [])
    w, p = _in("id", asset_ids)
    conn.execute(f"""UPDATE assets SET open_findings = 0, p1_findings = 0, risk_total = 0, max_risk = 0
                      WHERE 1 = 1{w}""", p)
    w, p = _in("asset_id", asset_ids)
    conn.execute(f"""UPDATE assets SET open_findings = s.n, p1_findings = s.p1, risk_total = s.total, max_risk = s.mx
                      FROM (SELECT asset_id, COUNT(*) n, SUM(priority = 'P1') p1, ROUND(SUM(risk_score), 1) total,
                                   MAX(risk_score) mx FROM findings WHERE status != 'Closed'{w} GROUP BY asset_id) s
                     WHERE assets.id = s.asset_id""", p)
    if vuln_ids is None and asset_ids is not None:
        return
    w, p = _in("id", vuln_ids)
    conn.execute(f"UPDATE vulnerabilities SET open_findings = 0, affected_assets = 0 WHERE 1 = 1{w}", p)
    w, p = _in("vuln_id", vuln_ids)
    conn.execute(f"""UPDATE vulnerabilities SET open_findings = s.n, affected_assets = s.a
                      FROM (SELECT vuln_id, COUNT(*) n, COUNT(DISTINCT asset_id) a FROM findings
                             WHERE status != 'Closed'{w} GROUP BY vuln_id) s
                     WHERE vulnerabilities.id = s.vuln_id""", p)


def rescore_asset(conn, asset_id: int) -> int:
    """After an asset's context changes: refresh its factors and rescore its findings."""
    refresh_asset_factors(conn, [asset_id])
    n = score_findings(conn, "asset_id = ?", (asset_id,), commit=False)
    refresh_stats(conn, asset_ids=[asset_id])
    conn.commit()
    return n


def rescore_vulnerability(conn, vuln_id: int) -> int:
    """After new intelligence (NVD/EPSS/KEV) for one vulnerability."""
    refresh_vuln_factors(conn, [vuln_id])
    n = score_findings(conn, "vuln_id = ?", (vuln_id,), commit=False)
    refresh_stats(conn, vuln_ids=[vuln_id], asset_ids=[r[0] for r in conn.execute(
        "SELECT DISTINCT asset_id FROM findings WHERE vuln_id = ?", (vuln_id,))])
    conn.commit()
    return n


def recalculate_all(conn) -> int:
    n = score_findings(conn, refresh=True, commit=False)
    refresh_stats(conn)
    conn.commit()
    return n
