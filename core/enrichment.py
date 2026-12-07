"""
core/enrichment.py - Vulnerability analysis & enrichment from public sources (FR2).

Three public feeds are used for REAL CVEs (synthetic vulnerabilities are never
sent to external services):

  Source           What it adds                                    Endpoint
  ---------------  ----------------------------------------------  ---------------------------------
  NVD API 2.0      description, CVSS v3.1 score + vector, CWE,     services.nvd.nist.gov/rest/json/cves/2.0
                   published date, affected vendor/product (CPE)
  FIRST EPSS       probability of exploitation in the next 30 days api.first.org/data/v1/epss
  CISA KEV         known exploited in the wild, due date, action   www.cisa.gov/.../known_exploited_vulnerabilities.json

Online first, offline fallback: when the internet is unavailable (isolated
lab, firewall) the module uses the snapshot files in /data
(cve_catalog.json, nvd_cache.json, kev_snapshot.json) so the system keeps
working. After new intelligence arrives the affected findings are rescored.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from . import risk_engine
from .database import bump_data_version, now_iso

USER_AGENT = "VulnSight-RBVM/2.0 (academic research project)"
NET_ERRORS = (urllib.error.URLError, TimeoutError, ValueError, OSError)
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


# ---- Helpers ------------------------------------------------------------------------
def _fetch_json(url: str, timeout: int, headers: dict | None = None) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:   # nosec - fixed public URLs
        return json.loads(resp.read().decode("utf-8"))


def _snapshot(config, name: str):
    path = os.path.join(config["DATA_DIR"], name)
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


_catalog_cache: dict = {}


def offline_catalog(config) -> dict:
    """data/cve_catalog.json indexed by CVE ID (NVD + EPSS + KEV snapshot of the 1,000 real CVEs)."""
    key = config["DATA_DIR"]
    if key not in _catalog_cache:
        data = _snapshot(config, "cve_catalog.json") or []
        _catalog_cache[key] = {c["cve_id"]: c for c in data}
    return _catalog_cache[key]


def _set(conn, key, value):
    conn.execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                 (key, str(value)))


def _rescore(conn, vuln_ids) -> int:
    """Refresh the factors of changed vulnerabilities and rescore their findings."""
    vuln_ids = list(vuln_ids)
    if not vuln_ids:
        return 0
    risk_engine.refresh_vuln_factors(conn, vuln_ids)
    n = 0
    for i in range(0, len(vuln_ids), 500):
        chunk = vuln_ids[i:i + 500]
        n += risk_engine.score_findings(conn, f"vuln_id IN ({','.join('?' * len(chunk))})", tuple(chunk), commit=False)
    risk_engine.refresh_stats(conn)
    bump_data_version(conn)
    return n


# ---- NVD API 2.0 ------------------------------------------------------------------------
def parse_nvd_cve(item: dict) -> dict:
    """Extract the useful fields from one NVD API 2.0 'cve' object."""
    cve = item.get("cve", item)
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    metrics = cve.get("metrics", {})
    score = vector = None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            m = next((m for m in metrics[key] if m.get("type") == "Primary"), metrics[key][0])
            score, vector = m["cvssData"].get("baseScore"), m["cvssData"].get("vectorString")
            break
    cwe = next((d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                if d.get("value", "").startswith("CWE-")), None)
    vendor = product = None
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if len(parts) > 4 and match.get("vulnerable", True):
                    vendor, product = parts[3], parts[4]
                    break
            if vendor:
                break
        if vendor:
            break
    return {"cve_id": cve.get("id"), "description": desc, "cvss_score": score, "cvss_vector": vector,
            "cwe": cwe, "published": (cve.get("published") or "")[:10] or None, "vendor": vendor, "product": product,
            "kev_date_added": cve.get("cisaExploitAdd"), "kev_due_date": cve.get("cisaActionDue"),
            "kev_action": cve.get("cisaRequiredAction"), "kev_name": cve.get("cisaVulnerabilityName")}


def fetch_nvd(cve_id: str, config) -> dict | None:
    params = urllib.parse.urlencode({"cveId": cve_id})
    headers = {"apiKey": config["NVD_API_KEY"]} if config.get("NVD_API_KEY") else {}
    data = _fetch_json(f"{config['NVD_API_URL']}?{params}", config["FEED_TIMEOUT"], headers)
    vulns = data.get("vulnerabilities", [])
    return parse_nvd_cve(vulns[0]) if vulns else None


def lookup_cve(cve_id: str, config, online: bool = True, state: dict | None = None) -> tuple[dict | None, str | None]:
    """NVD live -> offline catalogue -> legacy cache. Returns (record, source).
    `state["online_failed"]` is set when the NVD service could not be reached."""
    cve_id = cve_id.strip().upper()
    if online:
        try:
            rec = fetch_nvd(cve_id, config)
            if rec:
                return rec, "NVD API 2.0 (live)"
        except NET_ERRORS:
            if state is not None:
                state["online_failed"] = True
    c = offline_catalog(config).get(cve_id)
    if c:
        return ({"cve_id": cve_id, "description": c["description"], "cvss_score": c["cvss_score"],
                 "cvss_vector": c["cvss_vector"], "cwe": c["cwe"], "published": c["published"],
                 "vendor": c["vendor"], "product": c["product"], "kev_date_added": c.get("kev_date_added"),
                 "kev_due_date": c.get("kev_due"), "kev_action": c.get("kev_action"), "kev_name": c.get("kev_name"),
                 "epss": c.get("epss"), "epss_percentile": c.get("epss_percentile"), "epss_date": c.get("epss_date"),
                 "technology": c.get("technology")}, "NVD snapshot (offline)")
    legacy = _snapshot(config, "nvd_cache.json").get(cve_id)
    if legacy:
        return {"cve_id": cve_id, **legacy}, "NVD snapshot (offline)"
    return None, None


def apply_nvd(conn, vuln_id: int, rec: dict, source: str) -> None:
    from .cvss import severity
    score = rec.get("cvss_score")
    conn.execute(
        """UPDATE vulnerabilities SET description = COALESCE(?, description), cvss_score = COALESCE(?, cvss_score),
                  cvss_vector = COALESCE(?, cvss_vector), severity = COALESCE(?, severity), cwe = COALESCE(?, cwe),
                  published = COALESCE(?, published), vendor = COALESCE(vendor, ?), product = COALESCE(product, ?),
                  technology = COALESCE(technology, ?),
                  epss = COALESCE(?, epss), epss_percentile = COALESCE(?, epss_percentile), epss_date = COALESCE(?, epss_date),
                  intel_status = 'Enriched', intel_source = ?, intel_updated = ? WHERE id = ?""",
        (rec.get("description"), score, rec.get("cvss_vector"), severity(score) if score is not None else None,
         rec.get("cwe"), rec.get("published"), rec.get("vendor"), rec.get("product"), rec.get("technology"),
         rec.get("epss"), rec.get("epss_percentile"), rec.get("epss_date"), source, now_iso(), vuln_id))
    if rec.get("kev_date_added"):   # NVD also carries the CISA KEV flag
        conn.execute("""UPDATE vulnerabilities SET in_kev = 1, exploit_maturity = 'Active (KEV)',
                               kev_date_added = ?, kev_due_date = ?, kev_action = ? WHERE id = ?""",
                     (rec["kev_date_added"], rec.get("kev_due_date"), rec.get("kev_action"), vuln_id))


def enrich_nvd(conn, config, vuln_ids=None, online: bool = True, limit: int = 40) -> dict:
    """
    Enrich CVEs from NVD. Without vuln_ids, all CVEs still 'Pending' are processed.
    NVD allows about 5 requests / 30 s without an API key, so the module waits
    between calls and stops trying online after the first network failure.
    """
    if vuln_ids is None:
        rows = conn.execute("SELECT id, cve_id FROM vulnerabilities WHERE cve_id IS NOT NULL "
                            "AND intel_status IN ('Pending', 'Not found') ORDER BY id LIMIT ?", (limit,)).fetchall()
    else:
        marks = ",".join("?" * len(vuln_ids))
        rows = conn.execute(f"SELECT id, cve_id FROM vulnerabilities WHERE id IN ({marks}) AND cve_id IS NOT NULL",
                            list(vuln_ids)).fetchall()
    stats = {"checked": 0, "live": 0, "offline": 0, "not_found": 0, "online_failed": False, "rescored": 0}
    delay = 0.7 if config.get("NVD_API_KEY") else 6.2
    changed = []
    for i, (vid, cve) in enumerate(rows):
        stats["checked"] += 1
        # after the first network failure the rest of the run uses the offline snapshot
        rec, src = lookup_cve(cve, config, online=online and not stats["online_failed"], state=stats)
        if rec is None:
            conn.execute("UPDATE vulnerabilities SET intel_status = 'Not found', intel_updated = ? WHERE id = ?",
                         (now_iso(), vid))
            stats["not_found"] += 1
            continue
        apply_nvd(conn, vid, rec, src)
        changed.append(vid)
        stats["live" if "live" in src else "offline"] += 1
        if "live" in src and i < len(rows) - 1:
            time.sleep(delay)
    stats["rescored"] = _rescore(conn, changed)
    _set(conn, "nvd_last_sync", now_iso())
    conn.commit()
    return stats


# ---- FIRST EPSS ----------------------------------------------------------------------------
def fetch_epss(cves: list[str], config) -> dict:
    out = {}
    for i in range(0, len(cves), 100):          # the API accepts up to ~100 CVEs per request
        chunk = cves[i:i + 100]
        url = f"{config['EPSS_API_URL']}?{urllib.parse.urlencode({'cve': ','.join(chunk)})}"
        for row in _fetch_json(url, config["FEED_TIMEOUT"]).get("data", []):
            out[row["cve"]] = (float(row["epss"]), float(row["percentile"]), row.get("date"))
    return out


def refresh_epss(conn, config, online: bool = True) -> dict:
    """Update EPSS probabilities for every CVE in the catalogue."""
    rows = conn.execute("SELECT id, cve_id FROM vulnerabilities WHERE cve_id IS NOT NULL").fetchall()
    cves = [r["cve_id"] for r in rows]
    source, scores = "offline snapshot", {}
    if online:
        try:
            scores, source = fetch_epss(cves, config), "FIRST EPSS API (live)"
        except NET_ERRORS:
            scores = {}
    if not scores:
        source = "EPSS offline snapshot"
        cat = offline_catalog(config)
        scores = {c: (cat[c]["epss"], cat[c]["epss_percentile"], cat[c]["epss_date"]) for c in cves if c in cat}
    changed = []
    for r in rows:
        if r["cve_id"] in scores:
            e, p, d = scores[r["cve_id"]]
            cur = conn.execute("UPDATE vulnerabilities SET epss = ?, epss_percentile = ?, epss_date = ? "
                               "WHERE id = ? AND (epss IS NULL OR epss != ?)", (e, p, d, r["id"], e))
            if cur.rowcount:
                changed.append(r["id"])
    rescored = _rescore(conn, changed)
    _set(conn, "epss_last_sync", now_iso())
    _set(conn, "epss_source", source)
    conn.commit()
    return {"source": source, "scored": len(scores), "checked": len(cves), "changed": len(changed), "rescored": rescored}


# ---- CISA KEV ------------------------------------------------------------------------------
def parse_kev(catalog: dict) -> list[tuple]:
    return [(v.get("cveID", "").strip().upper(), v.get("vendorProject"), v.get("product"), v.get("vulnerabilityName"),
             v.get("dateAdded"), v.get("dueDate"), v.get("requiredAction"), v.get("knownRansomwareCampaignUse"))
            for v in catalog.get("vulnerabilities", []) if v.get("cveID")]


def sync_kev(conn, config, online: bool = True) -> dict:
    """Download the KEV catalogue (or use the snapshot) and flag matching CVEs."""
    source, catalog = "CISA KEV offline snapshot", None
    if online:
        try:
            catalog, source = _fetch_json(config["CISA_KEV_URL"], config["FEED_TIMEOUT"]), "CISA KEV (live)"
        except NET_ERRORS:
            catalog = None
    if not catalog:
        catalog = _snapshot(config, "kev_snapshot.json")
    rows = parse_kev(catalog or {})
    if not rows:
        return {"source": "unavailable", "catalog_size": 0, "matched": 0, "new": 0, "rescored": 0}
    conn.execute("DELETE FROM kev_catalog")
    conn.executemany("INSERT OR REPLACE INTO kev_catalog VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
    before = {r[0] for r in conn.execute("SELECT id FROM vulnerabilities WHERE in_kev = 1")}
    conn.execute("""UPDATE vulnerabilities SET in_kev = 1, exploit_maturity = 'Active (KEV)',
                           kev_date_added = k.date_added, kev_due_date = k.due_date,
                           kev_action = k.required_action, kev_ransomware = k.ransomware
                      FROM kev_catalog k WHERE vulnerabilities.cve_id = k.cve_id""")
    after = {r[0] for r in conn.execute("SELECT id FROM vulnerabilities WHERE in_kev = 1")}
    rescored = _rescore(conn, after ^ before)
    _set(conn, "kev_last_sync", now_iso())
    _set(conn, "kev_source", source)
    _set(conn, "kev_catalog_size", len(rows))
    conn.commit()
    return {"source": source, "catalog_size": len(rows), "matched": len(after), "new": len(after - before),
            "rescored": rescored}
