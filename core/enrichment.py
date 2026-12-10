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
lab, firewall, or FEEDS_ONLINE=0 on an internal network) the module uses the
snapshot files in /data (cve_catalog.json, epss_snapshot.json, kev_snapshot.json)
so the system keeps working. After new intelligence arrives the affected
findings are rescored.

Every run records what it did (feed_<name>_* settings, read by feed_status):
when, from which source (live API or offline snapshot), how many records were
loaded, how many changed, how many findings were rescored, and a one-line result.

CVSS: NVD lists a Primary score from NIST and often a Secondary score from the
CNA (the vendor that assigned the CVE). The NIST score is used where it exists,
otherwise the CNA score (pick_cvss), and the score's origin is kept.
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

USER_AGENT = "VulnSight-RBVM"
NET_ERRORS = (urllib.error.URLError, TimeoutError, ValueError, OSError)
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


# ---- Helpers ------------------------------------------------------------------------
class FeedsOffline(OSError):
    """Live feeds are switched off (FEEDS_ONLINE = False): only the offline snapshots are used."""


def _fetch_json(url: str, timeout: int, headers: dict | None = None) -> dict:
    try:
        from flask import current_app
        if not current_app.config.get("FEEDS_ONLINE", True):
            raise FeedsOffline("live feeds are switched off")
    except RuntimeError:                       # outside an application context (CLI scripts)
        pass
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


FEED_FIELDS = ("synced", "source", "live", "loaded", "changed", "rescored", "result")


def record_feed(conn, name: str, *, source: str, live: bool, loaded: int, changed: int, rescored: int,
                result: str, when: str | None = None) -> None:
    """Remember what the last run of a feed did (shown on its Threat Intelligence card)."""
    values = {"synced": when or now_iso(), "source": source, "live": int(bool(live)), "loaded": loaded,
              "changed": changed, "rescored": rescored, "result": result}
    for k, v in values.items():
        _set(conn, f"feed_{name}_{k}", v)


def feed_status(conn, name: str) -> dict:
    rows = dict(conn.execute("SELECT key, value FROM settings WHERE key LIKE ?", (f"feed_{name}_%",)).fetchall())
    out = {k: rows.get(f"feed_{name}_{k}") for k in FEED_FIELDS}
    for k in ("loaded", "changed", "rescored", "live"):
        out[k] = int(out[k]) if out[k] not in (None, "") else None
    return out


_cwe_cache: dict = {}


def cwe_names(data_dir: str) -> dict:
    """CWE id -> official MITRE name (data/cwe_names.json, offline)."""
    if data_dir not in _cwe_cache:
        path = os.path.join(data_dir, "cwe_names.json")
        if not os.path.exists(path):     # a separate data directory still gets the bundled list
            path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "cwe_names.json")
        try:
            with open(path, encoding="utf-8") as fh:
                _cwe_cache[data_dir] = json.load(fh)["names"]
        except (OSError, ValueError, KeyError):
            _cwe_cache[data_dir] = {}
    return _cwe_cache[data_dir]


def cwe_short(name: str | None) -> str:
    """'Improper Neutralization ... ('Cross-site Scripting')' -> 'Cross-site Scripting'."""
    if not name:
        return ""
    m = re.search(r"\('([^']+)'\)\s*$", name)
    return m.group(1) if m else name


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
NIST_SOURCE = "nvd@nist.gov"


def pick_cvss(metrics: dict) -> tuple:
    """(score, vector, origin) from an NVD 'metrics' object: CVSS v3.1, then v3.0, then v2; within a
    version the NIST (Primary) score first, otherwise the CNA (Secondary) score."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(key) or []
        if not items:
            continue
        nist = [m for m in items if m.get("source") == NIST_SOURCE]
        primary = [m for m in items if m.get("type") == "Primary"]
        m = (nist or primary or items)[0]
        origin = "NIST" if m.get("source") == NIST_SOURCE else "CNA"
        return m["cvssData"].get("baseScore"), m["cvssData"].get("vectorString"), origin
    return None, None, None


def parse_nvd_cve(item: dict) -> dict:
    """Extract the useful fields from one NVD API 2.0 'cve' object."""
    cve = item.get("cve", item)
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    score, vector, origin = pick_cvss(cve.get("metrics", {}))
    weak = sorted(cve.get("weaknesses", []), key=lambda w: (w.get("source") != NIST_SOURCE, w.get("type") != "Primary"))
    cwe = next((d["value"] for w in weak for d in w.get("description", [])
                if d.get("value", "").startswith("CWE-")), None)
    from .cpe import primary_product
    vendor, product = primary_product(cve)
    return {"cve_id": cve.get("id"), "description": desc, "cvss_score": score, "cvss_vector": vector,
            "cvss_origin": origin, "cwe": cwe, "published": (cve.get("published") or "")[:10] or None,
            "last_modified": (cve.get("lastModified") or "")[:19].replace("T", " ") or None,
            "vendor": vendor, "product": product,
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
                 "technology": c.get("technology"), "last_modified": c.get("last_modified"),
                 "cvss_origin": c.get("cvss_origin")}, "NVD snapshot (offline)")
    legacy = _snapshot(config, "nvd_cache.json").get(cve_id)
    if legacy:
        return {"cve_id": cve_id, **legacy}, "NVD snapshot (offline)"
    return None, None


NVD_FIELDS = ("description", "cvss_score", "cvss_vector", "cwe")


def apply_nvd(conn, vuln_id: int, rec: dict, source: str) -> bool:
    """Write an NVD record onto a vulnerability. Returns True when CVSS, vector, CWE or the
    description actually changed (those are what change a finding's score or text)."""
    from .cvss import severity
    before = conn.execute(f"SELECT {', '.join(NVD_FIELDS)} FROM vulnerabilities WHERE id = ?", (vuln_id,)).fetchone()
    score = rec.get("cvss_score")
    conn.execute(
        """UPDATE vulnerabilities SET description = COALESCE(?, description), cvss_score = COALESCE(?, cvss_score),
                  cvss_vector = COALESCE(?, cvss_vector), severity = COALESCE(?, severity), cwe = COALESCE(?, cwe),
                  published = COALESCE(?, published), vendor = COALESCE(vendor, ?), product = COALESCE(product, ?),
                  technology = COALESCE(technology, ?), nvd_modified = COALESCE(?, nvd_modified),
                  cvss_origin = COALESCE(?, cvss_origin),
                  epss = COALESCE(?, epss), epss_percentile = COALESCE(?, epss_percentile), epss_date = COALESCE(?, epss_date),
                  intel_status = 'Enriched', intel_source = ?, intel_updated = ? WHERE id = ?""",
        (rec.get("description"), score, rec.get("cvss_vector"), severity(score) if score is not None else None,
         rec.get("cwe"), rec.get("published"), rec.get("vendor"), rec.get("product"), rec.get("technology"),
         rec.get("last_modified"), rec.get("cvss_origin"),
         rec.get("epss"), rec.get("epss_percentile"), rec.get("epss_date"), source, now_iso(), vuln_id))
    if rec.get("kev_date_added"):   # NVD also carries the CISA KEV flag
        conn.execute("""UPDATE vulnerabilities SET in_kev = 1, exploit_maturity = 'Active (KEV)',
                               kev_date_added = ?, kev_due_date = ?, kev_action = ? WHERE id = ?""",
                     (rec["kev_date_added"], rec.get("kev_due_date"), rec.get("kev_action"), vuln_id))
    after = conn.execute(f"SELECT {', '.join(NVD_FIELDS)} FROM vulnerabilities WHERE id = ?", (vuln_id,)).fetchone()
    return before is None or tuple(before) != tuple(after)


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
    stats = {"checked": 0, "live": 0, "offline": 0, "not_found": 0, "online_failed": False, "rescored": 0,
             "changed": 0, "pending_total": 0}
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
        if apply_nvd(conn, vid, rec, src):
            changed.append(vid)
        stats["live" if "live" in src else "offline"] += 1
        if "live" in src and i < len(rows) - 1:
            time.sleep(delay)
    stats["changed"] = len(changed)
    stats["rescored"] = _rescore(conn, changed)
    stats["source"] = ("NVD API 2.0 (live)" if stats["live"] and not stats["offline"] else
                       "NVD offline snapshot" if stats["offline"] and not stats["live"] else
                       "NVD API 2.0 + offline snapshot" if stats["checked"] else
                       ("NVD API 2.0 (live)" if online else "NVD offline snapshot"))
    enriched = conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE cve_id IS NOT NULL "
                            "AND intel_status = 'Enriched'").fetchone()[0]
    if not rows:
        result = f"Nothing to enrich: all {enriched:,} CVEs already have NVD data."
    else:
        note = " NVD could not be reached, so the offline snapshot was used." if stats["online_failed"] else ""
        result = (f"{stats['checked']} pending CVEs checked: {stats['live'] + stats['offline']} enriched, "
                  f"{stats['not_found']} not found, {stats['changed']} changed, "
                  f"{stats['rescored']:,} findings rescored.{note}")
    stats["result"] = result
    _set(conn, "nvd_last_sync", now_iso())
    record_feed(conn, "nvd", source=stats["source"], live=bool(stats["live"]), loaded=stats["checked"],
                changed=stats["changed"], rescored=stats["rescored"], result=result)
    conn.commit()
    return stats


# ---- NVD: check the catalogue for changes since the last check ------------------------------
NVD_WINDOW_DAYS = 120          # the API accepts at most 120 days per lastMod range


def _nvd_time(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def fetch_nvd_modified(config, start, end):
    """Every CVE NVD changed between start and end (UTC datetimes), page by page."""
    headers = {"apiKey": config["NVD_API_KEY"]} if config.get("NVD_API_KEY") else {}
    delay = 0.7 if config.get("NVD_API_KEY") else 6.2
    index, total = 0, None
    while total is None or index < total:
        params = urllib.parse.urlencode({"lastModStartDate": _nvd_time(start), "lastModEndDate": _nvd_time(end),
                                         "resultsPerPage": 2000, "startIndex": index})
        data = _fetch_json(f"{config['NVD_API_URL']}?{params}", max(config["FEED_TIMEOUT"], 60), headers)
        total = data.get("totalResults", 0)
        items = data.get("vulnerabilities", [])
        yield from items
        if not items:
            break
        index += len(items)
        if index < total:
            time.sleep(delay)


def check_nvd_updates(conn, config, online: bool = True, now=None) -> dict:
    """Ask NVD which catalogue CVEs changed since the last check (lastModStartDate/lastModEndDate)
    and update their CVSS, vector, CWE and description; the affected findings are rescored.
    Offline, the snapshot's lastModified dates are compared with what the database holds."""
    from datetime import datetime, timedelta, timezone
    now = now or datetime.now(timezone.utc)
    catalogue = {r["cve_id"]: r for r in conn.execute(
        "SELECT id, cve_id, nvd_modified FROM vulnerabilities WHERE cve_id IS NOT NULL")}
    last = conn.execute("SELECT value FROM settings WHERE key = 'nvd_last_check'").fetchone()
    try:
        since = datetime.fromisoformat(last[0]).replace(tzinfo=timezone.utc) if last else None
    except ValueError:
        since = None
    clamped = since is None or since < now - timedelta(days=NVD_WINDOW_DAYS)
    since = now - timedelta(days=NVD_WINDOW_DAYS) if clamped else since
    records, source, live, note = {}, "NVD offline snapshot", False, ""
    if online:
        try:
            for item in fetch_nvd_modified(config, since, now):
                cid = item.get("cve", {}).get("id")
                if cid in catalogue:
                    records[cid] = parse_nvd_cve(item)
            source, live = "NVD API 2.0 (live)", True
        except NET_ERRORS as exc:
            records, note = {}, f" NVD could not be reached ({exc.__class__.__name__}), so the offline snapshot was used."
    if not live:
        for cid, c in offline_catalog(config).items():
            row = catalogue.get(cid)
            if row and c.get("last_modified") and (row["nvd_modified"] or "") < c["last_modified"]:
                rec, _ = lookup_cve(cid, config, online=False)
                if rec:
                    records[cid] = rec
    changed = []
    for cid, rec in records.items():
        if apply_nvd(conn, catalogue[cid]["id"], rec, source):
            changed.append(catalogue[cid]["id"])
    rescored = _rescore(conn, changed)
    checked_at = now.strftime("%Y-%m-%d %H:%M:%S")
    _set(conn, "nvd_last_check", checked_at)
    window = f"since {since.strftime('%d %b %Y %H:%M')} UTC" + (" (the API allows 120 days at most)" if clamped else "")
    if not changed:
        result = (f"All {len(catalogue):,} CVEs are up to date. {len(records)} modified {window}, 0 changed.{note}")
    else:
        result = (f"{len(records)} catalogue CVEs modified {window}: {len(changed)} changed "
                  f"(CVSS, vector, CWE or description), {rescored:,} findings rescored.{note}")
    record_feed(conn, "nvd_updates", source=source, live=live, loaded=len(records), changed=len(changed),
                rescored=rescored, result=result, when=checked_at)
    conn.commit()
    return {"source": source, "checked": len(catalogue), "modified": len(records), "changed": len(changed),
            "rescored": rescored, "result": result}


# ---- FIRST EPSS ----------------------------------------------------------------------------
def fetch_epss(cves: list[str], config) -> dict:
    out = {}
    for i in range(0, len(cves), 100):          # the API accepts up to ~100 CVEs per request
        chunk = cves[i:i + 100]
        url = f"{config['EPSS_API_URL']}?{urllib.parse.urlencode({'cve': ','.join(chunk), 'limit': 100})}"
        for row in _fetch_json(url, config["FEED_TIMEOUT"]).get("data", []):
            out[row["cve"]] = (float(row["epss"]), float(row["percentile"]), row.get("date"))
    return out


def epss_snapshot(config) -> tuple[dict, str | None]:
    """data/epss_snapshot.json -> ({cve: (epss, percentile, date)}, model date)."""
    snap = _snapshot(config, "epss_snapshot.json")
    scores = {c: (v["epss"], v["percentile"], v["date"]) for c, v in (snap.get("scores") or {}).items()}
    if not scores:                               # older installations: the CVE catalogue
        scores = {c: (v["epss"], v["epss_percentile"], v["epss_date"]) for c, v in offline_catalog(config).items()
                  if v.get("epss") is not None}
    return scores, snap.get("model_date")


def refresh_epss(conn, config, online: bool = True) -> dict:
    """Update EPSS probabilities for every CVE in the catalogue."""
    rows = conn.execute("SELECT id, cve_id FROM vulnerabilities WHERE cve_id IS NOT NULL").fetchall()
    cves = [r["cve_id"] for r in rows]
    source, scores, live, note = "EPSS offline snapshot", {}, False, ""
    if online:
        try:
            scores, source, live = fetch_epss(cves, config), "FIRST EPSS API (live)", True
        except NET_ERRORS as exc:
            scores, note = {}, f" FIRST could not be reached ({exc.__class__.__name__}), so the offline snapshot was used."
    if not scores:
        source, live = "EPSS offline snapshot", False
        scores, _ = epss_snapshot(config)
    changed = []
    for r in rows:
        if r["cve_id"] in scores:
            e, p, d = scores[r["cve_id"]]
            cur = conn.execute("UPDATE vulnerabilities SET epss = ?, epss_percentile = ?, epss_date = ? "
                               "WHERE id = ? AND (epss IS NULL OR epss != ? OR epss_date IS NOT ?)",
                               (e, p, d, r["id"], e, d))
            if cur.rowcount:
                changed.append(r["id"])
    rescored = _rescore(conn, changed)
    model = max((v[2] for v in scores.values() if v[2]), default=None)
    result = (f"{len(scores):,} of {len(cves):,} CVEs scored (EPSS model of {model or 'unknown date'}), "
              f"{len(changed):,} changed, {rescored:,} findings rescored.{note}")
    _set(conn, "epss_last_sync", now_iso())
    _set(conn, "epss_source", source)
    record_feed(conn, "epss", source=source, live=live, loaded=len(scores), changed=len(changed),
                rescored=rescored, result=result)
    conn.commit()
    return {"source": source, "scored": len(scores), "checked": len(cves), "changed": len(changed),
            "rescored": rescored, "result": result, "model_date": model}


# ---- CISA KEV ------------------------------------------------------------------------------
def parse_kev(catalog: dict) -> list[tuple]:
    return [(v.get("cveID", "").strip().upper(), v.get("vendorProject"), v.get("product"), v.get("vulnerabilityName"),
             v.get("dateAdded"), v.get("dueDate"), v.get("requiredAction"), v.get("knownRansomwareCampaignUse"))
            for v in catalog.get("vulnerabilities", []) if v.get("cveID")]


KEV_COLS = "in_kev, kev_date_added, kev_due_date, kev_action, kev_ransomware"


def sync_kev(conn, config, online: bool = True) -> dict:
    """Download the KEV catalogue (or use the snapshot) and flag matching CVEs."""
    source, catalog, live, note = "CISA KEV offline snapshot", None, False, ""
    if online:
        try:
            catalog, source, live = _fetch_json(config["CISA_KEV_URL"], config["FEED_TIMEOUT"]), "CISA KEV (live)", True
        except NET_ERRORS as exc:
            catalog, note = None, f" CISA could not be reached ({exc.__class__.__name__}), so the offline snapshot was used."
    if not catalog:
        catalog, live = _snapshot(config, "kev_snapshot.json"), False
        source = "CISA KEV offline snapshot" + (f" (catalogue {catalog['catalogVersion']})"
                                               if catalog and catalog.get("catalogVersion") else "")
    rows = parse_kev(catalog or {})
    if not rows:
        result = "The KEV catalogue could not be loaded (no connection and no snapshot)."
        record_feed(conn, "kev", source="unavailable", live=False, loaded=0, changed=0, rescored=0, result=result)
        conn.commit()
        return {"source": "unavailable", "catalog_size": 0, "matched": 0, "new": 0, "changed": 0, "rescored": 0,
                "result": result}
    before = {r[0]: tuple(r[1:]) for r in conn.execute(f"SELECT id, {KEV_COLS} FROM vulnerabilities WHERE cve_id IS NOT NULL")}
    conn.execute("DELETE FROM kev_catalog")
    conn.executemany("INSERT OR REPLACE INTO kev_catalog VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
    conn.execute("""UPDATE vulnerabilities SET in_kev = 1, exploit_maturity = 'Active (KEV)',
                           kev_date_added = k.date_added, kev_due_date = k.due_date,
                           kev_action = k.required_action, kev_ransomware = k.ransomware
                      FROM kev_catalog k WHERE vulnerabilities.cve_id = k.cve_id""")
    after = {r[0]: tuple(r[1:]) for r in conn.execute(f"SELECT id, {KEV_COLS} FROM vulnerabilities WHERE cve_id IS NOT NULL")}
    changed = {vid for vid, vals in after.items() if before.get(vid) != vals}
    newly = {vid for vid in changed if after[vid][0] and not (before.get(vid) or (0,))[0]}
    matched = sum(1 for vals in after.values() if vals[0])
    rescored = _rescore(conn, newly)
    result = (f"{len(rows):,} known-exploited CVEs loaded; {matched} in your catalogue, {len(newly)} newly flagged, "
              f"{len(changed)} changed, {rescored:,} findings rescored.{note}")
    _set(conn, "kev_last_sync", now_iso())
    _set(conn, "kev_source", source)
    _set(conn, "kev_catalog_size", len(rows))
    record_feed(conn, "kev", source=source, live=live, loaded=len(rows), changed=len(changed), rescored=rescored,
                result=result)
    conn.commit()
    return {"source": source, "catalog_size": len(rows), "matched": matched, "new": len(newly),
            "changed": len(changed), "rescored": rescored, "result": result}
