"""
core/importer.py - Vulnerability data collection & integration (FR1).

Supported inputs (proposal: synthetic CSV/JSON, Greenbone/OpenVAS, Nmap):

  Format                   Detected by                      Loads
  -----------------------  -------------------------------  --------------------------
  CSV  (findings)          a 'title' or 'vuln_ref' column   findings (+ assets, vulns)
  CSV  (assets)            a 'criticality' / 'owner_role'   asset inventory
  JSON                     {"assets": [...], "findings": [...]}
  Nmap XML (-oX)           <nmaprun>                        assets + open services; sets
                                                            exposure and links ports to findings
  Greenbone/OpenVAS XML    <report> ... <result>            findings

How a scanner row becomes a finding
  1. Asset     - matched by asset_tag, IP address or hostname (created if new)
  2. Vulnerab. - matched by vuln_ref / CVE ID / title (created if new). A new
                 CVE is created as "Pending" so that it can be enriched from
                 NVD, EPSS and CISA KEV on the Threat Intelligence page.
  3. Finding   - de-duplicated on (asset, vulnerability, port).

Import modes
  * import / baseline : new findings are added, existing ones refreshed.
  * rescan            : REASSESSMENT. For every asset in the file:
                        - Fixed / Retest finding no longer reported   -> Verified Fixed (Closed)
                        - Open / In Progress finding no longer reported -> stays open, flagged
                          "Not re-detected - needs review" with the scan as evidence (scanners
                          miss things; an analyst confirms closure or keeps it open)
                        - remediated finding still reported            -> Still Vulnerable (reopened)

Lab network
  * any host whose address is in config LAB_SUBNETS, from any source (Nmap, Greenbone/OpenVAS, CSV,
    JSON or the asset form), is always Environment = Lab / Sandbox and Exposure = Isolated

Nmap discovery feeds prioritisation
  * exposure   - derived from the host's address and open ports (exposure_from_scan); Nmap
                 evidence can raise an asset's exposure but never lowers one an analyst set
  * services   - each open port is linked to the asset's findings on that port (service name
                 filled in, "confirmed open by Nmap" shown on the finding), and the asset's
                 findings are rescored
  * dates      - last_scanned and last_discovered are set for every host in the file

XML is parsed with defusedxml (protects against XXE / billion-laughs attacks).
"""
from __future__ import annotations

import csv
import io
import json

from defusedxml import ElementTree as SafeET

from . import reference as ref
from . import risk_engine
from .cvss import base_score, severity as cvss_severity
from .database import bump_data_version, now_iso
from .workflow import flag_not_redetected, verify_finding

TRUE_VALUES = {"1", "true", "yes", "y", "t"}

ASSET_FIELDS = ["asset_tag", "hostname", "ip_address", "asset_type", "operating_system", "site", "owner_name",
                "owner_role", "privilege_level", "business_function", "environment", "criticality",
                "data_sensitivity", "exposure", "ctl_edr", "ctl_waf", "ctl_segmentation"]
FINDING_FIELDS = ["asset_tag", "hostname", "ip_address", "vuln_ref", "title", "cve_id", "cvss_score",
                  "cvss_vector", "severity", "port", "protocol", "service", "description", "solution",
                  "exploit_maturity", "source", "first_seen"]


class ImportErrorInvalid(ValueError):
    """The uploaded file could not be understood."""


# ---- Small parsing helpers -------------------------------------------------------
def _clean(value):
    if value is None:
        return None
    value = str(value).strip()
    return value or None


def _float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _int(value, default=None):
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _criticality(value) -> int:
    words = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    v = str(value or "").strip().lower()
    if v in words:
        return words[v]
    n = _int(value, 2)
    return n if 1 <= n <= 4 else 2


def _exposure(value) -> str:
    v = str(value or "").strip().lower().replace("_", "-").replace(" ", "-")
    mapping = {"internet-facing": "Internet-facing", "internet": "Internet-facing", "external": "Internet-facing",
               "public": "Internet-facing", "dmz": "DMZ", "internal": "Internal", "isolated": "Isolated",
               "air-gapped": "Isolated"}
    return mapping.get(v, "Internal")


def _choice(value, allowed, default):
    v = _clean(value)
    if v is None:
        return default
    for a in allowed:
        if a.lower() == v.lower():
            return a
    return default


# ---- Assets ---------------------------------------------------------------------------
def next_asset_tag(conn) -> str:
    n = (conn.execute("SELECT MAX(id) FROM assets").fetchone()[0] or 0) + 1
    while conn.execute("SELECT 1 FROM assets WHERE asset_tag = ?", (f"AST-{n:05d}",)).fetchone():
        n += 1
    return f"AST-{n:05d}"


def asset_values(data: dict, existing: dict | None = None) -> dict:
    """Validate and normalise asset fields (used by the importer and the asset form)."""
    e = existing or {}
    atype = _choice(data.get("asset_type"), ref.ASSET_TYPES, e.get("asset_type", "Virtual Machine"))
    values = {
        "hostname": _clean(data.get("hostname")) or e.get("hostname") or _clean(data.get("ip_address")) or "unknown-host",
        "ip_address": _clean(data.get("ip_address")) or e.get("ip_address"),
        "asset_type": atype,
        "device_class": ref.ASSET_TYPES[atype],
        "operating_system": _clean(data.get("operating_system")) or e.get("operating_system"),
        "site": _clean(data.get("site")) or e.get("site"),
        "owner_name": _clean(data.get("owner_name") or data.get("owner")) or e.get("owner_name"),
        "owner_role": _choice(data.get("owner_role"), ref.OWNER_ROLES, e.get("owner_role", "Shared / Service Account")),
        "privilege_level": _choice(data.get("privilege_level"), ref.PRIVILEGE_LEVELS, e.get("privilege_level", "Standard")),
        "business_function": _choice(data.get("business_function"), ref.BUSINESS_FUNCTIONS,
                                     e.get("business_function", "Information Technology")),
        "environment": _choice(data.get("environment"), ref.ENVIRONMENTS, e.get("environment", "Production")),
        "criticality": _criticality(data.get("criticality")) if _clean(data.get("criticality")) else e.get("criticality", 2),
        "data_sensitivity": _choice(data.get("data_sensitivity") or data.get("data_classification"),
                                    ref.DATA_SENSITIVITY, e.get("data_sensitivity", "Internal")),
        "exposure": _exposure(data.get("exposure")) if _clean(data.get("exposure")) else e.get("exposure", "Internal"),
        "ctl_edr": _choice(data.get("ctl_edr"), ref.CONTROL_STATES, e.get("ctl_edr", "None")),
        "ctl_waf": _choice(data.get("ctl_waf"), ref.CONTROL_STATES, e.get("ctl_waf", "None")),
        "ctl_segmentation": _choice(data.get("ctl_segmentation"), ref.CONTROL_STATES, e.get("ctl_segmentation", "None")),
        "description": _clean(data.get("description")) or e.get("description"),
    }
    return pin_lab(values)


def is_lab_ip(ip) -> bool:
    """True for an address inside config LAB_SUBNETS (the isolated lab network)."""
    return _in_subnets(ip, _subnets("LAB_SUBNETS"))


def pin_lab(values: dict) -> dict:
    """Lab hosts are always Environment = Lab / Sandbox and Exposure = Isolated, whatever the
    source file (Nmap, OpenVAS, CSV, JSON) or the form says."""
    if is_lab_ip(values.get("ip_address")):
        values["environment"], values["exposure"] = "Lab / Sandbox", "Isolated"
    return values


def upsert_asset(conn, data: dict, update_context: bool = True) -> tuple[int, bool]:
    """Find an asset by tag, IP or hostname; create it if missing. Returns (id, created)."""
    tag, ip, host = _clean(data.get("asset_tag")), _clean(data.get("ip_address")), _clean(data.get("hostname"))
    row = None
    if tag:
        row = conn.execute("SELECT * FROM assets WHERE asset_tag = ?", (tag,)).fetchone()
    if row is None and ip:
        row = conn.execute("SELECT * FROM assets WHERE ip_address = ?", (ip,)).fetchone()
    if row is None and host:
        row = conn.execute("SELECT * FROM assets WHERE hostname = ?", (host,)).fetchone()
    if row is not None:
        if update_context:
            vals = asset_values(data, dict(row))
            conn.execute(f"UPDATE assets SET {', '.join(f'{k} = ?' for k in vals)}, updated_at = ? WHERE id = ?",
                         (*vals.values(), now_iso(), row["id"]))
        elif is_lab_ip(row["ip_address"] or ip) and (row["environment"], row["exposure"]) != ("Lab / Sandbox", "Isolated"):
            conn.execute("UPDATE assets SET environment = 'Lab / Sandbox', exposure = 'Isolated', updated_at = ? "
                         "WHERE id = ?", (now_iso(), row["id"]))
        return row["id"], False
    vals = asset_values(data)
    vals["asset_tag"] = tag or next_asset_tag(conn)
    cur = conn.execute(f"INSERT INTO assets ({', '.join(vals)}) VALUES ({', '.join('?' * len(vals))})",
                       tuple(vals.values()))
    return cur.lastrowid, True


# ---- Vulnerabilities ------------------------------------------------------------------
def upsert_vulnerability(conn, data: dict) -> tuple[int, bool]:
    """Match the reported issue to the catalogue, or add it. Returns (id, created)."""
    ref_id = _clean(data.get("vuln_ref"))
    cve = (_clean(data.get("cve_id")) or "").upper() or None
    title = _clean(data.get("title"))
    row = None
    if ref_id:
        row = conn.execute("SELECT id FROM vulnerabilities WHERE vuln_ref = ?", (ref_id,)).fetchone()
    if row is None and cve:
        row = conn.execute("SELECT id FROM vulnerabilities WHERE cve_id = ?", (cve,)).fetchone()
    if row is None and title:
        row = conn.execute("SELECT id FROM vulnerabilities WHERE title = ? AND cve_id IS NULL", (title,)).fetchone()
    if row is not None:
        return row["id"], False
    if not (title or cve):
        raise ImportErrorInvalid("Every finding needs a title, CVE ID or vuln_ref.")

    vector = _clean(data.get("cvss_vector"))
    cvss = _float(data.get("cvss_score"))
    if vector and not cvss:
        try:
            cvss = base_score(vector)
        except (ValueError, KeyError):
            vector = None
    cvss = round(max(0.0, min(10.0, cvss)), 1)
    port = _int(data.get("port"), 0) or 0
    if cve:
        vref, source, status = cve, "NVD", "Pending"
    else:
        n = (conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE source = 'Scanner'").fetchone()[0] or 0) + 1
        vref, source, status = f"SCN-{n:05d}", "Scanner", "Not applicable"
        while conn.execute("SELECT 1 FROM vulnerabilities WHERE vuln_ref = ?", (vref,)).fetchone():
            n += 1
            vref = f"SCN-{n:05d}"
    cur = conn.execute(
        """INSERT INTO vulnerabilities (vuln_ref, source, cve_id, title, description, solution, technology,
                cvss_score, cvss_vector, severity, default_port, protocol, service, published,
                exploit_maturity, intel_status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (vref, source, cve, title or cve, _clean(data.get("description")), _clean(data.get("solution")),
         _clean(data.get("technology")), cvss, vector, cvss_severity(cvss), port, _clean(data.get("protocol")),
         _clean(data.get("service")), now_iso()[:10],
         _choice(data.get("exploit_maturity"), ref.EXPLOIT_MATURITY, "Unknown"), status))
    return cur.lastrowid, True


# ---- Findings ---------------------------------------------------------------------------
def upsert_finding(conn, asset_id: int, vuln_id: int, data: dict, scan_id: int, when: str,
                   user: str) -> tuple[int, str]:
    """Insert a new finding or refresh an existing one. Outcome: new | updated | redetected."""
    port = _int(data.get("port"), 0) or 0
    existing = conn.execute("SELECT id, status FROM findings WHERE asset_id = ? AND vuln_id = ? AND port = ?",
                            (asset_id, vuln_id, port)).fetchone()
    if existing:
        # reported again: any "not re-detected" flag from an earlier rescan no longer applies
        conn.execute("UPDATE findings SET last_seen = ?, scan_id = COALESCE(scan_id, ?), updated_at = ?, "
                     "review_flag = NULL, review_scan_id = NULL, review_since = NULL WHERE id = ?",
                     (when, scan_id, when, existing["id"]))
        if existing["status"] in ("Fixed", "Retest", "Closed"):
            return existing["id"], "redetected"
        return existing["id"], "updated"
    seen = _clean(data.get("first_seen")) or when
    cur = conn.execute(
        """INSERT INTO findings (asset_id, vuln_id, scan_id, port, protocol, service, source, evidence,
                                 status, first_seen, last_seen, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?)""",
        (asset_id, vuln_id, scan_id, port, _clean(data.get("protocol")) or ("tcp" if port else None),
         _clean(data.get("service")), _clean(data.get("source")) or "Import",
         (_clean(data.get("description")) or "")[:500] or None, seen, max(seen, when), when))
    fid = cur.lastrowid
    conn.execute("INSERT INTO remediation_history (finding_id, from_status, to_status, changed_by, note, changed_at) "
                 "VALUES (?, NULL, 'Open', ?, 'Identified by import', ?)", (fid, user, seen))
    return fid, "new"


# ---- Parsers: each returns {"assets": [...], "findings": [...], "services": [...]} -------
def parse_csv(text: str) -> dict:
    reader = csv.DictReader(io.StringIO(text.lstrip("﻿")))
    if not reader.fieldnames:
        raise ImportErrorInvalid("The CSV file has no header row.")
    headers = {h.strip().lower() for h in reader.fieldnames if h}
    rows = [{(k or "").strip().lower(): v for k, v in r.items()} for r in reader]
    if headers & {"title", "vuln_ref", "cve_id"}:
        return {"assets": [], "findings": rows, "services": []}
    if headers & {"criticality", "owner_role", "asset_tag", "exposure"}:
        return {"assets": rows, "findings": [], "services": []}
    raise ImportErrorInvalid("CSV not recognised: expected a 'title' / 'vuln_ref' column (findings) "
                             "or a 'criticality' / 'owner_role' column (assets).")


def parse_json(text: str) -> dict:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ImportErrorInvalid(f"Invalid JSON: {exc}") from exc
    if isinstance(data, list):
        data = {"findings": data}
    if not isinstance(data, dict):
        raise ImportErrorInvalid("JSON must be an object with 'assets' and/or 'findings' lists.")
    return {"assets": data.get("assets", []), "findings": data.get("findings", []), "services": []}


EXPOSURE_ORDER = ["Isolated", "Internal", "DMZ", "Internet-facing"]


def _in_subnets(ip: str | None, nets) -> bool:
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip or "")
    except ValueError:
        return False
    for net in nets or []:
        try:
            if addr in ipaddress.ip_network(net.strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def exposure_from_scan(ip: str | None, open_ports: list, dmz_subnets=None, public_subnets=None,
                       lab_subnets=None) -> str:
    """Network exposure implied by an Nmap observation.

    address inside a configured LAB subnet                  -> Isolated (always)
    public address (globally routable or in PUBLIC_SUBNETS) -> Internet-facing
    address inside a configured DMZ subnet                  -> DMZ
    private address with open services                      -> Internal
    no open services                                        -> Isolated
    """
    import ipaddress
    if _in_subnets(ip, lab_subnets) or not open_ports:
        return "Isolated"
    try:
        addr = ipaddress.ip_address(ip or "")
    except ValueError:
        return "Internal"
    if addr.is_global or _in_subnets(ip, public_subnets):
        return "Internet-facing"
    if _in_subnets(ip, dmz_subnets):
        return "DMZ"
    return "Internal"


def _subnets(name):
    try:
        from flask import current_app
        return current_app.config.get(name, [])
    except RuntimeError:
        from config import Config
        return getattr(Config, name)


def parse_nmap_xml(text: str) -> dict:
    """Nmap discovery output (nmap -sV -O -oX scan.xml <targets>)."""
    root = SafeET.fromstring(text)
    assets, services = [], []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip = next((a.get("addr") for a in host.findall("address") if a.get("addrtype") == "ipv4"), None)
        hn = host.find("hostnames/hostname")
        osmatch = host.find("os/osmatch")
        assets.append({"ip_address": ip, "hostname": hn.get("name") if hn is not None else ip,
                       "operating_system": osmatch.get("name") if osmatch is not None else None,
                       "asset_type": "Virtual Machine", "environment": "Lab / Sandbox",
                       "_update_context": False})
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            services.append({"ip_address": ip, "port": _int(port.get("portid")), "protocol": port.get("protocol", "tcp"),
                             "service": svc.get("name") if svc is not None else None,
                             "product": svc.get("product") if svc is not None else None,
                             "version": svc.get("version") if svc is not None else None})
    if not assets:
        raise ImportErrorInvalid("No live hosts found in the Nmap XML file.")
    return {"assets": assets, "findings": [], "services": services}


def _openvas_tag(tags: str, name: str):
    for part in (tags or "").split("|"):
        if part.startswith(name + "="):
            return part[len(name) + 1:]
    return None


def parse_openvas_xml(text: str) -> dict:
    """Greenbone/OpenVAS XML report (Reports -> Download -> XML)."""
    root = SafeET.fromstring(text)
    findings = []
    for result in root.iter("result"):
        nvt = result.find("nvt")
        host_el = result.find("host")
        if nvt is None or host_el is None:
            continue
        sev = _float(result.findtext("severity"), _float(nvt.findtext("cvss_base")))
        if sev <= 0 and (result.findtext("threat") or "").lower() in ("log", "debug"):
            continue
        port_txt = result.findtext("port") or ""
        port, proto = 0, None
        if "/" in port_txt:
            p, proto = port_txt.split("/", 1)
            port = _int(p, 0) or 0
        cve = None
        for r in nvt.iter("ref"):
            if r.get("type", "").lower() == "cve":
                cve = r.get("id")
                break
        if cve is None:
            cves = (nvt.findtext("cve") or "").replace("NOCVE", "").strip()
            cve = cves.split(",")[0].strip() or None
        tags = nvt.findtext("tags") or ""
        findings.append({
            "ip_address": (host_el.text or "").strip(), "hostname": host_el.findtext("hostname") or None,
            "title": result.findtext("name") or nvt.findtext("name"), "cve_id": cve, "cvss_score": sev,
            "port": port, "protocol": proto,
            "description": (result.findtext("description") or _openvas_tag(tags, "summary") or "").strip(),
            "solution": nvt.findtext("solution") or _openvas_tag(tags, "solution"),
            "source": "Greenbone/OpenVAS", "asset_type": "Virtual Machine",
        })
    if not findings:
        raise ImportErrorInvalid("No vulnerability results found in the OpenVAS XML file.")
    return {"assets": [], "findings": findings, "services": []}


def detect_and_parse(filename: str, raw: bytes) -> tuple[str, dict]:
    text = raw.decode("utf-8-sig", errors="replace")
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext == "csv":
        return "CSV", parse_csv(text)
    if ext == "json":
        return "JSON", parse_json(text)
    if ext == "xml":
        if "<nmaprun" in text[:2000].lower():
            return "Nmap", parse_nmap_xml(text)
        return "OpenVAS", parse_openvas_xml(text)
    raise ImportErrorInvalid("Unsupported file type. Use CSV, JSON or XML.")


# ---- Nmap -> prioritisation -------------------------------------------------------------------
def nmap_feed(conn, discovered: dict, when: str) -> dict:
    """Apply an Nmap discovery to the inventory so it changes prioritisation.

    discovered: {asset_id: [ip, created_by_this_import, [open ports]]}
    """
    changed, linked = 0, 0
    dmz, public, lab = _subnets("DMZ_SUBNETS"), _subnets("PUBLIC_SUBNETS"), _subnets("LAB_SUBNETS")
    for aid, (ip, created, ports) in discovered.items():
        row = conn.execute("SELECT exposure, environment FROM assets WHERE id = ?", (aid,)).fetchone()
        new = exposure_from_scan(ip, ports, dmz, public, lab)
        current = row["exposure"] if row else "Internal"
        if _in_subnets(ip, lab):
            # lab hosts are isolated test machines: pin them, never raise them to Internal
            if (current, row["environment"] if row else None) != ("Isolated", "Lab / Sandbox"):
                conn.execute("UPDATE assets SET exposure = 'Isolated', environment = 'Lab / Sandbox', updated_at = ? "
                             "WHERE id = ?", (when, aid))
                changed += 1
        # a new host takes the observed exposure; an existing one is only ever raised
        elif created or EXPOSURE_ORDER.index(new) > EXPOSURE_ORDER.index(current if current in EXPOSURE_ORDER else "Internal"):
            if new != current:
                conn.execute("UPDATE assets SET exposure = ?, updated_at = ? WHERE id = ?", (new, when, aid))
                changed += 1
        # link open services to the findings on the same port
        cur = conn.execute(
            """UPDATE findings SET service = COALESCE((SELECT s.service FROM services s WHERE s.asset_id = findings.asset_id
                       AND s.port = findings.port AND s.protocol = COALESCE(findings.protocol, 'tcp')), service)
                WHERE asset_id = ? AND port > 0 AND EXISTS (SELECT 1 FROM services s WHERE s.asset_id = findings.asset_id
                       AND s.port = findings.port AND s.protocol = COALESCE(findings.protocol, 'tcp'))""", (aid,))
        linked += cur.rowcount
        conn.execute("UPDATE assets SET last_discovered = ? WHERE id = ?", (when, aid))
    return {"exposure_changed": changed, "linked": linked}


# ---- Orchestration ------------------------------------------------------------------------
def run_import(conn, filename: str, raw: bytes, user: str, scan_type: str = "import",
               scan_name: str | None = None, when: str | None = None) -> dict:
    """Parse a file and load it into the database as one scan. Returns statistics."""
    source, parsed = detect_and_parse(filename, raw)
    when = when or now_iso()
    if source == "Nmap":
        scan_type = "discovery"
    cur = conn.execute("INSERT INTO scans (name, scan_type, source, filename, imported_by, imported_at) "
                       "VALUES (?, ?, ?, ?, ?, ?)",
                       (scan_name or f"{source} import - {filename}", scan_type, source, filename, user, when))
    scan_id = cur.lastrowid
    stats = {"scan_id": scan_id, "source": source, "assets_new": 0, "vulns_new": 0, "services": 0,
             "total": 0, "new": 0, "updated": 0, "closed": 0, "reopened": 0, "errors": [],
             "assets_total": len(parsed["assets"]), "exposure_changed": 0, "linked": 0, "needs_review": 0}
    touched_assets, new_vulns = set(), set()
    try:
        created_ids = set()
        for a in parsed["assets"]:
            aid, created = upsert_asset(conn, a, update_context=a.get("_update_context", True))
            stats["assets_new"] += int(created)
            touched_assets.add(aid)
            if created:
                created_ids.add(aid)
        discovered = {}                                   # asset id -> (ip, created, [open ports])
        if source == "Nmap":
            for a in parsed["assets"]:
                aid, _ = upsert_asset(conn, a, update_context=False)
                discovered.setdefault(aid, [a.get("ip_address"), aid in created_ids, []])
        for s in parsed["services"]:
            aid, _ = upsert_asset(conn, {"ip_address": s["ip_address"]}, update_context=False)
            if aid in discovered:
                discovered[aid][2].append(s["port"])
            conn.execute(
                """INSERT INTO services (asset_id, port, protocol, service, product, version, discovered_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(asset_id, port, protocol) DO UPDATE SET
                   service = excluded.service, product = excluded.product, version = excluded.version,
                   discovered_at = excluded.discovered_at""",
                (aid, s["port"], s["protocol"], s["service"], s["product"], s["version"], when))
            stats["services"] += 1

        # Nmap evidence -> exposure, service links, discovery dates
        if discovered:
            stats.update(nmap_feed(conn, discovered, when))

        touched, scanned_assets, redetected, per_asset = set(), set(), [], {}
        for i, f in enumerate(parsed["findings"], start=1):
            try:
                aid, created = upsert_asset(conn, f, update_context=False)
                vid, vcreated = upsert_vulnerability(conn, f)
                fid, outcome = upsert_finding(conn, aid, vid, f, scan_id, when, user)
            except ImportErrorInvalid as exc:
                stats["errors"].append(f"Row {i}: {exc}")
                continue
            stats["assets_new"] += int(created)
            stats["vulns_new"] += int(vcreated)
            if vcreated:
                new_vulns.add(vid)
            stats["total"] += 1
            scanned_assets.add(aid)
            per_asset[aid] = per_asset.get(aid, 0) + 1
            touched.add(fid)
            if outcome == "new":
                stats["new"] += 1
            elif outcome == "redetected":
                redetected.append(fid)
            else:
                stats["updated"] += 1

        # Reassessment: a remediated issue that is still reported -> the fix failed
        for fid in redetected:
            verify_finding(conn, fid, still_vulnerable=True, user=user, method="Rescan",
                           evidence=f"Re-detected by {source} scan #{scan_id}", scan_id=scan_id,
                           when=when, commit=False)
            stats["reopened"] += 1
        # Rescan: an issue that is no longer reported on an asset in the file
        #   reported fixed (Fixed / Retest)  -> verified fixed and closed
        #   never reported fixed (Open / In Progress) -> stays open, flagged for analyst review
        if scan_type == "rescan" and scanned_assets:
            marks = ",".join("?" * len(scanned_assets))
            gone = conn.execute(f"SELECT id, status FROM findings WHERE asset_id IN ({marks}) AND status IN "
                                "('Open', 'In Progress', 'Fixed', 'Retest')", tuple(scanned_assets)).fetchall()
            for row in gone:
                if row["id"] in touched:
                    continue
                if row["status"] in ("Fixed", "Retest"):
                    verify_finding(conn, row["id"], still_vulnerable=False, user=user, method="Rescan",
                                   evidence=f"Not detected by {source} rescan #{scan_id}", scan_id=scan_id,
                                   when=when, commit=False)
                    stats["closed"] += 1
                else:
                    flag_not_redetected(conn, row["id"], scan_id, source, user, when)
                    stats["needs_review"] += 1

        # Which assets this scan reported findings for (used to pick an asset's scans to compare)
        conn.executemany("INSERT INTO scan_assets (scan_id, asset_id, findings) VALUES (?, ?, ?) "
                         "ON CONFLICT (asset_id, scan_id) DO UPDATE SET findings = excluded.findings",
                         [(scan_id, aid, n) for aid, n in per_asset.items()])

        # Score: refresh factors of new/changed assets and vulnerabilities, then the findings
        all_assets = touched_assets | scanned_assets
        if all_assets:
            risk_engine.refresh_asset_factors(conn, list(all_assets))
        if new_vulns:
            risk_engine.refresh_vuln_factors(conn, list(new_vulns))
        if all_assets:
            marks = ",".join("?" * len(all_assets))
            risk_engine.score_findings(conn, f"asset_id IN ({marks})", tuple(all_assets), commit=False)
            vids = [r[0] for r in conn.execute(f"SELECT DISTINCT vuln_id FROM findings WHERE asset_id IN ({marks})",
                                               tuple(all_assets))]
            risk_engine.refresh_stats(conn, asset_ids=list(all_assets), vuln_ids=vids)
        seen = scanned_assets | set(discovered)
        conn.execute(f"UPDATE assets SET last_scanned = ? WHERE id IN ({','.join('?' * len(seen)) or 'NULL'})",
                     (when, *seen))
        conn.execute("UPDATE scans SET records_total = ?, records_new = ?, records_updated = ?, records_closed = ?, "
                     "records_reopened = ?, records_review = ?, notes = ? WHERE id = ?",
                     (stats["total"], stats["new"], stats["updated"], stats["closed"], stats["reopened"],
                      stats["needs_review"],
                      f"{stats['assets_new']} new assets, {stats['vulns_new']} new vulnerabilities, "
                      f"{stats['services']} services"
                      + (f", {stats['exposure_changed']} exposure changes, {stats['linked']} findings linked"
                         if discovered else ""), scan_id))
        bump_data_version(conn)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return stats
