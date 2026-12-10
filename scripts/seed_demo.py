"""
scripts/seed_demo.py - Builds the demo database from the dataset and simulates
one year of vulnerability-management activity.

    flask --app app seed-demo          (regenerates the dataset, then seeds)

Steps
  1. Bulk-load assets (10,000), vulnerabilities (5,000), scans (13) and
     findings (500,000) from data/*.csv.
  2. Load the CISA KEV snapshot into kev_catalog.
  3. Compute risk factors and score every finding (core/risk_engine.py).
  4. SIMULATE remediation: for each finding, a time-to-fix is drawn from a
     log-normal distribution centred on its SLA (P1 fastest, P4 slowest);
     a small share stays in the backlog, ~7 % of fixes fail verification and
     are reopened. Verification is done manually or by the next monthly
     rescan. Every step is written to remediation_history / reassessments.
  5. Write data/samples/rescan_sample.csv - a follow-up scan to import live
     (mode "Rescan") during the demo.

Fixed random seeds and a fixed reference date (config.SEED_AS_OF, or --as-of) make the
database identical on every run.
"""
from __future__ import annotations

import csv
import json
import os
import random
import time
from bisect import bisect_left
from datetime import datetime, timedelta, timezone

from core import risk_engine
from core.database import backfill_scan_assets, bump_data_version, refresh_reference_date

SEED = 7
SCAN_SOURCE = "Scheduled scan"   # generated scans; real imports keep their scanner name (Nmap / OpenVAS)
ANALYSTS = ["analyst", "m.haddad", "s.costa", "r.novak", "l.okafor"]
TEAM_BY_CLASS = {"Endpoint": "Endpoint Engineering", "Mobile": "Mobility Team", "Server": "Server Operations",
                 "Cloud": "Cloud Platform", "Network": "Network Operations", "IoT / OT": "IoT / OT Engineering"}
#            P1    P2    P3    P4
# Tuned so the demo looks like a programme that is working: about 80 % of fixes meet the SLA,
# about 20 % of active findings are overdue and the backlog falls over the year.
BACKLOG = {"P1": .001, "P2": .002, "P3": .004, "P4": .006}   # never remediated within the period
SPEED = {"P1": .6, "P2": .62, "P3": .64, "P4": .66}           # median time-to-fix = SPEED x SLA days
MANUAL_SHARE = {"P1": .85, "P2": .75, "P3": .65, "P4": .6}  # verified by a manual retest, else by the next rescan
VERIFY_FAIL = 0.07
TTF_SIGMA = .45                                          # spread of time-to-fix (log-normal)


def _ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _rows(path):
    with open(path, encoding="utf-8", newline="") as fh:
        yield from csv.DictReader(fh)


def _none(v):
    return None if v in ("", None) else v


# ---- 1. Bulk load -----------------------------------------------------------------
def load_csvs(conn, data_dir, now: datetime) -> None:
    conn.executemany(
        """INSERT INTO assets (id, asset_tag, hostname, ip_address, asset_type, device_class, operating_system,
                site, owner_name, owner_role, privilege_level, business_function, environment, criticality,
                data_sensitivity, exposure, ctl_edr, ctl_waf, ctl_segmentation)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        [(i, r["asset_tag"], r["hostname"], r["ip_address"], r["asset_type"], r["device_class"],
          r["operating_system"], r["site"], r["owner_name"], r["owner_role"], r["privilege_level"],
          r["business_function"], r["environment"], int(r["criticality"]), r["data_sensitivity"],
          r["exposure"], r["ctl_edr"], r["ctl_waf"], r["ctl_segmentation"])
         for i, r in enumerate(_rows(os.path.join(data_dir, "assets.csv")), start=1)])

    cols = ["vuln_ref", "source", "cve_id", "title", "description", "solution", "category", "technology", "vendor",
            "product", "fixed_version", "cwe", "cvss_score", "cvss_vector", "severity", "default_port", "protocol",
            "service", "published", "epss", "epss_percentile", "epss_date", "in_kev", "kev_date_added",
            "kev_due_date", "kev_action", "kev_ransomware", "exploit_maturity", "intel_status", "intel_source"]
    conn.executemany(
        f"INSERT INTO vulnerabilities (id, {', '.join(cols)}) VALUES (?, {', '.join('?' * len(cols))})",
        [(i, *[_none(r[c]) for c in cols]) for i, r in
         enumerate(_rows(os.path.join(data_dir, "vulnerabilities.csv")), start=1)])
    conn.execute("UPDATE vulnerabilities SET intel_updated = ? WHERE source = 'NVD'", (_ts(now),))
    cat_path = os.path.join(data_dir, "cve_catalog.json")
    if os.path.exists(cat_path):       # the NVD record version each CVE was loaded from
        with open(cat_path, encoding="utf-8") as fh:
            conn.executemany("UPDATE vulnerabilities SET nvd_modified = ?, cvss_origin = ? WHERE cve_id = ?",
                             [(c.get("last_modified"), c.get("cvss_origin"), c["cve_id"]) for c in json.load(fh)])

    conn.executemany("INSERT INTO scans (id, name, scan_type, source, imported_by, imported_at) VALUES (?, ?, ?, ?, ?, ?)",
                     [(int(r["id"]), r["name"], r["scan_type"], SCAN_SOURCE, "generator",
                       r["imported_at"]) for r in _rows(os.path.join(data_dir, "scans.csv"))])
    # the inventory and catalogue exist from the baseline scan (not from the moment of seeding)
    conn.execute("UPDATE assets SET created_at = (SELECT MIN(imported_at) FROM scans), "
                 "updated_at = (SELECT MIN(imported_at) FROM scans)")
    conn.execute("UPDATE vulnerabilities SET created_at = (SELECT MIN(imported_at) FROM scans)")

    asset_id = {r[0]: r[1] for r in conn.execute("SELECT asset_tag, id FROM assets")}
    vuln_id = {r[0]: r[1] for r in conn.execute("SELECT vuln_ref, id FROM vulnerabilities")}
    batch = []
    for r in _rows(os.path.join(data_dir, "findings.csv")):
        port = int(r["port"] or 0)
        source = "Scheduled scan (host check)" if port == 0 else "Scheduled scan (network check)"
        batch.append((asset_id[r["asset_tag"]], vuln_id[r["vuln_ref"]], int(r["scan_id"]), port,
                      _none(r["protocol"]), _none(r["service"]), source, r["first_seen"], r["first_seen"]))
        if len(batch) >= 50000:
            _insert_findings(conn, batch)
            batch = []
    _insert_findings(conn, batch)


def _insert_findings(conn, batch):
    conn.executemany("INSERT INTO findings (asset_id, vuln_id, scan_id, port, protocol, service, source, "
                     "first_seen, last_seen, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     [(*b, b[-1]) for b in batch])


def load_kev(conn, data_dir, now: datetime) -> int:
    with open(os.path.join(data_dir, "kev_snapshot.json"), encoding="utf-8") as fh:
        cat = json.load(fh)
    conn.executemany("INSERT OR REPLACE INTO kev_catalog VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                     [(v["cveID"], v.get("vendorProject"), v.get("product"), v.get("vulnerabilityName"),
                       v.get("dateAdded"), v.get("dueDate"), v.get("requiredAction"),
                       v.get("knownRansomwareCampaignUse")) for v in cat["vulnerabilities"]])
    record_snapshot_feeds(conn, data_dir, cat, _ts(now))
    return len(cat["vulnerabilities"])


def assign_people(conn, rng, now: datetime) -> None:
    """Give the analyst and admin accounts their own share of the teams' active work (the
    person responsible, next to the team), so My work and the bell reflect a working day."""
    from core.notifications import notify
    plan = (("analyst", ("Server Operations", "Application Security"), 160),
            ("admin", ("Network Operations",), 40))
    today = now.date().isoformat()
    for user, teams, n in plan:
        marks = ",".join("?" * len(teams))
        # a realistic mix: mostly upcoming deadlines, some overdue, a few due in the next days
        rows = conn.execute(f"""SELECT id FROM findings WHERE assigned_to IN ({marks}) AND assignee IS NULL
                                 AND status IN ('Open', 'In Progress') ORDER BY (due_date < ?), priority, id""",
                            (*teams, today)).fetchall()
        ids = [r[0] for r in rows]
        rng.shuffle(ids)
        soon = [r[0] for r in conn.execute(f"""SELECT id FROM findings WHERE assigned_to IN ({marks})
                    AND assignee IS NULL AND status IN ('Open', 'In Progress') AND due_date >= ?
                    AND due_date <= date(?, '+3 day') ORDER BY id LIMIT 4""", (*teams, today, today))]
        chosen = list(dict.fromkeys(soon + ids))[:n]
        conn.executemany("UPDATE findings SET assignee = ? WHERE id = ?", [(user, i) for i in chosen])
        for i in sorted(chosen)[-3:]:                 # the latest hand-overs are in the bell
            title = conn.execute("SELECT v.title, f.priority FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id "
                                 "WHERE f.id = ?", (i,)).fetchone()
            notify(conn, user, "assigned", f"VLN-{i:06d} was assigned to you by "
                   f"{'admin' if user != 'admin' else 'analyst'}", f"/findings/{i}", f"{title[1]} · {title[0]}",
                   key=f"assigned:{i}:seed")


def record_snapshot_feeds(conn, data_dir, kev_cat: dict, when: str) -> None:
    """The seeded intelligence comes from the bundled snapshots: record that on each feed card,
    with the snapshot's own dates, so the Threat Intelligence page tells the truth from day one."""
    from core.enrichment import record_feed
    total = conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE cve_id IS NOT NULL").fetchone()[0]
    in_kev = conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE in_kev = 1").fetchone()[0]
    kev_source = f"CISA KEV offline snapshot (catalogue {kev_cat.get('catalogVersion', 'unknown')})"
    epss_path = os.path.join(data_dir, "epss_snapshot.json")
    epss = json.load(open(epss_path, encoding="utf-8")) if os.path.exists(epss_path) else {}
    scored = conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE epss IS NOT NULL").fetchone()[0]
    model = epss.get("model_date") or conn.execute("SELECT MAX(epss_date) FROM vulnerabilities").fetchone()[0]
    nvd = conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE intel_status = 'Enriched'").fetchone()[0]
    for k, v in (("kev_source", kev_source), ("kev_catalog_size", len(kev_cat["vulnerabilities"])),
                 ("kev_last_sync", when), ("nvd_last_sync", when), ("nvd_last_check", when),
                 ("epss_last_sync", when), ("epss_source", "EPSS offline snapshot")):
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (k, str(v)))
    record_feed(conn, "kev", source=kev_source, live=False, loaded=len(kev_cat["vulnerabilities"]), changed=in_kev,
                rescored=0, when=when,
                result=f"{len(kev_cat['vulnerabilities']):,} known-exploited CVEs loaded; {in_kev} in your catalogue.")
    record_feed(conn, "epss", source="EPSS offline snapshot", live=False, loaded=scored, changed=scored, rescored=0,
                when=when, result=f"{scored:,} of {total:,} CVEs scored (EPSS model of {model}).")
    record_feed(conn, "nvd", source="NVD offline snapshot", live=False, loaded=nvd, changed=nvd, rescored=0,
                when=when, result=f"{nvd:,} CVEs enriched with NVD data.")
    record_feed(conn, "nvd_updates", source="NVD offline snapshot", live=False, loaded=0, changed=0, rescored=0,
                when=when, result=f"All {total:,} CVEs are up to date. 0 changed.")


# ---- 4. Remediation simulation -------------------------------------------------------
def simulate(conn, rng, now: datetime) -> dict:
    scans = [(r[0], datetime.fromisoformat(r[1])) for r in conn.execute("SELECT id, imported_at FROM scans ORDER BY datetime(imported_at), id")]
    scan_dates = [d for _, d in scans]
    model = risk_engine.load_model(conn)
    rows = conn.execute("""SELECT f.id, f.priority, f.first_seen, f.risk_score, a.device_class
                             FROM findings f JOIN assets a ON a.id = f.asset_id""").fetchall()

    def next_scan(after: datetime):
        i = bisect_left(scan_dates, after)
        return scans[i] if i < len(scans) else (None, None)

    upd, hist, reas = [], [], []
    for fid, prio, first_seen, risk, dclass in rows:
        d0 = datetime.fromisoformat(first_seen)
        team = TEAM_BY_CLASS.get(dclass, "Server Operations")
        sla = model.sla[prio]
        status, assigned, fixed_at, closed_at, reopen, last_seen = "Open", None, None, None, 0, None
        if rng.random() < BACKLOG[prio]:
            # Backlog: never fixed. Some are picked up but not finished.
            if rng.random() < .18:
                t = d0 + timedelta(days=rng.uniform(5, 60), hours=rng.randint(8, 17))
                if t < now:
                    status, assigned = "In Progress", team
                    hist.append((fid, "Open", "In Progress", rng.choice(ANALYSTS), None, _ts(t)))
        else:
            ttf = rng.lognormvariate(0, TTF_SIGMA) * SPEED[prio] * sla
            t_start = d0 + timedelta(days=ttf * rng.uniform(.25, .6), hours=rng.randint(8, 17))
            t_fixed = d0 + timedelta(days=max(.5, ttf), hours=rng.randint(1, 8))
            cycles = 0
            while True:
                cycles += 1
                if t_start >= now:
                    break
                status, assigned = "In Progress", team
                hist.append((fid, "Open", "In Progress", rng.choice(ANALYSTS),
                             None if cycles == 1 else "Re-work after failed verification", _ts(t_start)))
                if t_fixed >= now:
                    break
                status, fixed_at = "Fixed", _ts(t_fixed)
                hist.append((fid, "In Progress", "Fixed", team, None, _ts(t_fixed)))
                manual = rng.random() < MANUAL_SHARE[prio]
                if manual:
                    t_ver = t_fixed + timedelta(days=rng.uniform(1, 7))
                    scan_id, method, who = None, "Manual", rng.choice(ANALYSTS)
                    t_retest = t_fixed + (t_ver - t_fixed) / 4
                    if t_retest < now:
                        status = "Retest"
                        hist.append((fid, "Fixed", "Retest", who, None, _ts(t_retest)))
                else:
                    scan_id, t_ver = next_scan(t_fixed + timedelta(hours=1))
                    method, who = "Rescan", "scanner"
                    if scan_id is None:
                        break
                    t_queue = t_fixed + timedelta(days=rng.uniform(1, 4))
                    if t_queue < min(t_ver, now) and rng.random() < .5:
                        status = "Retest"
                        hist.append((fid, "Fixed", "Retest", rng.choice(ANALYSTS), "Queued for next rescan", _ts(t_queue)))
                    t_ver += timedelta(minutes=rng.randint(5, 50))
                if t_ver >= now:
                    break
                failed = rng.random() < VERIFY_FAIL and cycles == 1
                prev = status
                if failed:
                    reas.append((fid, scan_id, method, "Still Vulnerable", risk, risk,
                                 "Vulnerable version still detected after the fix", who, _ts(t_ver)))
                    hist.append((fid, prev, "Open", who, f"{method} reassessment: Still Vulnerable", _ts(t_ver)))
                    status, fixed_at, reopen = "Open", None, 1
                    t_start = t_ver + timedelta(days=rng.uniform(1, 6))
                    t_fixed = t_start + timedelta(days=max(.5, ttf * rng.uniform(.3, .7)))
                    continue
                reas.append((fid, scan_id, method, "Verified Fixed", risk, 0.0,
                             "Patched version confirmed" if method == "Manual" else "Not detected by monthly rescan",
                             who, _ts(t_ver)))
                hist.append((fid, prev, "Closed", who, None, _ts(t_ver)))
                status, closed_at = "Closed", _ts(t_ver)
                break
        # last time a scanner saw the finding
        if status == "Closed":
            i = bisect_left(scan_dates, datetime.fromisoformat(closed_at)) - 1
            last_seen = _ts(max(d0, scan_dates[max(i, 0)]))
        else:
            last_seen = _ts(scan_dates[-1])
            if assigned is None and rng.random() < .35:
                assigned = team
        upd.append((status, assigned, fixed_at, closed_at, reopen, last_seen,
                    closed_at or fixed_at or last_seen, fid))

    conn.executemany("UPDATE findings SET status = ?, assigned_to = ?, fixed_at = ?, closed_at = ?, "
                     "reopen_count = ?, last_seen = ?, updated_at = ? WHERE id = ?", upd)
    conn.executemany("INSERT INTO remediation_history (finding_id, from_status, to_status, changed_by, note, changed_at) "
                     "VALUES (?, ?, ?, ?, ?, ?)", hist)
    conn.executemany("INSERT INTO reassessments (finding_id, scan_id, method, result, score_before, score_after, "
                     "evidence, performed_by, performed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", reas)
    # scan statistics
    for sid, _d in scans:
        conn.execute("""UPDATE scans SET records_new = (SELECT COUNT(*) FROM findings WHERE scan_id = ?),
                               records_closed = (SELECT COUNT(*) FROM reassessments WHERE scan_id = ? AND result = 'Verified Fixed'),
                               records_reopened = (SELECT COUNT(*) FROM reassessments WHERE scan_id = ? AND result = 'Still Vulnerable')
                         WHERE id = ?""", (sid, sid, sid, sid))
    conn.execute("""UPDATE scans SET records_total = (SELECT COUNT(*) FROM findings f WHERE f.first_seen <= scans.imported_at
                         AND (f.closed_at IS NULL OR f.closed_at > scans.imported_at)),
                         notes = 'Scheduled scan'""")
    conn.execute("UPDATE assets SET last_scanned = (SELECT MAX(imported_at) FROM scans)")
    conn.execute("DELETE FROM scan_assets")
    backfill_scan_assets(conn)
    return {"history": len(hist), "reassessments": len(reas)}


def add_services(conn) -> None:
    conn.execute("""INSERT OR IGNORE INTO services (asset_id, port, protocol, service, discovered_at)
                    SELECT asset_id, port, COALESCE(protocol, 'tcp'), service, MIN(first_seen)
                      FROM findings WHERE port > 0 GROUP BY asset_id, port""")


def write_rescan_sample(conn, rng, path) -> int:
    """A follow-up scan of five servers: unfixed issues are still detected, most
    'Fixed' ones are gone (verified) and a few fixes failed (reopened)."""
    assets = [r[0] for r in conn.execute(
        """SELECT asset_id FROM findings WHERE status IN ('Fixed', 'Retest') AND port > 0
            GROUP BY asset_id ORDER BY COUNT(*) DESC, asset_id LIMIT 5""")]
    rows = conn.execute(
        f"""SELECT f.status, f.port, f.protocol, f.service, a.asset_tag, a.hostname, a.ip_address,
                   v.title, v.cve_id, v.vuln_ref, v.cvss_score, v.description, v.solution
              FROM findings f JOIN assets a ON a.id = f.asset_id JOIN vulnerabilities v ON v.id = f.vuln_id
             WHERE f.asset_id IN ({','.join('?' * len(assets))}) AND f.status != 'Closed'
             ORDER BY f.asset_id, f.id""", assets).fetchall()
    cols = ["asset_tag", "hostname", "ip_address", "vuln_ref", "title", "cve_id", "cvss_score", "port",
            "protocol", "service", "description", "solution", "source"]
    n = 0
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for r in rows:
            keep = rng.random() < .9 if r["status"] in ("Open", "In Progress") else rng.random() < .2
            if keep:
                n += 1
                w.writerow([r["asset_tag"], r["hostname"], r["ip_address"], r["vuln_ref"], r["title"],
                            r["cve_id"] or "", r["cvss_score"], r["port"], r["protocol"] or "tcp",
                            r["service"] or "", (r["description"] or "")[:300], r["solution"] or "",
                            "Rescan sample"])
    return n


def seed(conn, config, as_of: str | datetime | None = None) -> str:
    """Load the generated CSVs and simulate a year of remediation up to the reference date.

    The simulation clock stops at 18:00 UTC on the reference day (after that day's scan)."""
    from scripts.generate_dataset import as_of_datetime
    t0 = time.time()
    rng = random.Random(SEED)
    data_dir = config["DATA_DIR"]
    now = as_of_datetime(as_of or config.get("SEED_AS_OF")).replace(hour=18)
    conn.execute("PRAGMA synchronous = OFF")
    load_csvs(conn, data_dir, now)
    kev = load_kev(conn, data_dir, now)
    n = risk_engine.score_findings(conn, refresh=True, commit=False)
    stats = simulate(conn, rng, now)
    add_services(conn)
    assign_people(conn, rng, now)
    risk_engine.refresh_stats(conn)
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('baseline_scan_id', '1')")
    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('data_as_of', ?)", (now.strftime("%Y-%m-%d"),))
    bump_data_version(conn)
    conn.commit()
    refresh_reference_date(conn)          # read the new data as of its seed date from now on
    conn.execute("PRAGMA synchronous = NORMAL")
    conn.execute("ANALYZE")
    n_rescan = write_rescan_sample(conn, rng, os.path.join(data_dir, "samples", "rescan_sample.csv"))
    status = dict(conn.execute("SELECT status, COUNT(*) FROM findings GROUP BY status").fetchall())
    prio = dict(conn.execute("SELECT priority, COUNT(*) FROM findings GROUP BY priority ORDER BY priority").fetchall())
    return (f"Seeded {n:,} findings, {stats['history']:,} history events, {stats['reassessments']:,} reassessments "
            f"and {kev} KEV entries in {time.time() - t0:.0f}s.\nStatus: {status}\nPriority: {prio}\n"
            f"Rescan sample rows: {n_rescan}\nData as of {now:%Y-%m-%d}")
