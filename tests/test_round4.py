"""Final-round tests: offline assets, search fields, threat intelligence, data realism,
priority explanations, notifications and My work."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import database                                       # noqa: E402
from tests.test_improvements import DATA, csrf, login, make_app  # noqa: E402,F401

ROOT = os.path.dirname(DATA)


class NoExternalRequestTests(unittest.TestCase):
    """The browser must never load anything from outside the network (internal bank network)."""
    # attributes / CSS that make the browser fetch something by itself
    LOADERS = re.compile(r"""(?:src|href|action|poster|data)\s*=\s*["']\s*(?:https?:)?//|url\(\s*["']?\s*(?:https?:)?//"""
                         r"""|@import\s+["']?\s*(?:https?:)?//|fetch\(\s*["']\s*(?:https?:)?//""", re.I)

    def files(self):
        for folder, exts in (("templates", (".html",)), ("static/css", (".css",)), ("static/js", (".js",)),
                             ("static/vendor", (".css",))):
            for dirpath, _, names in os.walk(os.path.join(ROOT, folder)):
                for n in names:
                    if n.endswith(exts):
                        yield os.path.join(dirpath, n)

    def test_no_external_loads_in_templates_css_js(self):
        offenders = []
        for path in self.files():
            with open(path, encoding="utf-8") as fh:
                for no, line in enumerate(fh, 1):
                    for m in self.LOADERS.finditer(line):
                        # plain hyperlinks the user clicks are allowed (<a href>), nothing that loads itself
                        if not re.search(r"<a\b[^>]*$", line[:m.start()]):
                            offenders.append(f"{os.path.relpath(path, ROOT)}:{no}: {line.strip()[:90]}")
        self.assertEqual(offenders, [])

    def test_fonts_are_self_hosted(self):
        css = open(os.path.join(ROOT, "static", "vendor", "fonts", "fonts.css"), encoding="utf-8").read()
        for family in ("Inter", "JetBrains Mono"):
            self.assertIn(f"font-family: '{family}'", css)
        for url in re.findall(r"url\(([^)]+)\)", css):
            self.assertTrue(os.path.exists(os.path.join(ROOT, "static", "vendor", "fonts", url)), url)

    def test_csp_allows_only_self(self):
        app, tmp = make_app()
        try:
            csp = login(app).get("/").headers["Content-Security-Policy"]
        finally:
            tmp.cleanup()
        self.assertNotIn("http", csp)
        self.assertIn("font-src 'self'", csp)


def seed_search(app):
    """Four assets, three vulnerabilities, six findings and two scans with known values."""
    conn = database.connect(app.config["DATABASE"])
    assets = [  # tag, host, ip, type, class, os, role, privilege, function, env, crit, sens, exposure, edr, max, total, open, p1
        ("AST-90001", "web-prod-01", "10.1.0.10", "Web Server", "Server", "Ubuntu 22.04", "System Administrator",
         "Administrator", "Payments & Cards", "Production", 4, "Restricted", "Internet-facing", "Verified", 92.5, 300, 3, 2),
        ("AST-90002", "hr-lt-02", "10.2.0.20", "Laptop", "Endpoint", "Windows 11", "HR Officer",
         "Standard", "Human Resources", "Corporate / End-User", 2, "Confidential", "Internal", "Claimed", 55.0, 80, 2, 0),
        ("AST-90003", "dev-vm-03", "10.3.0.30", "Virtual Machine", "Server", "Debian 12", "Software Developer",
         "Elevated", "Software Development", "Development", 1, "Internal", "Isolated", "None", 30.0, 30, 1, 0),
        ("AST-90004", "dmz-proxy-04", "172.16.0.4", "Load Balancer", "Network", "F5 TMOS", "Contractor / Third Party",
         "Elevated", "Digital Channels", "Staging / Pre-Production", 3, "Public", "DMZ", "None", 0, 0, 0, 0),
    ]
    for t in assets:
        conn.execute("""INSERT INTO assets (asset_tag, hostname, ip_address, asset_type, device_class, operating_system,
                        owner_role, privilege_level, business_function, environment, criticality, data_sensitivity,
                        exposure, ctl_edr, max_risk, risk_total, open_findings, p1_findings, last_scanned)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, '2026-11-15 08:00:00')""", t)
    vulns = [  # ref, cve, title, vendor, product, cvss, sev, epss, published, kev, ransomware, maturity, cwe, open, assets
        ("CVE-2024-0001", "CVE-2024-0001", "Payment gateway remote code execution", "Acme", "PayGate", 9.8, "Critical",
         0.92, "2024-03-10", 1, "Known", "Active (KEV)", "CWE-94", 3, 2),
        ("CVE-2021-0002", "CVE-2021-0002", "Office macro spoofing", "Microsoft", "Office", 6.5, "Medium",
         0.04, "2021-06-01", 0, None, "Proof-of-Concept", "CWE-79", 2, 1),
        ("VSA-2025-00003", None, "Weak TLS configuration", "Generic", "TLS stack", 3.7, "Low",
         None, "2025-01-20", 0, None, "Unproven", "CWE-326", 1, 1),
    ]
    for t in vulns:
        conn.execute("""INSERT INTO vulnerabilities (vuln_ref, cve_id, title, vendor, product, cvss_score, severity, epss,
                        published, in_kev, kev_ransomware, exploit_maturity, cwe, open_findings, affected_assets, source)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, CASE WHEN ? IS NULL THEN 'Non-CVE' ELSE 'NVD' END)""",
                     t + (t[1],))
    a = {r[0]: r[1] for r in conn.execute("SELECT asset_tag, id FROM assets")}
    v = {r[0]: r[1] for r in conn.execute("SELECT vuln_ref, id FROM vulnerabilities")}
    findings = [  # asset, vuln, port, status, cvss, kev, risk, prio, team, due, first_seen, exception, review, gaps
        ("AST-90001", "CVE-2024-0001", 443, "Open", 9.8, 1, 92.5, "P1", None, "2020-01-01", "2026-11-03 10:00:00", None, None, 0),
        ("AST-90001", "CVE-2021-0002", 0, "In Progress", 6.5, 0, 78.0, "P1", "Server Operations", "2027-03-01",
         "2026-10-20 10:00:00", None, None, 1),
        ("AST-90001", "VSA-2025-00003", 8443, "Fixed", 3.7, 0, 61.0, "P2", "Network Operations", "2026-12-20",
         "2026-09-01 10:00:00", None, None, 0),
        ("AST-90002", "CVE-2024-0001", 0, "Open", 9.8, 1, 55.0, "P3", None, "2021-05-05", "2026-12-01 10:00:00", 1, None, 0),
        ("AST-90002", "CVE-2021-0002", 0, "Open", 6.5, 0, 40.0, "P3", "Endpoint Engineering", "2028-01-01",
         "2026-12-05 10:00:00", None, "Not re-detected", 0),
        ("AST-90003", "VSA-2025-00003", 22, "Closed", 3.7, 0, 30.0, "P4", "Server Operations", "2026-06-01",
         "2025-12-01 10:00:00", None, None, 0),
    ]
    for (tag, ref_, port, st, cvss, kev, risk, prio, team, due, seen, exc, review, gaps) in findings:
        conn.execute("""INSERT INTO findings (asset_id, vuln_id, port, status, cvss_score, is_kev, risk_score, priority,
                        assigned_to, due_date, first_seen, exception_id, exception_until, review_flag, gaps,
                        closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, CASE WHEN ? = 'Closed' THEN '2026-07-01' END)""",
                     (a[tag], v[ref_], port, st, cvss, kev, risk, prio, team, due, seen, exc,
                      "2027-01-31" if exc else None, review, gaps, st))
    conn.execute("""INSERT INTO scans (name, scan_type, source, filename, imported_by, imported_at, records_total,
                    records_new, records_closed, records_review) VALUES
                    ('Lab baseline', 'baseline', 'OpenVAS', 'openvas_baseline.xml', 'analyst', '2026-12-09 07:30:00', 59, 59, 0, 0),
                    ('Lab rescan', 'rescan', 'OpenVAS', 'openvas_rescan.xml', 'admin', '2026-12-09 10:05:00', 53, 0, 4, 2)""")
    conn.commit()
    conn.close()


class SearchFieldTests(unittest.TestCase):
    """Every field on every page: natural words, numbers, comparisons, ranges and clear errors."""

    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()
        seed_search(cls.app)
        cls.c = login(cls.app)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_scope(self, scope, q):
        from core import search
        from routes.assets import asset_filters
        from routes.findings import build_filters
        from routes.imports import scan_filters
        from routes.vulnerabilities import vuln_filters
        build, table, key = {"findings": (build_filters, "findings f", "f.id"),
                             "assets": (asset_filters, "assets", "hostname"),
                             "vulnerabilities": (vuln_filters, "vulnerabilities", "vuln_ref"),
                             "scans": (scan_filters, "scans", "name")}[scope]
        with self.app.test_request_context():
            where, params = build({"q": q})
            if isinstance(where, list):
                where = ("WHERE " + " AND ".join(where)) if where else ""
            conn = database.connect(self.app.config["DATABASE"])
            if scope == "findings":
                sql = f"SELECT a.hostname || '/' || v.vuln_ref FROM {table} JOIN assets a ON a.id = f.asset_id " \
                      f"JOIN vulnerabilities v ON v.id = f.vuln_id {where}"
            else:
                sql = f"SELECT {key} FROM {table} {where}"
            rows = {r[0] for r in conn.execute(sql, params)}
            conn.close()
        query = search.parse(q, search.SCOPES[scope])
        search.conditions(query, scope)
        return rows, query

    def check(self, scope, q, expected):
        rows, query = self.run_scope(scope, q)
        self.assertEqual(query.errors, [], f"{scope} {q}")
        self.assertEqual(rows, set(expected), f"{scope} {q}")

    def test_every_help_example_is_valid_on_its_page(self):
        from core import search
        pages = {"findings": "/findings/", "assets": "/assets/", "vulnerabilities": "/vulnerabilities/",
                 "scans": "/import/"}
        for scope, fields in search.SCOPES.items():
            html = self.c.get(pages[scope]).text
            for name, f in fields.items():
                term = f"{name}:{f.example}"
                self.assertIn(f'data-insert="{term}"'.replace(">", "&gt;").replace("<", "&lt;"), html,
                              f"{scope} help menu lacks {term}")
                rows, query = self.run_scope(scope, term)
                self.assertEqual(query.errors, [], f"{scope} {term}")
                self.assertEqual(query.applied, [(name, f.example)], f"{scope} {term}")
                r = self.c.get(pages[scope], query_string={"q": term})
                self.assertEqual(r.status_code, 200, f"{scope} {term}")
                self.assertNotIn("Ignored", r.text, f"{scope} {term}")

    def test_every_typed_field_explains_a_bad_value(self):
        from core import search
        for scope, fields in search.SCOPES.items():
            for name in fields:
                if name in ("asset", "host", "owner", "function", "type", "os", "site", "title", "vendor",
                            "product", "category", "team", "person", "name", "source", "by", "ref", "cve") \
                        and not (scope == "scans" and name == "type") \
                        and not (scope == "vulnerabilities" and name == "source"):
                    continue                                     # free-text fields accept anything
                rows, query = self.run_scope(scope, f"{name}:@@bad@@")
                self.assertTrue(query.errors, f"{scope} {name}")
                self.assertIn(f"Ignored {name}:@@bad@@ — {name} accepts", query.errors[0], f"{scope} {name}")
                self.assertEqual(query.applied, [])

    def test_asset_fields(self):
        S = "assets"
        self.check(S, "environment:prod", {"web-prod-01"})
        self.check(S, "env:Development", {"dev-vm-03"})
        self.check(S, "env:staging", {"dmz-proxy-04"})
        self.check(S, "privilege:admin", {"web-prod-01"})
        self.check(S, "privilege:ELEVATED", {"dev-vm-03", "dmz-proxy-04"})
        self.check(S, "sensitivity:restricted", {"web-prod-01"})
        self.check(S, "sensitivity:conf", {"hr-lt-02"})
        self.check(S, "owner_role:hr", {"hr-lt-02"})
        self.check(S, "owner_role:contractor", {"dmz-proxy-04"})
        self.check(S, "role:admin", {"web-prod-01"})
        for q in ("criticality:critical", "criticality:4", "criticality:Crit"):
            self.check(S, q, {"web-prod-01"})
        self.check(S, "criticality:low", {"dev-vm-03"})
        self.check(S, "criticality:high..critical", {"web-prod-01", "dmz-proxy-04"})
        self.check(S, "criticality:3-4", {"web-prod-01", "dmz-proxy-04"})
        self.check(S, "criticality:>=medium", {"web-prod-01", "hr-lt-02", "dmz-proxy-04"})
        self.check(S, "criticality:<3", {"hr-lt-02", "dev-vm-03"})
        self.check(S, "exposure:internet", {"web-prod-01"})
        self.check(S, "exposure:exposed", {"web-prod-01", "dmz-proxy-04"})
        self.check(S, "exposure:dmz", {"dmz-proxy-04"})
        self.check(S, "edr:verified", {"web-prod-01"})
        self.check(S, "type:server", {"web-prod-01", "dev-vm-03"})
        self.check(S, "os:windows", {"hr-lt-02"})
        self.check(S, "ip:10.", {"web-prod-01", "hr-lt-02", "dev-vm-03"})
        self.check(S, "function:payments", {"web-prod-01"})
        self.check(S, "risk:>80", {"web-prod-01"})
        self.check(S, "risk:50..60", {"hr-lt-02"})
        self.check(S, "findings:>=2", {"web-prod-01", "hr-lt-02"})
        self.check(S, "p1:>0", {"web-prod-01"})
        self.check(S, "total:>100", {"web-prod-01"})
        self.check(S, "last_scanned:2026-11", {"web-prod-01", "hr-lt-02", "dev-vm-03", "dmz-proxy-04"})
        self.check(S, "asset:AST-90002", {"hr-lt-02"})
        _, q = self.run_scope(S, "criticality:huge")
        self.assertEqual(q.errors, ["Ignored criticality:huge — criticality accepts low, medium, high, critical or 1–4."])

    def test_finding_fields(self):
        S = "findings"
        self.check(S, "environment:prod", {"web-prod-01/CVE-2024-0001", "web-prod-01/CVE-2021-0002",
                                            "web-prod-01/VSA-2025-00003"})
        self.check(S, "criticality:medium", {"hr-lt-02/CVE-2024-0001", "hr-lt-02/CVE-2021-0002"})
        self.check(S, "risk:>80", {"web-prod-01/CVE-2024-0001"})
        self.check(S, "risk:60..80", {"web-prod-01/CVE-2021-0002", "web-prod-01/VSA-2025-00003"})
        self.check(S, "risk:<=30", {"dev-vm-03/VSA-2025-00003"})
        self.check(S, "cvss:>=9", {"web-prod-01/CVE-2024-0001", "hr-lt-02/CVE-2024-0001"})
        self.check(S, "cvss:6.5", {"web-prod-01/CVE-2021-0002", "hr-lt-02/CVE-2021-0002"})
        self.check(S, "epss:>0.5", {"web-prod-01/CVE-2024-0001", "hr-lt-02/CVE-2024-0001"})
        self.check(S, "epss:>50%", {"web-prod-01/CVE-2024-0001", "hr-lt-02/CVE-2024-0001"})
        self.check(S, "due:<2026-12-31", {"web-prod-01/CVE-2024-0001", "web-prod-01/VSA-2025-00003",
                                          "hr-lt-02/CVE-2024-0001", "dev-vm-03/VSA-2025-00003"})
        self.check(S, "due:2026-12", {"web-prod-01/VSA-2025-00003"})
        self.check(S, "first_seen:2026-12", {"hr-lt-02/CVE-2024-0001", "hr-lt-02/CVE-2021-0002"})
        self.check(S, "first_seen:2026-10-01..2026-11-30", {"web-prod-01/CVE-2024-0001", "web-prod-01/CVE-2021-0002"})
        self.check(S, "team:server", {"web-prod-01/CVE-2021-0002", "dev-vm-03/VSA-2025-00003"})
        self.check(S, "assigned:no", {"web-prod-01/CVE-2024-0001", "hr-lt-02/CVE-2024-0001"})
        self.check(S, "overdue:yes", {"web-prod-01/CVE-2024-0001"})       # the other past-due one is accepted
        self.check(S, "accepted:yes", {"hr-lt-02/CVE-2024-0001"})
        self.check(S, "review:yes", {"hr-lt-02/CVE-2021-0002"})
        self.check(S, "gaps:yes", {"web-prod-01/CVE-2021-0002"})
        self.check(S, "priority:p1", {"web-prod-01/CVE-2024-0001", "web-prod-01/CVE-2021-0002"})
        self.check(S, "priority:critical,high", {"web-prod-01/CVE-2024-0001", "web-prod-01/CVE-2021-0002",
                                                 "web-prod-01/VSA-2025-00003"})
        self.check(S, "status:open,fixed", {"web-prod-01/CVE-2024-0001", "web-prod-01/VSA-2025-00003",
                                            "hr-lt-02/CVE-2024-0001", "hr-lt-02/CVE-2021-0002"})
        self.check(S, "status:in-progress", {"web-prod-01/CVE-2021-0002"})
        self.check(S, "severity:low", {"web-prod-01/VSA-2025-00003", "dev-vm-03/VSA-2025-00003"})
        self.check(S, "kev:yes", {"web-prod-01/CVE-2024-0001", "hr-lt-02/CVE-2024-0001"})
        self.check(S, "port:8000..9000", {"web-prod-01/VSA-2025-00003"})
        self.check(S, "exposure:internet privilege:admin owner_role:sysadmin sensitivity:restricted priority:p1 "
                      "kev:yes", {"web-prod-01/CVE-2024-0001"})
        self.check(S, "vendor:microsoft published:2021", {"web-prod-01/CVE-2021-0002", "hr-lt-02/CVE-2021-0002"})
        self.check(S, "exploitation:kev cwe:94", {"web-prod-01/CVE-2024-0001", "hr-lt-02/CVE-2024-0001"})
        self.check(S, "closed:2026-07", {"dev-vm-03/VSA-2025-00003"})
        self.check(S, "id:1", {"web-prod-01/CVE-2024-0001"})
        self.check(S, "id:VLN-000001", {"web-prod-01/CVE-2024-0001"})

    def test_vulnerability_fields(self):
        S = "vulnerabilities"
        self.check(S, "vendor:micro", {"CVE-2021-0002"})
        self.check(S, "published:>=2024", {"CVE-2024-0001", "VSA-2025-00003"})
        self.check(S, "published:<2024-03-10", {"CVE-2021-0002"})
        self.check(S, "published:2024-03-10", {"CVE-2024-0001"})
        self.check(S, "cvss:>=9", {"CVE-2024-0001"})
        self.check(S, "cvss:3..7", {"CVE-2021-0002", "VSA-2025-00003"})
        self.check(S, "epss:<0.1", {"CVE-2021-0002"})
        self.check(S, "exploitation:poc", {"CVE-2021-0002"})
        self.check(S, "ransomware:known", {"CVE-2024-0001"})
        self.check(S, "source:non-cve", {"VSA-2025-00003"})
        self.check(S, "findings:>1", {"CVE-2024-0001", "CVE-2021-0002"})
        self.check(S, "assets:2", {"CVE-2024-0001"})
        self.check(S, "title:macro", {"CVE-2021-0002"})
        self.check(S, "severity:critical,low", {"CVE-2024-0001", "VSA-2025-00003"})

    def test_scan_fields(self):
        S = "scans"
        self.check(S, "type:rescan", {"Lab rescan"})
        self.check(S, "imported:2026-12-09", {"Lab baseline", "Lab rescan"})
        self.check(S, "fixed:>0", {"Lab rescan"})
        self.check(S, "review:2", {"Lab rescan"})
        self.check(S, "records:>55", {"Lab baseline"})
        self.check(S, "by:admin", {"Lab rescan"})
        html = self.c.get("/import/", query_string={"q": "type:rescan"}).text
        self.assertIn("Lab rescan", html)
        self.assertNotIn("Lab baseline", html)

    def test_messages_on_the_page(self):
        html = self.c.get("/findings/", query_string={"q": "criticality:huge risk:>80 criticalty:high"}).text
        self.assertIn("Ignored criticality:huge — criticality accepts low, medium, high, critical or 1–4.", html)
        self.assertIn("is not a search field. Did you mean criticality:?", html)
        self.assertIn("risk: &gt;80", html)                       # the valid term still applies
        html = self.c.get("/assets/", query_string={"q": "overdue:yes"}).text
        self.assertIn("Not a field on this page", html)

    def test_global_search(self):
        def groups(q):
            html = self.c.get("/search", query_string={"q": q}).text
            return html, {s for s in ("findings", "assets", "vulnerabilities", "scans") if f'id="{s}"' in html}
        html, g = groups("risk:>80")                              # findings and assets both have risk
        self.assertEqual(g, {"findings", "assets"})
        self.assertIn("web-prod-01", html)
        html, g = groups("overdue:yes")
        self.assertEqual(g, {"findings"})
        self.assertIn("Assets not searched", html)
        html, g = groups("vendor:microsoft")
        self.assertEqual(g, {"findings", "vulnerabilities"})
        html, g = groups("type:rescan")
        self.assertIn("scans", g)
        html, g = groups("criticality:huge env:prod")
        self.assertIn("criticality accepts low, medium, high, critical or 1–4", html)
        self.assertEqual(html.count("criticality accepts"), 1)     # reported once, not per section
        # the top bar's help menu lists every field of every page
        from core import search
        top = self.c.get("/").text
        for name in search.ALL_FIELDS:
            self.assertIn(f'data-insert="{name}:', top, name)


def seed_intel(app):
    """Three catalogue CVEs with one open finding each, as a scan would have left them."""
    from core import risk_engine
    conn = database.connect(app.config["DATABASE"])
    conn.execute("""INSERT INTO assets (asset_tag, hostname, ip_address, asset_type, device_class, operating_system,
                    environment, criticality, data_sensitivity, exposure) VALUES
                    ('AST-1', 'dc-01', '10.0.0.1', 'Domain Controller', 'Server', 'Windows Server 2019',
                     'Production', 4, 'Restricted', 'Internal')""")
    for cve in ("CVE-2020-1472", "CVE-2021-30858", "CVE-2026-20671"):
        conn.execute("""INSERT INTO vulnerabilities (vuln_ref, cve_id, title, cvss_score, severity, source, intel_status)
                        VALUES (?, ?, ?, 5.0, 'Medium', 'NVD', 'Pending')""", (cve, cve, cve))
        conn.execute("""INSERT INTO findings (asset_id, vuln_id, port, status, first_seen)
                        VALUES (1, (SELECT id FROM vulnerabilities WHERE cve_id = ?), 0, 'Open', '2026-12-01 10:00:00')""",
                     (cve,))
    risk_engine.score_findings(conn, refresh=True)
    conn.commit()
    conn.close()


class ThreatIntelTests(unittest.TestCase):
    """Feed cards: sync time, source, loaded / changed / rescored, result; NVD update check;
    full KEV catalogue with ransomware use; EPSS snapshot dates; CWE names."""

    def setUp(self):
        self.app, self.tmp = make_app(FEEDS_ONLINE=False)
        seed_intel(self.app)
        self.c = login(self.app, "analyst", "Analyst@123")
        self.conn = database.connect(self.app.config["DATABASE"])

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def post(self, url, json=True):
        headers = {"Accept": "application/json"} if json else {}
        return self.c.post(url, data={"csrf_token": csrf(self.c, "/intel/")}, headers=headers)

    def feed(self, name):
        from core.enrichment import feed_status
        return feed_status(self.conn, name)

    def test_snapshots_are_complete(self):
        import json
        kev = json.load(open(os.path.join(DATA, "kev_snapshot.json"), encoding="utf-8"))
        self.assertGreater(len(kev["vulnerabilities"]), 1000)          # the full CISA catalogue
        self.assertEqual(kev["count"], len(kev["vulnerabilities"]))
        self.assertTrue(all(v.get("knownRansomwareCampaignUse") in ("Known", "Unknown") for v in kev["vulnerabilities"]))
        epss = json.load(open(os.path.join(DATA, "epss_snapshot.json"), encoding="utf-8"))
        self.assertRegex(epss["model_date"], r"^\d{4}-\d{2}-\d{2}$")
        cat = json.load(open(os.path.join(DATA, "cve_catalog.json"), encoding="utf-8"))
        self.assertTrue({c["cve_id"] for c in cat} <= set(epss["scores"]))

    def test_kev_sync_records_ransomware_and_card_statistics(self):
        r = self.post("/intel/sync-kev")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["started"])
        f = self.feed("kev")
        self.assertEqual(f["live"], 0)                                 # FEEDS_ONLINE=0: snapshot only
        self.assertIn("offline snapshot", f["source"])
        self.assertGreater(f["loaded"], 1000)
        self.assertEqual(f["changed"], 2)                              # Zerologon and the WebKit CVE
        self.assertEqual(f["rescored"], 2)
        self.assertIn("2 in your catalogue", f["result"])
        self.assertEqual(self.conn.execute("SELECT kev_ransomware FROM vulnerabilities WHERE cve_id = 'CVE-2020-1472'")
                         .fetchone()[0], "Known")
        page = self.c.get("/intel/").text
        self.assertIn("Offline snapshot", page)
        self.assertIn('data-tip="CISA: known to be used in ransomware campaigns">Known', page)
        # a second run changes nothing and says so
        self.post("/intel/sync-kev")
        self.assertEqual((self.feed("kev")["changed"], self.feed("kev")["rescored"]), (0, 0))

    def test_epss_uses_the_snapshot_model_date(self):
        self.post("/intel/sync-epss")
        f = self.feed("epss")
        self.assertEqual((f["loaded"] >= 3, f["changed"], f["rescored"]), (True, 3, 3))
        self.assertRegex(f["result"], r"EPSS model of \d{4}-\d{2}-\d{2}")
        self.assertRegex(f["synced"], r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}")
        dates = {r[0] for r in self.conn.execute("SELECT epss_date FROM vulnerabilities")}
        self.assertTrue(all(re.match(r"^\d{4}-\d{2}-\d{2}$", d) for d in dates), dates)
        self.assertNotIn("not synced", self.c.get("/intel/").text)

    def test_nvd_update_check_offline(self):
        self.post("/intel/sync-nvd")                                   # enrich the three pending CVEs first
        self.assertEqual(self.feed("nvd")["changed"], 3)
        self.post("/intel/check-nvd-updates")
        f = self.feed("nvd_updates")
        self.assertEqual(f["changed"], 0)
        self.assertRegex(f["result"], r"^All 3 CVEs are up to date\. .*0 changed")
        # NVD re-scored a CVE after it was loaded: the check finds it, updates CVSS and rescores
        self.conn.execute("UPDATE vulnerabilities SET cvss_score = 1.0, nvd_modified = '2020-01-01' "
                          "WHERE cve_id = 'CVE-2020-1472'")
        self.conn.commit()
        self.post("/intel/check-nvd-updates")
        f = self.feed("nvd_updates")
        self.assertEqual((f["loaded"], f["changed"], f["rescored"]), (1, 1, 1))
        self.assertIn("1 changed", f["result"])
        row = self.conn.execute("SELECT v.cvss_score, f.cvss_score FROM vulnerabilities v JOIN findings f "
                                "ON f.vuln_id = v.id WHERE v.cve_id = 'CVE-2020-1472'").fetchone()
        self.assertNotEqual(row[0], 1.0)
        self.assertEqual(row[1], row[0])                               # the finding was rescored with it

    def test_nvd_update_check_asks_for_the_modified_window(self):
        from datetime import datetime, timedelta, timezone
        from core import enrichment
        urls = []

        def fake(url, timeout, headers=None):
            urls.append(url)
            return {"totalResults": 1, "vulnerabilities": [{"cve": {
                "id": "CVE-2020-1472", "lastModified": "2026-12-01T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "Netlogon elevation of privilege."}],
                "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
                    "baseScore": 10.0, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}]},
                "weaknesses": [{"source": "nvd@nist.gov", "description": [{"lang": "en", "value": "CWE-330"}]}]}},
                {"cve": {"id": "CVE-1999-0001"}}]}
        orig = enrichment._fetch_json
        enrichment._fetch_json = fake
        try:
            now = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
            with self.app.app_context():
                out = enrichment.check_nvd_updates(self.conn, self.app.config, online=True, now=now)
        finally:
            enrichment._fetch_json = orig
        self.assertIn("lastModStartDate=2026-08-12T12%3A00%3A00.000Z", urls[0])   # 120 days back at most
        self.assertIn("lastModEndDate=2026-12-10T12%3A00%3A00.000Z", urls[0])
        self.assertEqual((out["modified"], out["changed"], out["rescored"]), (1, 1, 1))   # CVE-1999-0001 is not ours
        v = self.conn.execute("SELECT cvss_score, cwe, cvss_origin FROM vulnerabilities WHERE cve_id = 'CVE-2020-1472'").fetchone()
        self.assertEqual(tuple(v), (10.0, "CWE-330", "NIST"))
        self.assertEqual(self.feed("nvd_updates")["live"], 1)
        self.assertEqual(self.conn.execute("SELECT value FROM settings WHERE key = 'nvd_last_check'").fetchone()[0],
                         "2026-12-10 12:00:00")

    def test_feed_cards_fragment_and_plain_form_post(self):
        r = self.c.post("/intel/sync-kev", data={"csrf_token": csrf(self.c, "/intel/")})
        self.assertEqual(r.status_code, 302)                           # no JavaScript: back to the page
        frag = self.c.get("/intel/feeds").text
        self.assertEqual(frag.count('class="card-x card-body-x h-100 d-flex flex-column feed-card"'), 4)
        for label in ("Last sync", "Source", "Records loaded", "Records changed", "Findings rescored"):
            self.assertEqual(frag.count(f"<dt>{label}</dt>"), 4, label)
        self.assertIn("known-exploited CVEs loaded", frag)
        self.assertIn("No run yet.", frag)
        status = self.c.get("/intel/status").get_json()
        self.assertEqual(set(status), {"kev", "epss", "nvd", "nvd_updates"})

    def test_viewer_sees_cards_without_buttons(self):
        v = login(self.app, "viewer", "Viewer@123")
        page = v.get("/intel/").text
        self.assertIn("feed-card", page)
        self.assertNotIn("Check for updates", page)
        self.assertEqual(v.post("/intel/check-nvd-updates", data={"csrf_token": csrf(v, "/intel/")}).status_code, 403)

    def test_cwe_names_and_epss_table_layout(self):
        self.post("/intel/sync-nvd")
        self.conn.execute("UPDATE vulnerabilities SET cwe = 'CWE-79', open_findings = 1")
        self.conn.execute("UPDATE vulnerabilities SET epss = 0.5")
        self.conn.commit()
        page = self.c.get("/intel/").text
        self.assertIn("CWE-79</span> · Cross-site Scripting", page)
        self.assertIn('<div class="table-wrap"><table class="table-x compact epss-table">', page)


class PriorityExplanationTests(unittest.TestCase):
    """Every P1-P4 badge explains itself with the model's own thresholds and SLAs."""

    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()
        seed_search(cls.app)
        cls.c = login(cls.app)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_badges_carry_the_band_and_sla(self):
        page = self.c.get("/findings/").text
        self.assertIn('data-tip="P1 · Critical: risk score ≥ 75, fix within 7 days"', page)
        self.assertIn("P3 · Medium: risk score 50 to below 60, fix within 60 days", page)
        model = self.c.get("/risk-model").text                       # the bands line shows all four badges
        for text in ("P2 · High: risk score 60 to below 75, fix within 30 days",
                     "P4 · Low: risk score below 50, fix within 90 days"):
            self.assertIn(f'data-tip="{text}"', model)

    def test_tooltips_follow_the_saved_model(self):
        conn = database.connect(self.app.config["DATABASE"])
        conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('band_P1', '80'), ('sla_P1', '5')")
        conn.commit()
        conn.close()
        try:
            self.assertIn("P1 · Critical: risk score ≥ 80, fix within 5 days", self.c.get("/findings/").text)
        finally:
            conn = database.connect(self.app.config["DATABASE"])
            conn.execute("DELETE FROM settings WHERE key IN ('band_P1', 'sla_P1')")
            conn.commit()
            conn.close()

    def test_findings_links_to_how_priority_works(self):
        page = self.c.get("/findings/").text
        self.assertIn('href="/risk-model#priority-bands"', page)
        self.assertIn("How priority works", page)
        self.assertIn('id="priority-bands"', self.c.get("/risk-model").text)


class NotificationTests(unittest.TestCase):
    """The bell: assignments, SLA due soon / breached, risk acceptances, finished refreshes."""

    def setUp(self):
        from core import notifications
        notifications._synced.clear()
        self.app, self.tmp = make_app(FEEDS_ONLINE=False)
        seed_search(self.app)
        self.admin = login(self.app)
        self.analyst = login(self.app, "analyst", "Analyst@123")
        self.conn = database.connect(self.app.config["DATABASE"])

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def titles(self, client):
        from core import notifications
        notifications._synced.clear()
        return client.get("/notifications/menu").text

    def assign(self, fid, person, client=None, team="Server Operations"):
        client = client or self.admin
        return client.post(f"/findings/{fid}/assign", data={"csrf_token": csrf(client, f"/findings/{fid}"),
                                                             "assigned_to": team, "assignee": person})

    def test_assignment_notifies_the_person(self):
        r = self.assign(2, "analyst")
        self.assertEqual(r.status_code, 302)
        row = self.conn.execute("SELECT assigned_to, assignee FROM findings WHERE id = 2").fetchone()
        self.assertEqual(tuple(row), ("Server Operations", "analyst"))
        menu = self.titles(self.analyst)
        self.assertIn("VLN-000002 was assigned to you by admin", menu)
        self.assertNotIn("assigned to you", self.titles(self.admin))
        # assigning yourself makes no notification; viewers cannot be assigned
        self.assign(5, "analyst", self.analyst)
        self.assertNotIn("VLN-000005 was assigned", self.titles(self.analyst))
        self.assign(6, "viewer")
        self.assertIsNone(self.conn.execute("SELECT assignee FROM findings WHERE id = 6").fetchone()[0])
        self.assertIn('<i class="bi bi-person"></i> analyst', self.admin.get("/findings/").text)
        listed = set(re.findall(r'data-href="/findings/(\d+)"', self.admin.get("/findings/?q=person:analyst").text))
        self.assertEqual(listed, {"2", "5"})

    def test_sla_due_soon_and_breached(self):
        from datetime import date, timedelta
        soon = (date.today() + timedelta(days=2)).isoformat()
        late = (date.today() - timedelta(days=1)).isoformat()
        far = (date.today() + timedelta(days=30)).isoformat()
        self.conn.execute("UPDATE findings SET assignee = 'analyst', due_date = ? WHERE id = 2", (soon,))
        self.conn.execute("UPDATE findings SET assignee = 'analyst', due_date = ? WHERE id = 5", (late,))
        self.conn.execute("UPDATE findings SET assignee = 'analyst', due_date = ? WHERE id = 1", (far,))
        self.conn.commit()
        menu = self.titles(self.analyst)
        self.assertIn("VLN-000002 is due in 2 days", menu)
        self.assertIn(f"VLN-000005 breached its SLA on {late}", menu)
        self.assertIn("1 of your findings are past their SLA", menu)
        self.assertNotIn("VLN-000001", menu)
        # each reminder once, however often the bell is opened
        self.titles(self.analyst)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM notifications WHERE username = 'analyst' "
                                           "AND kind = 'sla_due'").fetchone()[0], 1)

    def test_risk_acceptance_pending_and_expiring(self):
        from datetime import date, timedelta
        from core.exceptions import decide, request as exc_request
        eid = exc_request(self.conn, 2, "Compensating firewall rule until the vendor patch ships.",
                          (date.today() + timedelta(days=5)).isoformat(), "analyst", approver="admin")
        self.assertIn("Risk acceptance for VLN-000002 awaits your approval", self.titles(self.admin))
        decide(self.conn, eid, True, "admin", "ok")
        self.assertIn(f"Risk acceptance for VLN-000002 expires {(date.today() + timedelta(days=5)).isoformat()}",
                      self.titles(self.analyst))

    def test_finished_refresh_notifies_who_started_it(self):
        self.analyst.post("/intel/sync-epss", data={"csrf_token": csrf(self.analyst, "/intel/")},
                          headers={"Accept": "application/json"})
        menu = self.titles(self.analyst)
        self.assertIn("EPSS refresh finished", menu)
        self.assertNotIn("EPSS refresh finished", self.titles(self.admin))

    def test_count_open_and_mark_read(self):
        self.assign(2, "analyst")
        self.assertIn('class="bell-count">', self.analyst.get("/").text)
        self.assertGreaterEqual(self.analyst.get("/notifications/count").get_json()["unread"], 1)
        nid = self.conn.execute("SELECT id FROM notifications WHERE username = 'analyst' AND kind = 'assigned'").fetchone()[0]
        r = self.analyst.get(f"/notifications/{nid}/open")
        self.assertEqual(r.headers["Location"], "/findings/2")
        self.assertIsNotNone(self.conn.execute("SELECT read_at FROM notifications WHERE id = ?", (nid,)).fetchone()[0])
        self.assertEqual(self.admin.get(f"/notifications/{nid}/open").headers["Location"], "/notifications/")  # not theirs
        r = self.analyst.post("/notifications/read", data={"csrf_token": csrf(self.analyst)},
                              headers={"Accept": "application/json"})
        self.assertEqual(r.get_json()["unread"], 0)
        page = self.analyst.get("/notifications/").text
        self.assertNotIn("bell-item unread", page)
        self.assertNotIn("Mark all read", page)

    def test_bulk_assign_keeps_or_sets_the_person(self):
        self.conn.execute("UPDATE findings SET assignee = 'admin' WHERE id = 4")
        self.conn.commit()
        tok = csrf(self.admin, "/findings/")
        self.admin.post("/findings/bulk", data={"csrf_token": tok, "action": "assign", "ids": ["4", "5"],
                                                "assigned_to": "Network Operations", "assignee": "__keep__"})
        rows = dict(self.conn.execute("SELECT id, assignee FROM findings WHERE id IN (4, 5)").fetchall())
        self.assertEqual(rows, {4: "admin", 5: None})
        self.admin.post("/findings/bulk", data={"csrf_token": tok, "action": "assign", "ids": ["4", "5"],
                                                "assigned_to": "Network Operations", "assignee": "analyst"})
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM findings WHERE assignee = 'analyst'").fetchone()[0], 2)
        self.assertIn("VLN-000005 was assigned to you", self.titles(self.analyst))


class MyWorkAndEmptyStateTests(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp = make_app()

    def tearDown(self):
        self.tmp.cleanup()

    def test_my_work_lists_own_findings(self):
        from datetime import date, timedelta
        seed_search(self.app)
        conn = database.connect(self.app.config["DATABASE"])
        conn.execute("UPDATE findings SET assignee = 'analyst' WHERE id IN (1, 2, 5)")
        conn.execute("UPDATE findings SET due_date = ? WHERE id = 5", ((date.today() + timedelta(days=3)).isoformat(),))
        conn.commit()
        conn.close()
        page = login(self.app, "analyst", "Analyst@123").get("/").text
        self.assertIn('id="my-work"', page)
        stats = re.findall(r"<b>(\d+)</b><span>([^<]+)</span>", page)
        self.assertEqual(dict((label, int(n)) for n, label in stats),
                         {"Assigned to me": 3, "Due within 7 days": 1, "Overdue": 1, "P1": 2})
        self.assertIn("VLN-000001", page.split('id="my-work"')[1].split("</table>")[0])
        self.assertNotIn("VLN-000004", page.split('id="my-work"')[1].split("</table>")[0])
        self.assertIn("Nothing is assigned to you", login(self.app).get("/").text)
        self.assertNotIn('id="my-work"', login(self.app, "viewer", "Viewer@123").get("/").text)

    def test_empty_database_shows_empty_states(self):
        c = login(self.app)
        for url, text in (("/", "No active findings."), ("/intel/", "None of the CISA KEV CVEs are in your estate."),
                          ("/remediation/", "No active findings for these filters."),
                          ("/reports/executive", "No assets with active findings."),
                          ("/notifications/", "all caught up")):
            r = c.get(url)
            self.assertEqual(r.status_code, 200, url)
            self.assertIn(text, r.text, url)


class DataRealismTests(unittest.TestCase):
    """CVEs sit only on assets that run an affected product, with NVD's primary score."""

    @classmethod
    def setUpClass(cls):
        import json
        import random
        from scripts import generate_dataset as gen
        cls.gen = gen
        saved = (gen.N_ASSETS, gen.N_FINDINGS)
        gen.N_ASSETS, gen.N_FINDINGS = 2500, 60_000
        try:
            rng = random.Random(gen.SEED)
            today = gen.as_of_datetime("2026-12-09")
            cls.assets = gen.gen_assets(rng)
            cls.vulns = gen.gen_vulnerabilities(rng, today)
            findings = gen.gen_findings(rng, cls.assets, cls.vulns, gen.gen_scans(today))
        finally:
            gen.N_ASSETS, gen.N_FINDINGS = saved
        cls.by_tag = {a["asset_tag"]: a for a in cls.assets}
        cls.by_ref = {v["vuln_ref"]: v for v in cls.vulns}
        cls.cve_findings = [(cls.by_tag[f[0]], cls.by_ref[f[1]]) for f in findings if cls.by_ref[f[1]]["source"] == "NVD"]
        with open(os.path.join(DATA, "cve_catalog.json"), encoding="utf-8") as fh:
            cls.catalog = {c["cve_id"]: c for c in json.load(fh)}

    # operating system each OS-level product needs (independent of the generator's tags)
    OS_OF = {"microsoft:windows_11_24h2": "Windows 11 24H2", "microsoft:windows_11_23h2": "Windows 11 23H2",
             "microsoft:windows_server_2016": "Windows Server 2016", "microsoft:windows_server_2019": "Windows Server 2019",
             "microsoft:windows_server_2022": "Windows Server 2022", "microsoft:windows_server_2025": "Windows Server 2025",
             "apple:macos": "macOS", "apple:iphone_os": ("iOS", "iPadOS"), "google:android": "Android",
             "canonical:ubuntu_linux": "Ubuntu", "debian:debian_linux": "Debian",
             "cisco:ios_xe": "Cisco IOS XE", "paloaltonetworks:pan-os": "PAN-OS", "fortinet:fortios": "FortiOS"}

    def test_every_cve_finding_is_on_an_asset_running_an_affected_product(self):
        self.assertGreater(len(self.cve_findings), 5000)
        wrong = []
        for a, v in self.cve_findings:
            c = self.catalog[v["cve_id"]]
            products = c.get("products") or [f"{c['vendor']}:{c['product']}"]
            if not set(v["_tags"]) & a["_tags"]:
                wrong.append(f"{v['cve_id']} on {a['asset_type']} ({a['operating_system']})")
                continue
            os_level = [self.OS_OF[p] for p in products if p in self.OS_OF]
            app_level = [p for p in products if p not in self.OS_OF]
            if os_level and not app_level:       # an OS vulnerability needs that operating system
                names = [n for o in os_level for n in ((o,) if isinstance(o, str) else o)]
                if not any(a["operating_system"].startswith(n) for n in names):
                    wrong.append(f"{v['cve_id']} ({', '.join(products)}) on {a['operating_system']}")
        self.assertEqual(wrong[:20], [])

    def test_no_cve_uses_a_catch_all_tag(self):
        self.assertFalse([v["cve_id"] for v in self.vulns if v["source"] == "NVD" and "linux_cfg" in (v["_tags"] or [])])

    def test_known_mappings(self):
        z = self.catalog["CVE-2020-1472"]          # Zerologon: Microsoft Netlogon, NIST 10.0
        self.assertEqual((z["vendor"], z["cvss_score"], z["cvss_origin"]), ("microsoft", 10.0, "NIST"))
        self.assertTrue(all(p.startswith("microsoft:windows_server") for p in z["products"]))
        self.assertEqual(self.catalog["CVE-2021-30858"]["vendor"], "apple")
        oses = {a["operating_system"] for a, v in self.cve_findings if v["cve_id"] == "CVE-2020-1472"}
        self.assertTrue(oses and all(o.startswith("Windows Server") for o in oses), oses)

    def test_catalogue_scores_are_nist_first(self):
        origins = [c.get("cvss_origin") for c in self.catalog.values()]
        self.assertTrue(all(o in ("NIST", "CNA") for o in origins))
        self.assertGreater(origins.count("NIST"), 100)
        # a CVE that affects no product of the estate gets no findings at all
        orphan = {c["cve_id"] for c in self.catalog.values() if not c["products"]}
        self.assertFalse(orphan & {v["cve_id"] for _, v in self.cve_findings})
