"""
tests/test_improvements.py - Tests for the second improvement round (run: python -m unittest -v).

Groups
  SignInPageTests     two-panel sign-in: navy panel, monitoring notice, no demo accounts, request access
  TimezoneTests       timestamps stored in UTC, shown in config.TIMEZONE (Asia/Bahrain)
  ScanLabelTests      generated scans are "Scheduled scan" (no badge), real imports are lab scans
  UiWordingTests      no demo / research wording in the UI; source "Non-CVE"
  DashboardTests      highest-risk assets ordering and toggle, natural overlap wording
  NmapFeedTests       Nmap sets last scanned / discovered, exposure from services, links to findings,
                      lab subnet hosts stay Isolated / Lab / Sandbox
  AssetPageTests      "Not assigned" owner, inactive controls, zero deduction explained
  MethodologyTests    Risk Model page and thesis guide cite the sources and justify every weight
  ScanComparisonTests baseline vs rescan for one asset: fixed / still open / new, risk, CSV
  SeedReproducibilityTests  fixed reference date (SEED_AS_OF, --as-of); dataset independent of hash seed
  MetricsExportTests  evaluation metrics as CSV and XLSX from the Reports page
"""
import io
import os
import re
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import database, timeutil                            # noqa: E402
from core.importer import run_import                            # noqa: E402

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


def make_app(**extra):
    from app import bootstrap, create_app
    tmp = tempfile.TemporaryDirectory()
    app = create_app(DATABASE=os.path.join(tmp.name, "t.db"), TESTING=True, **extra)
    conn = database.connect(app.config["DATABASE"])
    bootstrap(conn)
    conn.close()
    return app, tmp


# The default accounts must set a new password at their first sign-in. Tests keep signing in with
# the default passwords; the helpers below complete that change once and then use the new one.
NEW_PASSWORD = "Changed#2026"


def password_now(app, user, pw):
    """`pw`, or NEW_PASSWORD if `pw` was a default password that an earlier sign-in replaced."""
    from werkzeug.security import check_password_hash
    if pw != app.config.get("DEFAULT_PASSWORDS", {}).get(user):
        return pw
    conn = database.connect(app.config["DATABASE"])
    row = conn.execute("SELECT password_hash FROM users WHERE username = ?", (user,)).fetchone()
    conn.close()
    if row and not check_password_hash(row[0], pw) and check_password_hash(row[0], NEW_PASSWORD):
        return NEW_PASSWORD
    return pw


def complete_password_change(client, response):
    """If the sign-in asked for a new password, set NEW_PASSWORD and continue."""
    if response.status_code == 302 and "/login/new-password" in response.headers.get("Location", ""):
        tok = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/login/new-password").text).group(1)
        response = client.post("/login/new-password", data={"csrf_token": tok, "new": NEW_PASSWORD,
                                                            "confirm": NEW_PASSWORD})
    return response


def sign_in(app, user, pw):
    """Post the sign-in form (the password change included); returns (client, response)."""
    c = app.test_client()
    tok = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").text).group(1)
    r = c.post("/login", data={"username": user, "password": password_now(app, user, pw), "csrf_token": tok})
    return c, complete_password_change(c, r)


def login(app, user="admin", pw="Admin@123"):
    return sign_in(app, user, pw)[0]


def csrf(client, url="/"):
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get(url).text).group(1)


class SignInPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_login_page_two_panels(self):
        html = self.app.test_client().get("/login").text
        self.assertIn("auth-side", html)                                  # navy left panel
        self.assertIn("Risk-based vulnerability management", html)
        self.assertIn("Information Security · Authorised use only", html)
        self.assertEqual(html.count("<li><i class=\"bi"), 3)              # three capability lines
        self.assertIn("Authorised users only. Activity on this system is monitored and logged.", html)
        self.assertIn("Request access", html)
        for gone in ("Admin@123", "Demo accounts", "Fix what matters first", "Welcome back", "Research prototype"):
            self.assertNotIn(gone, html)

    def test_register_page_matches(self):
        html = self.app.test_client().get("/register").text
        self.assertIn("auth-side", html)
        self.assertIn("<h1 class=\"mb-1\">Request access</h1>", html)
        self.assertIn("monitored and logged", html)

    def test_left_panel_has_no_gradient_and_hides_on_small_screens(self):
        with open(os.path.join(os.path.dirname(DATA), "static", "css", "style.css"), encoding="utf-8") as fh:
            css = fh.read()
        rule = re.search(r"\.auth-side \{[^}]*\}", css).group(0)
        self.assertNotIn("gradient", rule)
        self.assertIn("#1e3a8a", rule)
        self.assertRegex(css, r"@media \(max-width: 992px\)[^@]*\.auth-side \{ display: none; \}")

    def test_readme_documents_default_accounts(self):
        with open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "README.md"), encoding="utf-8") as fh:
            self.assertIn("Admin@123", fh.read())


class TimezoneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_default_zone_is_bahrain(self):
        self.assertEqual(self.app.config["TIMEZONE"], "Asia/Bahrain")

    def test_timestamps_shift_to_utc_plus_3(self):
        with self.app.app_context():
            f = self.app.jinja_env.filters
            self.assertEqual(f["datetime"]("2026-12-06 22:30:00"), "07 Dec 2026, 01:30")
            self.assertEqual(f["date"]("2026-12-06 22:30:00"), "07 Dec 2026")
            self.assertIn("UTC+03:00", timeutil.tz_label())

    def test_date_only_values_not_shifted(self):
        with self.app.app_context():
            self.assertEqual(self.app.jinja_env.filters["date"]("2026-12-06"), "06 Dec 2026")

    def test_zone_is_configurable(self):
        app, tmp = make_app(TIMEZONE="UTC")
        try:
            with app.app_context():
                self.assertEqual(app.jinja_env.filters["datetime"]("2026-12-06 22:30:00"), "06 Dec 2026, 22:30")
        finally:
            tmp.cleanup()

    def test_scan_history_sorted_by_real_time(self):
        c = login(self.app)
        conn = database.connect(self.app.config["DATABASE"])
        # inserted out of order, with a mixed ISO format: newest must be listed first
        run_import(conn, "old.csv", b"hostname,title,cvss_score\nh1,A,5\n", "t", scan_name="Scan-Older",
                   when="2026-01-05 09:00:00")
        run_import(conn, "new.csv", b"hostname,title,cvss_score\nh1,A,5\n", "t", scan_name="Scan-Newer",
                   when="2026-03-01T08:00:00")
        run_import(conn, "mid.csv", b"hostname,title,cvss_score\nh1,A,5\n", "t", scan_name="Scan-Middle",
                   when="2026-02-01 23:00:00")
        conn.commit()
        conn.close()
        html = c.get("/import/").text
        order = [html.index(n) for n in ("Scan-Newer", "Scan-Middle", "Scan-Older")]
        self.assertEqual(order, sorted(order))


class ScanLabelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()
        conn = database.connect(cls.app.config["DATABASE"])
        from scripts.seed_demo import SCAN_SOURCE
        conn.execute("INSERT INTO scans (name, scan_type, source, imported_by, imported_at) "
                     "VALUES ('Monthly scan Test', 'scheduled', ?, 'generator', '2026-01-01 08:00:00')",
                     (SCAN_SOURCE,))
        with open(os.path.join(DATA, "samples", "real", "nmap_lab.xml"), "rb") as fh:
            run_import(conn, "nmap_lab.xml", fh.read(), "t")
        conn.commit()
        conn.close()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_seed_label_names_no_real_scanner(self):
        import scripts.seed_demo as sd
        with open(sd.__file__, encoding="utf-8") as fh:
            src = fh.read()
        self.assertEqual(sd.SCAN_SOURCE, "Scheduled scan")
        for word in ("Synthetic", "Nessus", "Qualys", "endpoint agents"):
            self.assertNotIn(word, src)

    def test_import_history_badges(self):
        html = login(self.app).get("/import/").text
        self.assertIn("Scheduled scan", html)
        self.assertNotIn("Synthetic", html)
        self.assertIn(">Lab scan</span>", html)


class UiWordingTests(unittest.TestCase):
    """Templates and JS show no demo, research or synthetic wording; that lives in the docs only."""
    FORBIDDEN = re.compile(r"synthetic|fictional|simulated|\bdemo\b|prototype|research|thesis|proposal|"
                           r"objective|university|real CVE|\bFR[1-7]\b", re.I)

    def _visible_text(self, path):
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        text = re.sub(r"\{#.*?#\}", "", text, flags=re.S)          # Jinja comments
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)          # JS block comments
        text = re.sub(r"^\s*//.*$", "", text, flags=re.M)           # JS line comments
        return text

    def test_templates_and_js_have_no_forbidden_words(self):
        root = os.path.dirname(DATA)
        hits = []
        for folder in ("templates", os.path.join("static", "js")):
            for dirpath, _, files in os.walk(os.path.join(root, folder)):
                for name in files:
                    path = os.path.join(dirpath, name)
                    for m in self.FORBIDDEN.finditer(self._visible_text(path)):
                        hits.append(f"{os.path.relpath(path, root)}: {m.group(0)}")
        self.assertEqual(hits, [])

    def test_pages_say_non_cve(self):
        app, tmp = make_app()
        try:
            client = login(app)
            for url in ("/vulnerabilities/", "/findings/", "/vulnerabilities/new", "/risk-model", "/import/"):
                r = client.get(url)
                self.assertEqual(r.status_code, 200, url)
                html = r.text
                self.assertNotRegex(html, r"(?i)synthetic|fictional|simulated", url)
            self.assertIn("Non-CVE", client.get("/vulnerabilities/").text)
            self.assertIn("Non-CVE", client.get("/risk-model").text)
        finally:
            tmp.cleanup()

    def test_old_source_value_is_migrated(self):
        """A database created before the rename (source 'Synthetic') is rebuilt with 'Non-CVE'."""
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "old.db")
            with open(database.SCHEMA_FILE, encoding="utf-8") as fh:
                old_schema = fh.read().replace("'Non-CVE'", "'Synthetic'")
            conn = sqlite3.connect(path)
            conn.executescript(old_schema)
            conn.execute("INSERT INTO vulnerabilities (vuln_ref, source, title, cvss_score) "
                         "VALUES ('VSA-X', 'Synthetic', 't', 5)")
            conn.commit()
            database.init_schema(conn)
            self.assertEqual(conn.execute("SELECT source FROM vulnerabilities").fetchone()[0], "Non-CVE")
            conn.execute("INSERT INTO vulnerabilities (vuln_ref, source, title, cvss_score) VALUES ('VSA-Y', 'Non-CVE', 't', 5)")
            self.assertIn("idx_vuln_kev", {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'")})
            conn.close()


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()
        conn = database.connect(cls.app.config["DATABASE"])
        # many-small: lots of medium findings, no P1;  critical: one KEV finding on an exposed server
        rows = "".join(f"many-small,Issue {i},5.0\n" for i in range(40))
        run_import(conn, "a.csv", ("hostname,title,cvss_score\n" + rows).encode(), "t")
        run_import(conn, "b.csv", b"hostname,title,cve_id,cvss_score\ncritical,Bad,CVE-2021-44228,10\n", "t")
        conn.execute("UPDATE vulnerabilities SET in_kev = 1 WHERE cve_id = 'CVE-2021-44228'")
        conn.execute("UPDATE assets SET exposure = 'Internet-facing', criticality = 4 WHERE hostname = 'critical'")
        from core import risk_engine
        risk_engine.score_findings(conn, refresh=True)
        risk_engine.refresh_stats(conn)
        conn.commit()
        conn.close()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_p1_first_then_total(self):
        from core import analytics
        conn = database.connect(self.app.config["DATABASE"])
        by_p1 = [r["hostname"] for r in analytics.top_assets(conn, 5)]
        by_total = [r["hostname"] for r in analytics.top_assets(conn, 5, "total")]
        conn.close()
        self.assertEqual(by_p1[0], "critical")
        self.assertEqual(by_total[0], "many-small")

    def test_dashboard_toggle(self):
        c = login(self.app)
        self.assertIn("By P1 count, then highest single risk", c.get("/").text)
        self.assertIn("By total active risk", c.get("/?assets=total").text)

    def test_overlap_wording(self):
        from core.analytics import overlap_text
        self.assertEqual(overlap_text(0, 15), "None of the 15 findings appear in both lists.")
        self.assertEqual(overlap_text(1, 15), "Only 1 of the 15 findings appears in both lists.")
        self.assertEqual(overlap_text(15, 15), "All 15 findings appear in both lists.")
        self.assertNotIn("Only 0 of", login(self.app).get("/reports/").text)


NMAP = b"""<?xml version="1.0"?><nmaprun scanner="nmap">
<host><status state="up"/><address addr="192.168.56.101" addrtype="ipv4"/>
 <hostnames><hostname name="lab-web-01"/></hostnames><ports>
 <port protocol="tcp" portid="443"><state state="open"/><service name="https" product="Apache httpd" version="2.4.49"/></port>
 </ports></host>
<host><status state="up"/><address addr="203.0.113.10" addrtype="ipv4"/>
 <hostnames><hostname name="edge-01"/></hostnames><ports>
 <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host>
<host><status state="up"/><address addr="172.20.4.5" addrtype="ipv4"/>
 <hostnames><hostname name="dmz-01"/></hostnames><ports>
 <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host>
<host><status state="up"/><address addr="10.9.9.9" addrtype="ipv4"/>
 <hostnames><hostname name="quiet-01"/></hostnames><ports></ports></host>
</nmaprun>"""


class NmapFeedTests(unittest.TestCase):
    def setUp(self):
        self.conn = database.connect(":memory:")
        database.init_schema(self.conn)
        # an existing asset, analyst set to Isolated, with a finding on 443 and no service name
        run_import(self.conn, "f.csv", b"hostname,ip_address,title,cvss_score,port\n"
                   b"lab-web-01,192.168.56.101,Apache path traversal,7.5,443\n", "t", when="2026-01-01 08:00:00")
        self.conn.execute("UPDATE assets SET exposure = 'Isolated' WHERE hostname = 'lab-web-01'")
        from core import risk_engine
        risk_engine.refresh_asset_factors(self.conn, [1])
        risk_engine.score_findings(self.conn, refresh=False)
        self.conn.commit()

    def tearDown(self):
        self.conn.close()

    def asset(self, host):
        return self.conn.execute("SELECT * FROM assets WHERE hostname = ?", (host,)).fetchone()

    def test_exposure_rules(self):
        from core.importer import exposure_from_scan
        dmz, public, lab = ["172.20.0.0/16"], ["203.0.113.0/24"], ["192.168.56.0/24"]
        self.assertEqual(exposure_from_scan("203.0.113.10", [22], dmz, public), "Internet-facing")
        self.assertEqual(exposure_from_scan("172.20.4.5", [80], dmz, public), "DMZ")
        self.assertEqual(exposure_from_scan("10.1.1.1", [445], dmz), "Internal")
        self.assertEqual(exposure_from_scan("10.1.1.1", [], dmz), "Isolated")
        self.assertEqual(exposure_from_scan("192.168.56.101", [443, 445], dmz, public, lab), "Isolated")
        self.assertEqual(exposure_from_scan("192.168.57.1", [445], dmz, public, lab), "Internal")

    def test_import_updates_assets_and_findings(self):
        stats = run_import(self.conn, "d.xml", NMAP, "t", when="2026-02-01 09:00:00")
        web = self.asset("lab-web-01")
        self.assertEqual(web["last_scanned"], "2026-02-01 09:00:00")      # discovery counts as a scan
        self.assertEqual(web["last_discovered"], "2026-02-01 09:00:00")
        f = self.conn.execute("SELECT service FROM findings").fetchone()
        self.assertEqual(f["service"], "https")                             # port linked to the service
        self.assertEqual(self.asset("edge-01")["exposure"], "Internet-facing")
        self.assertEqual(self.asset("dmz-01")["exposure"], "DMZ")
        self.assertEqual(self.asset("quiet-01")["exposure"], "Isolated")
        self.assertEqual(stats["linked"], 1)

    def test_lab_hosts_stay_isolated(self):
        """A host in LAB_SUBNETS (192.168.56.0/24) is Isolated + Lab / Sandbox and is never raised to Internal."""
        from config import Config
        self.assertEqual(Config.LAB_SUBNETS, ["192.168.56.0/24"])
        self.conn.execute("UPDATE assets SET environment = 'Production' WHERE hostname = 'lab-web-01'")
        run_import(self.conn, "d.xml", NMAP, "t")                         # port 443 open on the lab host
        web = self.asset("lab-web-01")
        self.assertEqual((web["exposure"], web["environment"]), ("Isolated", "Lab / Sandbox"))
        # an analyst raised it by mistake: the next discovery puts it back
        self.conn.execute("UPDATE assets SET exposure = 'Internal' WHERE hostname = 'lab-web-01'")
        run_import(self.conn, "d.xml", NMAP, "t")
        self.assertEqual(self.asset("lab-web-01")["exposure"], "Isolated")
        # the shipped lab sample: every live host is in the lab subnet
        with open(os.path.join(DATA, "samples", "real", "nmap_lab.xml"), "rb") as fh:
            run_import(self.conn, "nmap_lab.xml", fh.read(), "t")
        rows = self.conn.execute("SELECT DISTINCT exposure, environment FROM assets "
                                 "WHERE ip_address LIKE '192.168.56.%'").fetchall()
        self.assertEqual([tuple(r) for r in rows], [("Isolated", "Lab / Sandbox")])

    def test_exposure_never_lowered(self):
        run_import(self.conn, "d.xml", NMAP, "t")
        self.conn.execute("UPDATE assets SET exposure = 'Internet-facing' WHERE hostname = 'dmz-01'")
        run_import(self.conn, "d.xml", NMAP, "t")
        self.assertEqual(self.asset("dmz-01")["exposure"], "Internet-facing")


class AssetPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()
        conn = database.connect(cls.app.config["DATABASE"])
        run_import(conn, "f.csv", b"hostname,title,cvss_score\nno-owner,T,5\n", "t")
        conn.close()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_owner_controls_and_deduction(self):
        html = login(self.app).get("/assets/1").text
        self.assertIn("Not assigned", html)
        self.assertIn("Shared / Service Account", html)
        self.assertIn("ctl-inactive", html)
        self.assertIn("No verified controls on this asset", html)


class MethodologyTests(unittest.TestCase):
    SOURCES = ("CVSS v3.1", "EPSS", "Known Exploited Vulnerabilities", "Binding Operational Directive 22-01",
               "Stakeholder-Specific Vulnerability Categorization", "SP 800-40 Rev. 4")

    def test_weights_match_engine(self):
        from core import methodology
        from core.risk_engine import DEFAULT_BUDGET
        self.assertEqual(sum(w[2] for w in methodology.WEIGHTS), 100)
        self.assertEqual([w[2] for w in methodology.WEIGHTS],
                         [DEFAULT_BUDGET[k] for k in ("severity", "business", "exposure", "exploit", "access")])
        self.assertEqual([r[0] for r in methodology.RULES], ["R1", "R2", "R3", "R4"])

    def test_page_and_guide(self):
        app, tmp = make_app()
        try:
            html = login(app).get("/risk-model").text
        finally:
            tmp.cleanup()
        with open(os.path.join(os.path.dirname(DATA), "docs", "THESIS_GUIDE.md"), encoding="utf-8") as fh:
            guide = fh.read()
        self.assertIn("Methodology &amp; references", html)
        for src in self.SOURCES:
            self.assertIn(src, html, src)
            self.assertIn(src, guide, src)


class ScanComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()
        conn = database.connect(cls.app.config["DATABASE"])
        run_import(conn, "base.csv", b"hostname,title,cve_id,cvss_score\nh1,A,CVE-A,9.8\nh1,B,CVE-B,7.5\n"
                   b"h1,C,CVE-C,5.0\nh1,E,CVE-E,6.5\n", "t", scan_type="baseline", scan_name="Base",
                   when="2026-01-01 08:00:00")
        from core.workflow import change_status
        for cve in ("CVE-A", "CVE-C"):                               # remediated before the rescan
            change_status(conn, conn.execute("SELECT f.id FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id "
                                             "WHERE v.cve_id = ?", (cve,)).fetchone()[0], "Fixed", "t")
        run_import(conn, "re.csv", b"hostname,title,cve_id,cvss_score\nh1,B,CVE-B,7.5\nh1,D,CVE-D,6.1\n",
                   "t", scan_type="rescan", scan_name="Rescan", when="2026-02-01 08:00:00")
        conn.close()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_groups_and_risk(self):
        from core import comparison
        conn = database.connect(self.app.config["DATABASE"])
        r = comparison.compare(conn, 1, 2, 1)                       # given in the wrong order
        conn.close()
        self.assertTrue(r["swapped"])
        self.assertEqual(r["n"], {"fixed": 2, "still": 1, "review": 1, "new": 1})
        names = {g: sorted(x["vuln_ref"] for x in r["rows"][g]) for g in r["rows"]}
        self.assertEqual(names, {"fixed": ["CVE-A", "CVE-C"], "still": ["CVE-B"], "review": ["CVE-E"],
                                 "new": ["CVE-D"]})
        self.assertLess(r["risk_after"], r["risk_before"])
        self.assertEqual(sum(v["before"] for v in r["by_priority"].values()), 4)

    def test_page_and_csv(self):
        c = login(self.app)
        html = c.get("/reports/compare?asset=h1&a=1&b=2").text
        self.assertIn("Fixed (gone)", html)
        self.assertIn("Scan comparison", html)
        csv_text = c.get("/reports/compare.csv?asset=h1&a=1&b=2").text
        self.assertTrue(csv_text.startswith("group,finding_id"))
        self.assertEqual(csv_text.count("Fixed (gone)"), 2)
        self.assertEqual(c.get("/reports/compare.csv?asset=nope").status_code, 404)


class MetricsExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()
        conn = database.connect(cls.app.config["DATABASE"])
        run_import(conn, "base.csv", b"hostname,title,cve_id,cvss_score\nh1,A,CVE-A,9.8\nh1,B,CVE-B,4.0\n", "t",
                   scan_type="baseline", when="2026-01-01 08:00:00")
        run_import(conn, "re.csv", b"hostname,title,cve_id,cvss_score\nh1,B,CVE-B,4.0\n", "t",
                   scan_type="rescan", when="2026-02-01 08:00:00")
        conn.close()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_csv(self):
        c = login(self.app)
        r = c.get("/reports/metrics.csv")
        self.assertEqual(r.status_code, 200)
        for label in ("Escalated vs CVSS band", "De-escalated vs CVSS band", "Risk reduction",
                      "Mean time to remediate (MTTR)", "SLA compliance", "Fix success rate", "Before-after"):
            self.assertIn(label, r.text)
        self.assertIn("Metrics Excel", c.get("/reports/").text)

    def test_xlsx(self):
        import zipfile
        r = login(self.app).get("/reports/metrics.xlsx")
        self.assertEqual(r.status_code, 200)
        names = zipfile.ZipFile(io.BytesIO(r.data)).namelist()
        self.assertEqual(sum(n.startswith("xl/worksheets/sheet") for n in names), 5)
        self.assertEqual(login(self.app).get("/reports/metrics.pdf").status_code, 404)

if __name__ == "__main__":
    unittest.main()


class SeedReproducibilityTests(unittest.TestCase):
    """seed-demo builds the same data on every run: fixed date (SEED_AS_OF / --as-of), fixed seeds."""
    SNIPPET = ("import hashlib, random, sys; sys.path.insert(0, {root!r})\n"
               "import scripts.generate_dataset as g\n"
               "g.N_FINDINGS = 3000\n"
               "rng = random.Random(g.SEED); t = g.as_of_datetime('2026-12-07')\n"
               "a = g.gen_assets(rng)[:300]; v = g.gen_vulnerabilities(rng, t); s = g.gen_scans(t)\n"
               "f = g.gen_findings(rng, a, v, s)\n"
               "print(hashlib.md5(repr((v, s, f)).encode()).hexdigest())\n")

    def test_config_and_reference_date(self):
        from config import Config
        from scripts.generate_dataset import as_of_datetime, gen_scans
        self.assertEqual(Config.SEED_AS_OF, "2026-12-07")
        self.assertEqual(str(as_of_datetime()), "2026-12-07 09:00:00")
        self.assertEqual(gen_scans(as_of_datetime("2026-12-07"))[-1]["imported_at"][:10], "2026-12-07")

    def test_generator_ignores_hash_seed(self):
        """Python randomises string hashing per process; the dataset must not depend on it."""
        import subprocess
        code = self.SNIPPET.format(root=os.path.dirname(DATA))
        out = set()
        for hash_seed in ("1", "2", "3"):
            env = {**os.environ, "PYTHONHASHSEED": hash_seed}
            out.add(subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True,
                                   check=True).stdout.strip())
        self.assertEqual(len(out), 1)

    def test_cli_option(self):
        app, tmp = make_app()
        try:
            runner = app.test_cli_runner()
            self.assertIn("--as-of", runner.invoke(args=["seed-demo", "--help"]).output)
            result = runner.invoke(args=["seed-demo", "--as-of", "07/12/2026"])
            self.assertNotEqual(result.exit_code, 0)
            self.assertIn("YYYY-MM-DD", result.output)
        finally:
            tmp.cleanup()
