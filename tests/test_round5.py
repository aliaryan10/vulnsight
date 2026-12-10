"""Last fixes: scan comparison defaults per asset, frozen reference date, persistent secret key."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import database                                  # noqa: E402
from core.importer import run_import                       # noqa: E402
from tests.test_improvements import DATA, login, make_app  # noqa: E402

REAL = os.path.join(DATA, "samples", "real")


def kpi(html, label):
    """The number shown on a KPI tile."""
    m = re.search(re.escape(label) + r'</span>\s*<span class="value">([\d,]+)<', html)
    return int(m.group(1).replace(",", "")) if m else None


class ScanComparisonDefaultTests(unittest.TestCase):
    """The lab asset is compared with its own scans, not with the estate's January baseline."""

    @classmethod
    def setUpClass(cls):
        from core.workflow import change_status
        cls.app, cls.tmp = make_app()
        conn = database.connect(cls.app.config["DATABASE"])
        # the estate: AST-10000 with a January baseline and a December monthly scan
        conn.execute("INSERT INTO assets (id, asset_tag, hostname, ip_address, asset_type, device_class) "
                     "VALUES (10000, 'AST-10000', 'srv-estate', '10.0.0.10', 'Linux Server', 'Server')")
        conn.commit()
        estate = "hostname,ip_address,title,cve_id,cvss_score,port\nsrv-estate,10.0.0.10,Old issue,CVE-2024-1000,7.5,443"
        jan = run_import(conn, "jan.csv", estate.encode(), "analyst", scan_type="baseline",
                         scan_name="Baseline assessment", when="2026-01-05 11:00:00")
        dec = run_import(conn, "dec.csv", estate.encode(), "analyst", scan_type="scheduled",
                         scan_name="Monthly scan Dec 2026", when="2026-12-07 11:00:00")
        conn.execute("UPDATE scans SET source = 'Scheduled scan' WHERE id IN (?, ?)", (jan["scan_id"], dec["scan_id"]))
        conn.commit()
        cls.jan = jan["scan_id"]

        def load(name, scan_type, when):       # imported on separate days, as in the lab
            with open(os.path.join(REAL, name), "rb") as fh:
                return run_import(conn, name, fh.read(), "analyst", scan_type=scan_type, when=when)
        load("nmap_lab.xml", "import", "2026-12-08 09:12:40")
        cls.baseline = load("openvas_baseline.xml", "baseline", "2026-12-08 09:31:05")["scan_id"]
        for (fid,) in conn.execute("SELECT id FROM findings WHERE port IN (23, 512, 514, 3632)").fetchall():
            change_status(conn, fid, "Fixed", "analyst", "Service disabled on the lab target")
        cls.rescan = load("openvas_rescan.xml", "rescan", "2026-12-09 16:47:22")["scan_id"]
        cls.lab_tag = conn.execute("SELECT asset_tag FROM assets WHERE ip_address = '192.168.56.101'").fetchone()[0]
        conn.close()
        cls.client = login(cls.app, "analyst", "Analyst@123")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_lab_asset_is_ast_10001(self):
        self.assertEqual(self.lab_tag, "AST-10001")

    def test_defaults_compare_the_lab_baseline_with_the_rescan(self):
        html = self.client.get("/reports/compare?asset=AST-10001").text
        counts = {k: kpi(html, k) for k in ("Fixed (gone)", "Still open", "Needs review", "New")}
        self.assertEqual(counts, {"Fixed (gone)": 4, "Still open": 53, "Needs review": 2, "New": 0})
        self.assertNotIn("No findings in scan A", html)
        csv = self.client.get("/reports/compare.csv?asset=AST-10001").text
        self.assertEqual(sum(1 for line in csv.splitlines() if line.startswith("Fixed (gone)")), 4)

    def test_dropdowns_list_the_assets_scans_first(self):
        html = self.client.get("/reports/compare?asset=AST-10001").text
        select = re.search(r'<select[^>]*id="a".*?</select>', html, re.S).group(0)
        mine, other = select.split("Other scans (no findings on AST-10001)")
        self.assertIn("Scans with findings on AST-10001", mine)
        self.assertIn(f'value="{self.baseline}" selected', mine)
        self.assertIn(f'value="{self.rescan}"', mine)
        self.assertIn(f'value="{self.jan}"', other)
        self.assertIn("(59 findings)", mine)                    # the baseline reported 59
        self.assertIn(f'value="{self.rescan}" selected',
                      re.search(r'<select[^>]*id="b".*?</select>', html, re.S).group(0))

    def test_explicit_scans_are_still_honoured(self):
        html = self.client.get(f"/reports/compare?asset=AST-10001&a={self.jan}&b={self.rescan}").text
        self.assertEqual((kpi(html, "Fixed (gone)"), kpi(html, "New")), (0, 55))

    def test_estate_asset_defaults_to_its_own_scans(self):
        html = self.client.get("/reports/compare?asset=AST-10000").text
        self.assertIn(f'value="{self.jan}" selected', html)
        self.assertEqual(kpi(html, "Still open"), 1)

    def test_backfill_matches_what_the_importer_recorded(self):
        conn = database.connect(self.app.config["DATABASE"])
        recorded = conn.execute("SELECT scan_id, asset_id, findings FROM scan_assets ORDER BY 1, 2").fetchall()
        conn.execute("DELETE FROM scan_assets")
        database.backfill_scan_assets(conn)
        rebuilt = conn.execute("SELECT scan_id, asset_id, findings FROM scan_assets ORDER BY 1, 2").fetchall()
        conn.rollback()
        conn.close()
        self.assertEqual({(r[0], r[1]) for r in rebuilt}, {(r[0], r[1]) for r in recorded})


class FrozenReferenceDateTests(unittest.TestCase):
    """FREEZE_TODAY_TO_SEED: a seeded dataset is read as of its seed date; imports keep real time."""

    @classmethod
    def setUpClass(cls):
        from datetime import date, timedelta
        from core.timeutil import local_today
        cls.app, cls.tmp = make_app()
        cls.real = date.fromisoformat(local_today())
        cls.as_of = cls.real - timedelta(days=10)
        conn = database.connect(cls.app.config["DATABASE"])
        rows = "hostname,ip_address,title,cve_id,cvss_score,port\nsrv-a,10.0.0.1,Due soon,CVE-2024-2001,7.5,443\n" \
               "srv-a,10.0.0.1,Past due,CVE-2024-2002,7.5,8443"
        run_import(conn, "base.csv", rows.encode(), "analyst", scan_type="baseline",
                   when=f"{cls.as_of - timedelta(days=30)} 11:00:00")
        # due 3 days after the seed date (overdue by the real date), and 2 days before it
        for title, due in (("Due soon", cls.as_of + timedelta(days=3)), ("Past due", cls.as_of - timedelta(days=2))):
            conn.execute("UPDATE findings SET due_date = ?, assignee = 'analyst' WHERE vuln_id = "
                         "(SELECT id FROM vulnerabilities WHERE title = ?)", (due.isoformat(), title))
        database.set_setting("data_as_of", cls.as_of.isoformat(), conn)
        conn.commit()
        conn.close()
        from app import create_app
        cls.live = create_app(DATABASE=cls.app.config["DATABASE"], TESTING=True, FREEZE_TODAY_TO_SEED=False)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def figures(self, app):
        from core.search import OVERDUE
        from routes.dashboard import my_work
        with app.app_context():
            conn = database.connect(app.config["DATABASE"])
            try:
                overdue = conn.execute(f"SELECT COUNT(*) FROM findings f WHERE {OVERDUE}").fetchone()[0]
                work = my_work(conn, "analyst")
                return database.today(conn), overdue, work["soon"], work["overdue"]
            finally:
                conn.close()

    def test_frozen_by_default_to_the_seed_date(self):
        self.assertTrue(self.app.config["FREEZE_TODAY_TO_SEED"])
        self.assertEqual(self.figures(self.app), (self.as_of.isoformat(), 1, 1, 1))

    def test_real_date_when_switched_off(self):
        self.assertEqual(self.figures(self.live), (self.real.isoformat(), 2, 0, 2))

    def test_dashboard_and_reports_show_the_reference_date(self):
        label = "Data as of " + self.as_of.strftime("%d %b %Y")
        c = login(self.app)
        for url in ("/", "/reports/", "/reports/executive"):
            self.assertIn(label, c.get(url).text, url)
        self.assertIn(f"Data as of,{self.as_of.isoformat()}", c.get("/reports/metrics.csv").text)
        self.assertNotIn("Data as of", login(self.live).get("/").text)

    def test_overdue_page_and_search_use_the_reference_date(self):
        c = login(self.app)
        html = c.get("/findings/", query_string={"q": "overdue:yes"}).text
        self.assertIn("Past due", html)
        self.assertNotIn("Due soon", html)
        html = login(self.live).get("/findings/", query_string={"q": "overdue:yes"}).text
        self.assertIn("Due soon", html)

    def test_notifications_remind_relative_to_the_seed_date(self):
        from core.notifications import derive
        with self.app.app_context():
            conn = database.connect(self.app.config["DATABASE"])
            user = conn.execute("SELECT * FROM users WHERE username = 'analyst'").fetchone()
            derive(conn, user)
            titles = [r[0] for r in conn.execute("SELECT title FROM notifications WHERE kind = 'sla_due'")]
            conn.rollback()
            conn.close()
        self.assertEqual(len(titles), 1)
        self.assertTrue(titles[0].endswith("is due in 3 days"), titles)

    def test_later_imports_keep_their_real_time(self):
        from datetime import datetime, timezone
        with self.app.app_context():
            conn = database.connect(self.app.config["DATABASE"])
            stats = run_import(conn, "later.csv", b"hostname,ip_address,title,cve_id,cvss_score,port\n"
                               b"srv-b,10.0.0.2,Later,CVE-2024-2003,5.0,22", "analyst")
            scan = conn.execute("SELECT imported_at FROM scans WHERE id = ?", (stats["scan_id"],)).fetchone()[0]
            first = conn.execute("SELECT first_seen FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id "
                                 "WHERE v.title = 'Later'").fetchone()[0]
            ref = database.today(conn)
            conn.close()
        self.assertEqual(scan[:10], datetime.now(timezone.utc).strftime("%Y-%m-%d"))
        self.assertEqual(first[:10], scan[:10])
        self.assertEqual(ref, self.as_of.isoformat())          # still read as of the seed date

    def test_fresh_database_uses_the_real_date(self):
        app, tmp = make_app()
        try:
            with app.app_context():
                conn = database.connect(app.config["DATABASE"])
                self.assertEqual(database.today(conn), self.real.isoformat())
                self.assertIsNone(database.frozen_date(conn))
                conn.close()
            self.assertNotIn("Data as of", login(app).get("/").text)
        finally:
            tmp.cleanup()

    def test_cached_figures_are_kept_per_reference_date(self):
        with self.app.app_context():
            conn = database.connect(self.app.config["DATABASE"])
            self.assertTrue(database.cache_version(conn).endswith("@" + self.as_of.isoformat()))
            conn.close()


if __name__ == "__main__":
    unittest.main()
