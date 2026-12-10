"""
tests/test_round3.py - Tests for the third improvement round (run: python -m unittest -v).

Groups
  ExportTests         every CSV / JSON export downloads completely (streamed from its own connection)
  LabSubnetTests      LAB_SUBNETS applies to every import source and the asset form
  RescanReviewTests   rescan outcomes: verified fixed / still vulnerable / not re-detected - needs review
  PerformanceTests    no page calls a live feed, feed refreshes run as background jobs, stale-while-revalidate cache
  FilterTests         dropdown filters are staged: Apply and Reset on every filter bar, no auto-submit
  SearchSyntaxTests   field:value search on each page, combined terms, grouped global search, help menu
  PrefixTests         Non-CVE references use VSA-; an existing database is migrated from SYN-
  ProfileTests        display name, email and password changes
  TwoFactorTests      TOTP (RFC 6238 vectors), offline QR code, set-up, sign-in, recovery codes, admin view
  AccountSecurityTests persistent lock-out, admin unlock, idle session timeout
  DataExportTests     admin ZIP of CSV files with the full dataset
  PolishTests         no version number on any page; sign-in panel is one centred group
  SortTests           every sortable header toggles asc / desc, shows an arrow, keeps the sort in the URL and pages
"""
import csv
from datetime import date, timedelta
import io
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import database                                       # noqa: E402
from core.importer import run_import                            # noqa: E402
from tests.test_improvements import DATA, csrf, login, make_app  # noqa: E402,F401


def seed_small(app, hosts=30, per_host=40):
    """A few hundred findings: enough that an export streams many chunks' worth of rows."""
    rows = ["hostname,ip_address,title,cvss_score,port"]
    for h in range(hosts):
        for i in range(per_host):
            rows.append(f"host-{h:02d},10.0.{h}.1,=Issue {i},{(i % 10) + 0.5},{1000 + i}")
    conn = database.connect(app.config["DATABASE"])
    run_import(conn, "seed.csv", "\n".join(rows).encode(), "t", scan_type="baseline")
    conn.close()
    return hosts * per_host


class ExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()
        cls.n = seed_small(cls.app)
        cls.client = login(cls.app)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def download(self, url):
        r = self.client.get(url)
        self.assertEqual(r.status_code, 200, url)
        self.assertIn("attachment", r.headers.get("Content-Disposition", ""))
        return r.get_data(as_text=True)       # consumes the whole stream, after the request has ended

    def csv_rows(self, url):
        return list(csv.DictReader(io.StringIO(self.download(url))))

    def test_findings_csv_and_json(self):
        rows = self.csv_rows("/findings/export.csv?status=all")
        self.assertEqual(len(rows), self.n)
        self.assertTrue(all(r["title"].startswith("'=Issue") for r in rows))
        data = json.loads(self.download("/findings/export.json?status=all"))
        self.assertEqual(len(data), self.n)
        self.assertEqual(set(data[0]), set(rows[0]))

    def test_findings_export_keeps_filters(self):
        rows = self.csv_rows("/findings/export.csv?status=all&q=host-03")
        self.assertEqual({r["hostname"] for r in rows}, {"host-03"})

    def test_assets_csv_and_json(self):
        rows = self.csv_rows("/assets/export.csv")
        self.assertEqual(len(rows), 30)
        self.assertEqual(len(json.loads(self.download("/assets/export.json"))), 30)

    def test_vulnerabilities_csv_and_json(self):
        rows = self.csv_rows("/vulnerabilities/export.csv")
        self.assertEqual(len(rows), 40)
        self.assertEqual(len(json.loads(self.download("/vulnerabilities/export.json"))), 40)

    def test_csv_injection_is_neutralised(self):
        rows = self.csv_rows("/vulnerabilities/export.csv")
        self.assertTrue(rows and all(r["title"].startswith("'=") for r in rows))

    def test_unknown_format_is_404(self):
        for url in ("/findings/export.xml", "/assets/export.xml", "/vulnerabilities/export.xml"):
            self.assertEqual(self.client.get(url).status_code, 404, url)



class SortTests(unittest.TestCase):
    PAGES = ["/findings/", "/assets/", "/vulnerabilities/", "/remediation/", "/remediation/reassessment?tab=queue",
             "/remediation/reassessment?tab=log", "/import/", "/users", "/audit"]

    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app(PAGE_SIZE=25)
        seed_small(cls.app)
        cls.client = login(cls.app)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def cvss_column(self, html):
        return [float(x) for x in re.findall(r'title="CVSS ([0-9.]+)"', html)]

    def test_every_table_has_sortable_headers(self):
        for url in self.PAGES:
            html = self.client.get(url).text
            self.assertIn('class="sort-link', html, url)
            self.assertRegex(html, r"bi-arrow-(up|down) sort-ico", url)      # the active column shows its direction

    def test_click_toggles_direction(self):
        html = self.client.get("/findings/?sort=cvss&dir=desc").text
        # the active CVSS header now links to ascending, other headers to their own default
        self.assertIn("sort=cvss&amp;dir=asc", html)
        self.assertIn("bi-arrow-down sort-ico", html)
        html = self.client.get("/findings/?sort=cvss&dir=asc").text
        self.assertIn("sort=cvss&amp;dir=desc", html)
        self.assertIn("bi-arrow-up sort-ico", html)

    def test_order_follows_direction(self):
        down = self.cvss_column(self.client.get("/findings/?sort=cvss&dir=desc").text)
        up = self.cvss_column(self.client.get("/findings/?sort=cvss&dir=asc").text)
        self.assertEqual(down, sorted(down, reverse=True))
        self.assertEqual(up, sorted(up))
        self.assertGreater(down[0], up[0])

    def test_pagination_keeps_sort(self):
        html = self.client.get("/findings/?sort=cvss&dir=asc&page=2").text
        self.assertRegex(html, r'href="\?[^"]*sort=cvss[^"]*dir=asc[^"]*page=3')
        page1 = self.cvss_column(self.client.get("/findings/?sort=cvss&dir=asc&page=1").text)
        page2 = self.cvss_column(self.client.get("/findings/?sort=cvss&dir=asc&page=2").text)
        self.assertLessEqual(page1[-1], page2[0])

    def test_unknown_sort_is_ignored(self):
        r = self.client.get("/findings/?sort=id;DROP TABLE findings&dir=sideways")
        self.assertEqual(r.status_code, 200)
        self.assertIn("bi-arrow-down sort-ico", r.text)                   # falls back to risk, descending

    def test_sort_class(self):
        from routes import Sort
        with self.app.test_request_context("/?sort=b&dir=asc"):
            s = Sort({"a": ("x", "desc"), "b": ("y", "desc", True)}, "a")
            self.assertEqual((s.key, s.dir), ("b", "asc"))
            self.assertEqual(s.sql, "y ASC NULLS LAST, id ASC")
            self.assertEqual((s.next_dir("b"), s.next_dir("a")), ("desc", "desc"))
        with self.app.test_request_context("/?osort=a"):
            s = Sort({"a": ("x", "desc")}, "a", prefix="o", tiebreak="")
            self.assertEqual((s.param, s.sql), ("osort", "x DESC"))



class LabSubnetTests(unittest.TestCase):
    """A host in LAB_SUBNETS (192.168.56.0/24) is Lab / Sandbox + Isolated whatever brings it in."""

    def setUp(self):
        self.conn = database.connect(":memory:")
        database.init_schema(self.conn)

    def tearDown(self):
        self.conn.close()

    def host(self, ip):
        return tuple(self.conn.execute("SELECT environment, exposure FROM assets WHERE ip_address = ?",
                                       (ip,)).fetchone())

    def test_openvas_first(self):
        with open(os.path.join(DATA, "samples", "real", "openvas_baseline.xml"), "rb") as fh:
            run_import(self.conn, "openvas.xml", fh.read(), "t", scan_type="baseline")
        self.assertEqual(self.host("192.168.56.101"), ("Lab / Sandbox", "Isolated"))

    def test_csv_findings_and_assets(self):
        run_import(self.conn, "f.csv", b"hostname,ip_address,title,cvss_score\nlab,192.168.56.20,T,9.8\n", "t")
        self.assertEqual(self.host("192.168.56.20"), ("Lab / Sandbox", "Isolated"))
        # an asset CSV that claims Production / Internet-facing cannot lift a lab host out of the lab
        run_import(self.conn, "a.csv", b"hostname,ip_address,environment,exposure,criticality\n"
                                       b"lab,192.168.56.20,Production,Internet-facing,4\n", "t")
        self.assertEqual(self.host("192.168.56.20"), ("Lab / Sandbox", "Isolated"))
        # outside the lab the file is respected
        run_import(self.conn, "a.csv", b"hostname,ip_address,environment,exposure,criticality\n"
                                       b"web,10.5.0.9,Production,Internet-facing,4\n", "t")
        self.assertEqual(self.host("10.5.0.9"), ("Production", "Internet-facing"))

    def test_json(self):
        body = json.dumps({"findings": [{"hostname": "j", "ip_address": "192.168.56.30", "title": "X",
                                         "cvss_score": 5}]}).encode()
        run_import(self.conn, "f.json", body, "t")
        self.assertEqual(self.host("192.168.56.30"), ("Lab / Sandbox", "Isolated"))

    def test_existing_production_asset_is_corrected_by_any_import(self):
        self.conn.execute("INSERT INTO assets (asset_tag, hostname, ip_address, asset_type, device_class, environment, "
                          "exposure) VALUES ('AST-00001', 'meta', '192.168.56.101', 'Server', 'Server', 'Production', "
                          "'Internal')")
        run_import(self.conn, "f.csv", b"ip_address,title,cvss_score\n192.168.56.101,T,7\n", "t")
        self.assertEqual(self.host("192.168.56.101"), ("Lab / Sandbox", "Isolated"))

    def test_rescored_with_lab_context(self):
        run_import(self.conn, "f.csv", b"hostname,ip_address,title,cvss_score\nlab,192.168.56.20,T,9.8\n"
                                       b"prod,10.0.0.20,T,9.8\n", "t")
        lab, prod = [r[0] for r in self.conn.execute(
            "SELECT f.risk_score FROM findings f JOIN assets a ON a.id = f.asset_id ORDER BY a.ip_address DESC")]
        self.assertLess(lab, prod)

    def test_asset_form(self):
        app, tmp = make_app()
        try:
            c = login(app)
            r = c.post("/assets/new", data={"csrf_token": csrf(c, "/assets/new"), "hostname": "lab-x",
                                            "ip_address": "192.168.56.77", "environment": "Production",
                                            "exposure": "Internet-facing", "asset_type": "Server"})
            self.assertEqual(r.status_code, 302)
            conn = database.connect(app.config["DATABASE"])
            row = conn.execute("SELECT environment, exposure FROM assets WHERE hostname = 'lab-x'").fetchone()
            self.assertEqual(tuple(row), ("Lab / Sandbox", "Isolated"))
            conn.close()
        finally:
            tmp.cleanup()



BASE = (b"hostname,ip_address,title,cve_id,cvss_score,port\n"
        b"h1,10.1.1.1,A fixed and gone,CVE-1-A,9.8,21\n"
        b"h1,10.1.1.1,B fixed but still there,CVE-1-B,7.5,22\n"
        b"h1,10.1.1.1,C open and still there,CVE-1-C,5.0,23\n"
        b"h1,10.1.1.1,D open and missing,CVE-1-D,6.5,8009\n"
        b"h2,10.1.1.2,E other host,CVE-1-E,5.0,80\n")
RESCAN = (b"hostname,ip_address,title,cve_id,cvss_score,port\n"
          b"h1,10.1.1.1,B fixed but still there,CVE-1-B,7.5,22\n"
          b"h1,10.1.1.1,C open and still there,CVE-1-C,5.0,23\n")


class RescanReviewTests(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp = make_app()
        self.conn = database.connect(self.app.config["DATABASE"])
        run_import(self.conn, "base.csv", BASE, "t", scan_type="baseline")
        from core.workflow import change_status
        for cve in ("CVE-1-A", "CVE-1-B"):
            change_status(self.conn, self.fid(cve), "Fixed", "t")

    def tearDown(self):
        self.conn.close()
        self.tmp.cleanup()

    def fid(self, cve):
        return self.conn.execute("SELECT f.id FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id "
                                 "WHERE v.cve_id = ?", (cve,)).fetchone()[0]

    def state(self, cve):
        return tuple(self.conn.execute("SELECT status, review_flag FROM findings WHERE id = ?",
                                       (self.fid(cve),)).fetchone())

    def test_three_outcomes(self):
        stats = run_import(self.conn, "re.csv", RESCAN, "t", scan_type="rescan")
        self.assertEqual((stats["closed"], stats["reopened"], stats["needs_review"]), (1, 1, 1))
        self.assertEqual(self.state("CVE-1-A"), ("Closed", None))
        self.assertEqual(self.state("CVE-1-B"), ("Open", None))
        self.assertEqual(self.state("CVE-1-C"), ("Open", None))
        self.assertEqual(self.state("CVE-1-D"), ("Open", "Not re-detected"))
        self.assertEqual(self.state("CVE-1-E"), ("Open", None))                 # host not in the rescan
        scan = self.conn.execute("SELECT records_closed, records_reopened, records_review FROM scans "
                                 "WHERE id = ?", (stats["scan_id"],)).fetchone()
        self.assertEqual(tuple(scan), (1, 1, 1))
        # the flag points at the rescan as evidence and is in the history
        row = self.conn.execute("SELECT review_scan_id FROM findings WHERE id = ?", (self.fid("CVE-1-D"),)).fetchone()
        self.assertEqual(row[0], stats["scan_id"])
        note = self.conn.execute("SELECT note FROM remediation_history WHERE finding_id = ? ORDER BY id DESC",
                                 (self.fid("CVE-1-D"),)).fetchone()[0]
        self.assertIn("needs review", note)

    def test_import_mode_does_not_flag(self):
        stats = run_import(self.conn, "re.csv", RESCAN, "t", scan_type="import")
        self.assertEqual((stats["closed"], stats["needs_review"]), (0, 0))
        self.assertEqual(self.state("CVE-1-D"), ("Open", None))

    def test_flag_clears_when_reported_again(self):
        run_import(self.conn, "re.csv", RESCAN, "t", scan_type="rescan")
        run_import(self.conn, "base.csv", BASE, "t", scan_type="rescan")
        self.assertEqual(self.state("CVE-1-D"), ("Open", None))

    def test_confirm_and_keep(self):
        from core.workflow import WorkflowError, resolve_review
        run_import(self.conn, "re.csv", RESCAN, "t", scan_type="rescan")
        d = self.fid("CVE-1-D")
        self.assertEqual(resolve_review(self.conn, d, "keep", "analyst", "service was down"), "Open")
        self.assertEqual(self.state("CVE-1-D"), ("Open", None))
        with self.assertRaises(WorkflowError):                                    # nothing left to review
            resolve_review(self.conn, d, "close", "analyst")
        run_import(self.conn, "re.csv", RESCAN, "t", scan_type="rescan")          # missing again
        self.assertEqual(resolve_review(self.conn, d, "close", "analyst"), "Closed")
        r = self.conn.execute("SELECT method, result, evidence FROM reassessments WHERE finding_id = ? "
                              "ORDER BY id DESC", (d,)).fetchone()
        self.assertEqual((r[0], r[1]), ("Rescan", "Verified Fixed"))
        self.assertIn("closure confirmed by analyst", r[2])

    def test_web_flow(self):
        c = login(self.app)
        r = c.post("/import/", data={"csrf_token": csrf(c, "/import/"), "scan_type": "rescan",
                                     "file": (io.BytesIO(RESCAN), "re.csv")}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 302)
        html = c.get("/import/").text
        self.assertIn("Import result", html)
        for label in ("Verified fixed", "Still vulnerable", "Not re-detected"):
            self.assertIn(label, html)
        self.assertIn("not re-detected – needs review", html)                    # the flash message
        page = c.get("/remediation/reassessment?tab=review").text
        self.assertIn("D open and missing", page)
        self.assertIn('value="close"', page)
        d = self.fid("CVE-1-D")
        self.assertIn("Not re-detected – needs review", c.get(f"/findings/{d}").text)
        self.assertIn("D open and missing", c.get("/findings/?review=1").text)
        self.assertNotIn("C open and still there", c.get("/findings/?review=1").text)
        r = c.post(f"/remediation/{d}/review", data={"csrf_token": csrf(c, "/remediation/reassessment"),
                                                    "action": "close"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(self.state("CVE-1-D"), ("Closed", None))

    def test_viewer_cannot_review(self):
        run_import(self.conn, "re.csv", RESCAN, "t", scan_type="rescan")
        v = login(self.app, "viewer", "Viewer@123")
        self.assertNotIn('value="close"', v.get("/remediation/reassessment?tab=review").text)
        r = v.post(f"/remediation/{self.fid('CVE-1-D')}/review", data={"csrf_token": csrf(v), "action": "close"})
        self.assertIn(r.status_code, (302, 403))
        self.assertEqual(self.state("CVE-1-D"), ("Open", "Not re-detected"))



class PerformanceTests(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp = make_app()
        seed_small(self.app, hosts=5, per_host=5)

    def tearDown(self):
        self.tmp.cleanup()

    def test_no_page_calls_a_live_feed(self):
        from unittest import mock

        def boom(*a, **k):
            raise AssertionError("a page load called a live feed")
        c = login(self.app)
        skip = ("export", "static", "logout", "metrics", "lookup", "status", ".csv")
        urls = [r.rule for r in self.app.url_map.iter_rules()
                if "GET" in r.methods and not r.arguments and not any(x in r.rule for x in skip)]
        urls += ["/findings/1", "/assets/1", "/vulnerabilities/1", "/remediation/reassessment?tab=log"]
        with mock.patch("core.enrichment._fetch_json", boom), mock.patch("urllib.request.urlopen", boom):
            for url in urls:
                self.assertIn(c.get(url).status_code, (200, 302), url)

    def test_feed_refresh_is_a_background_job(self):
        c = login(self.app)
        r = c.post("/intel/sync-kev", data={"csrf_token": csrf(c, "/intel/"), "offline": "1"})
        self.assertEqual(r.status_code, 302)
        self.assertIn("refresh started", c.get("/intel/").text)
        st = c.get("/intel/status").get_json()
        self.assertEqual(st["kev"]["state"], "done")
        self.assertFalse(st["kev"]["running"])
        self.assertIn("known-exploited", st["kev"]["message"])
        self.assertIn("known-exploited CVEs loaded", c.get("/intel/").text)
        # a job that is already running is not started twice
        conn = database.connect(self.app.config["DATABASE"])
        from core import jobs
        conn.execute("INSERT OR REPLACE INTO settings VALUES ('job_epss_state', 'running')")
        conn.execute("INSERT OR REPLACE INTO settings VALUES ('job_epss_started', ?)", (database.now_iso(),))
        conn.commit()
        self.assertTrue(jobs.status(conn, "epss")["running"])
        c.post("/intel/sync-epss", data={"csrf_token": csrf(c, "/intel/"), "offline": "1"})
        self.assertIn("already running", c.get("/intel/").text)
        conn.close()

    def test_viewer_cannot_start_jobs(self):
        v = login(self.app, "viewer", "Viewer@123")
        r = v.post("/intel/sync-kev", data={"csrf_token": csrf(v, "/intel/"), "offline": "1"})
        self.assertIn(r.status_code, (302, 403))
        conn = database.connect(self.app.config["DATABASE"])
        from core import jobs
        self.assertNotIn("state", jobs.status(conn, "kev"))
        conn.close()

    def test_stale_figures_are_served_while_refreshing(self):
        calls = []

        def compute(conn):
            calls.append(1)
            return {"n": len(calls)}
        self.app.config["TESTING"] = False
        try:
            with self.app.test_request_context("/"):
                self.assertEqual(database.cached("t", compute), {"n": 1})            # cold: computed now
                self.assertEqual(database.cached("t", compute), {"n": 1})            # cached
                database.bump_data_version()
                database.get_db().commit()
                self.assertEqual(database.cached("t", compute), {"n": 1})            # stale, refresh queued
                database._refresh_pool.submit(lambda: None).result(timeout=10)       # wait for the worker
                self.assertEqual(database.cached("t", compute), {"n": 2})
                at, refreshing = database.cache_time("t")
                self.assertTrue(at)
                self.assertFalse(refreshing)
                self.assertEqual(database.cached("u", compute, stale_ok=False), {"n": 3})
        finally:
            self.app.config["TESTING"] = True

    def test_dashboard_shows_when_figures_were_computed(self):
        c = login(self.app)
        self.assertIn("Figures as of", c.get("/").text)
        self.assertIn("Figures as of", c.get("/reports/").text)



class FilterTests(unittest.TestCase):
    PAGES = ["/findings/", "/assets/", "/vulnerabilities/", "/remediation/", "/remediation/reassessment?tab=log", "/audit"]

    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()
        seed_small(cls.app, hosts=5, per_host=5)
        cls.c = login(cls.app)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def bar(self, url):
        html = self.c.get(url).text
        m = re.search(r'<form class="filter-bar".*?</form>', html, re.S)
        self.assertIsNotNone(m, url)
        return m.group(0)

    def test_every_filter_bar_has_apply_and_reset(self):
        for url in self.PAGES:
            bar = self.bar(url)
            self.assertIn("data-apply", bar, url)
            self.assertIn("Reset", bar, url)
            self.assertNotIn("data-autosubmit", bar, url)

    def test_reset_is_disabled_without_filters_and_keeps_the_sort(self):
        self.assertIn('class="btn btn-ghost btn-sm disabled"', self.bar("/findings/"))
        bar = self.bar("/findings/?priority=P1&severity=High&sort=cvss&dir=asc")
        reset = re.search(r'<a class="btn btn-ghost btn-sm\s*" href="([^"]+)"', bar).group(1)
        self.assertEqual(reset.replace("&amp;", "&"), "/findings/?sort=cvss&dir=asc")
        self.assertRegex(bar, r'class="form-select is-set" name="priority"')

    def test_several_filters_combine(self):
        html = self.c.get("/findings/?priority=P1&severity=Critical&exposure=Internet-facing").text
        self.assertEqual(self.c.get("/findings/?priority=P1&severity=Critical&exposure=Internet-facing").status_code, 200)
        self.assertIn("selected", html)

    def test_board_chips_are_staged_checkboxes(self):
        bar = self.bar("/remediation/?kev=1")
        self.assertRegex(bar, r'<input type="checkbox" name="kev" value="1" checked>')
        self.assertRegex(bar, r'<input type="checkbox" name="overdue" value="1" >')
        self.assertEqual(self.c.get("/remediation/?kev=1&overdue=1&priority=P1").status_code, 200)



SEARCH_CSV = (b"hostname,ip_address,title,cve_id,cvss_score,port,owner_role,business_function\n"
              b"web01,192.168.56.101,vsftpd backdoor,CVE-2011-2523,9.8,21,System Administrator,Finance & Accounting\n"
              b"web01,192.168.56.101,Apache Tomcat AJP Ghostcat,CVE-2020-1938,9.8,8009,System Administrator,Finance & Accounting\n"
              b"hr02,10.9.9.2,OpenSSH weak config,,5.3,22,HR Officer,Human Resources\n")


class SearchSyntaxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()
        conn = database.connect(cls.app.config["DATABASE"])
        run_import(conn, "s.csv", SEARCH_CSV, "t", scan_type="baseline")
        cls.ids = {r[0]: r[1] for r in conn.execute(
            "SELECT v.title, f.id FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id")}
        cls.tag = conn.execute("SELECT asset_tag FROM assets WHERE hostname = 'web01'").fetchone()[0]
        conn.close()
        cls.c = login(cls.app)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def rows(self, url):
        html = self.c.get(url).text
        return {t for t in self.ids if t in html}, html

    def test_parser(self):
        from core import search
        q = search.parse('priority:P1 status:open owner:"Finance & Accounting" apache tag:AST-1 http://x')
        self.assertEqual(q.terms, [("priority", "P1"), ("status", "open"), ("owner", "Finance & Accounting"),
                                   ("asset", "AST-1")])
        self.assertEqual(q.text, "apache http://x")
        q = search.parse("priority:P1 edr:verified", search.FINDINGS)      # an asset-page field
        self.assertEqual(q.ignored, ["edr:verified"])
        q = search.parse("priority:P9")
        search.conditions(q, "findings")
        self.assertTrue(q.errors)

    def test_findings_fields(self):
        cases = {
            "cve:CVE-2011-2523": {"vsftpd backdoor"},
            "ip:192.168.56.101": {"vsftpd backdoor", "Apache Tomcat AJP Ghostcat"},
            f"asset:{self.tag}": {"vsftpd backdoor", "Apache Tomcat AJP Ghostcat"},
            "owner:finance": {"vsftpd backdoor", "Apache Tomcat AJP Ghostcat"},
            "owner:hr": {"OpenSSH weak config"},
            "port:8009": {"Apache Tomcat AJP Ghostcat"},
            "status:open ip:192.168.56.101 tomcat": {"Apache Tomcat AJP Ghostcat"},
            f"id:{self.ids['OpenSSH weak config']}": {"OpenSSH weak config"},
            "status:closed": set(),
        }
        for q, expected in cases.items():
            found, _ = self.rows(f"/findings/?q={q}&list=1")
            self.assertEqual(found, expected, q)

    def test_priority_and_combined_terms(self):
        from core.database import connect
        conn = connect(self.app.config["DATABASE"])
        prio = conn.execute("SELECT priority FROM findings WHERE id = ?", (self.ids["vsftpd backdoor"],)).fetchone()[0]
        conn.close()
        found, html = self.rows(f"/findings/?q=priority:{prio} cve:CVE-2011-2523")
        self.assertEqual(found, {"vsftpd backdoor"})
        self.assertIn("priority: " + prio, html)                              # the result note

    def test_bad_value_and_foreign_field(self):
        # a value that cannot be understood is ignored (never widens or empties the result) and explained
        found, html = self.rows("/findings/?q=priority:P9 cve:CVE-2020-1938")
        self.assertEqual(found, {"Apache Tomcat AJP Ghostcat"})
        self.assertIn("Ignored priority:P9 — priority accepts p1, p2, p3, p4", html)
        found, html = self.rows("/assets/?q=priority:P1")
        self.assertIn("Not a field on this page", html)

    def test_page_scopes(self):
        html = self.c.get("/assets/?q=owner:hr").text
        self.assertIn("hr02", html)
        self.assertNotIn(">web01<", html)
        html = self.c.get("/vulnerabilities/?q=cve:CVE-2020-1938").text
        self.assertIn("Ghostcat", html)
        self.assertNotIn("vsftpd", html)

    def test_global_search_groups_results(self):
        html = self.c.get("/search?q=web01").text
        for group in ('id="findings"', 'id="assets"', 'id="vulnerabilities"', 'id="scans"'):
            self.assertIn(group, html)
        self.assertIn("Apache Tomcat AJP Ghostcat", html)
        html = self.c.get("/search?q=priority:P1 status:open").text
        self.assertIn('id="findings"', html)
        self.assertNotIn('id="assets"', html)
        self.assertIn("Assets not searched", html)
        html = self.c.get("/search?q=ip:192.168.56.101").text
        self.assertIn('id="findings"', html)
        self.assertIn('id="assets"', html)
        # bare identifiers still jump to the record
        self.assertEqual(self.c.get("/search?q=CVE-2011-2523").status_code, 302)
        self.assertEqual(self.c.get(f"/search?q={self.tag}").status_code, 302)

    def test_help_menu_lists_page_fields(self):
        html = self.c.get("/assets/").text
        self.assertIn('data-insert="os:windows"', html)
        self.assertNotIn('data-insert="priority:', html.split('class="search-field')[1].split("</div>\n  </div>")[0])
        self.assertIn('data-insert="priority:p1"', self.c.get("/findings/").text)


class PrefixTests(unittest.TestCase):
    def test_new_non_cve_reference_and_migration(self):
        app, tmp = make_app()
        try:
            conn = database.connect(app.config["DATABASE"])
            conn.execute("INSERT INTO vulnerabilities (vuln_ref, source, title, cvss_score) "
                         "VALUES ('SYN-2025-00007', 'Non-CVE', 'Old prefix', 5)")
            conn.commit()
            database.init_schema(conn)                                   # start-up migration
            self.assertEqual(conn.execute("SELECT vuln_ref FROM vulnerabilities WHERE title = 'Old prefix'")
                             .fetchone()[0], "VSA-2025-00007")
            conn.close()
            c = login(app)
            self.assertIn("Old prefix", c.get("/vulnerabilities/?q=VSA-2025").text)
            self.assertEqual(c.get("/search?q=VSA-2025-00007").status_code, 302)
            r = c.post("/vulnerabilities/new", data={
                "csrf_token": csrf(c, "/vulnerabilities/new"), "kind": "custom", "title": "Custom app weakness",
                "cvss_vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "category": "Web", "solution": "Fix it"})
            self.assertEqual(r.status_code, 302)
            conn = database.connect(app.config["DATABASE"])
            ref = conn.execute("SELECT vuln_ref FROM vulnerabilities WHERE title = 'Custom app weakness'").fetchone()[0]
            conn.close()
            self.assertRegex(ref, r"^VSA-\d{4}-\d{5}$")
        finally:
            tmp.cleanup()

    def test_no_old_prefix_left(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for folder in ("templates", "static/js", "routes", "scripts"):
            for dirpath, _d, files in os.walk(os.path.join(root, folder)):
                for name in files:
                    if name.endswith((".py", ".html", ".js")):
                        with open(os.path.join(dirpath, name), encoding="utf-8") as fh:
                            self.assertNotIn("SYN-", fh.read(), name)



class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp = make_app()
        self.c = login(self.app, "analyst", "Analyst@123")

    def tearDown(self):
        self.tmp.cleanup()

    def user(self):
        conn = database.connect(self.app.config["DATABASE"])
        row = conn.execute("SELECT * FROM users WHERE username = 'analyst'").fetchone()
        conn.close()
        return row

    def test_profile_page_and_menu_link(self):
        self.assertIn('href="/profile/"', self.c.get("/").text)
        html = self.c.get("/profile/").text
        for text in ("Display name", "Change password", "Two-factor sign-in", "Recent account activity"):
            self.assertIn(text, html)

    def test_change_name_and_email(self):
        r = self.c.post("/profile/", data={"csrf_token": csrf(self.c, "/profile/"), "full_name": "Dana Analyst",
                                           "email": "dana@example.org"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual((self.user()["full_name"], self.user()["email"]), ("Dana Analyst", "dana@example.org"))
        r = self.c.post("/profile/", data={"csrf_token": csrf(self.c, "/profile/"), "full_name": "D",
                                           "email": "not-an-email"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("Enter a valid email address", r.text)
        self.assertEqual(self.user()["full_name"], "Dana Analyst")

    def test_change_password(self):
        tok = csrf(self.c, "/profile/")
        self.c.post("/profile/password", data={"csrf_token": tok, "current": "wrong", "new": "N3w!Password",
                                               "confirm": "N3w!Password"})
        self.assertIn("current password is not correct", self.c.get("/profile/").text)
        self.c.post("/profile/password", data={"csrf_token": tok, "current": "Analyst@123", "new": "short",
                                               "confirm": "short"})
        self.assertIn("at least 10 characters", self.c.get("/profile/").text)
        r = self.c.post("/profile/password", data={"csrf_token": tok, "current": "Analyst@123",
                                                   "new": "N3w!Password", "confirm": "N3w!Password"})
        self.assertEqual(r.status_code, 302)
        self.assertTrue(self.user()["password_changed_at"])
        fresh = login(self.app, "analyst", "N3w!Password")
        self.assertEqual(fresh.get("/").status_code, 200)
        self.assertEqual(login(self.app, "analyst", "Analyst@123").get("/").status_code, 302)


class TwoFactorTests(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp = make_app()

    def tearDown(self):
        self.tmp.cleanup()

    def test_rfc_vectors(self):
        from core import totp
        key = b"12345678901234567890"
        for t, code in ((59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"),
                        (2000000000, "69279037")):
            self.assertEqual(totp.hotp(key, t // 30, 8), code)

    def test_qr_code_is_offline_svg(self):
        from core import qr
        m = qr.matrix("otpauth://totp/VulnSight:analyst?secret=JBSWY3DPEHPK3PXP&issuer=VulnSight")
        self.assertEqual(len(m), 4 * 5 + 17)                                  # version 5
        for x, y in ((0, 0), (len(m) - 7, 0), (0, len(m) - 7)):              # three finder patterns
            self.assertTrue(all(m[y][x + i] for i in range(7)))
        self.assertTrue(qr.svg("hello").startswith("<svg"))

    def enable(self, c):
        from core import totp
        html = c.get("/profile/two-factor/setup").text
        self.assertIn("<svg", html)
        key = re.search(r'id="secretKey">([A-Z2-7 ]+)<', html).group(1).replace(" ", "")
        r = c.post("/profile/two-factor/setup", data={"csrf_token": csrf(c, "/profile/"), "code": "000000"})
        self.assertIn("does not match", r.text)
        r = c.post("/profile/two-factor/setup", data={"csrf_token": csrf(c, "/profile/"), "code": totp.code_at(key)})
        self.assertEqual(r.status_code, 302)
        page = c.get("/profile/two-factor/recovery-codes").text
        codes = re.findall(r"<span>([a-z2-9]{5}-[a-z2-9]{5})</span>", page)
        self.assertEqual(len(codes), 10)
        self.assertNotIn("<span>" + codes[0], c.get("/profile/two-factor/recovery-codes", follow_redirects=True).text)
        return key, codes

    def sign_in(self, user, pw):
        c = self.app.test_client()
        tok = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").text).group(1)
        r = c.post("/login", data={"username": user, "password": pw, "csrf_token": tok})
        return c, r

    def test_setup_sign_in_and_recovery(self):
        from core import totp
        c = login(self.app, "analyst", "Analyst@123")
        key, codes = self.enable(c)
        conn = database.connect(self.app.config["DATABASE"])
        self.assertEqual(conn.execute("SELECT totp_enabled FROM users WHERE username = 'analyst'").fetchone()[0], 1)
        stored = [r[0] for r in conn.execute("SELECT code_hash FROM recovery_codes")]
        self.assertTrue(stored and all(codes[0] not in h for h in stored))            # hashed, not plain
        conn.execute("UPDATE users SET totp_last_step = NULL")                       # allow the same step again
        conn.commit()
        conn.close()
        # the password alone does not sign in
        c2, r = self.sign_in("analyst", "Analyst@123")
        self.assertIn("/login/two-factor", r.headers["Location"])
        self.assertEqual(c2.get("/").status_code, 302)
        tok = csrf(c2, "/login/two-factor")
        r = c2.post("/login/two-factor", data={"csrf_token": tok, "code": "123456"})
        self.assertIn("not valid", r.text)
        r = c2.post("/login/two-factor", data={"csrf_token": tok, "code": totp.code_at(key)})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(c2.get("/").status_code, 200)
        # the same code cannot be replayed
        c3, _ = self.sign_in("analyst", "Analyst@123")
        r = c3.post("/login/two-factor", data={"csrf_token": csrf(c3, "/login/two-factor"), "code": totp.code_at(key)})
        self.assertIn("not valid", r.text)
        # a recovery code works once
        r = c3.post("/login/two-factor", data={"csrf_token": csrf(c3, "/login/two-factor"), "method": "recovery",
                                               "code": codes[0].upper().replace("-", "")})
        self.assertEqual(r.status_code, 302)
        c4, _ = self.sign_in("analyst", "Analyst@123")
        r = c4.post("/login/two-factor", data={"csrf_token": csrf(c4, "/login/two-factor"), "method": "recovery",
                                               "code": codes[0]})
        self.assertIn("not valid or has already been used", r.text)
        # admins see who has two-factor sign-in, and can reset it
        admin = login(self.app)
        html = admin.get("/users").text
        self.assertIn("Two-factor sign-in: <b>1</b>", html)
        self.assertIn("Reset 2FA", html)
        conn = database.connect(self.app.config["DATABASE"])
        uid = conn.execute("SELECT id FROM users WHERE username = 'analyst'").fetchone()[0]
        conn.close()
        admin.post(f"/users/{uid}/reset2fa", data={"csrf_token": csrf(admin, "/users")})
        _, r = self.sign_in("analyst", "Analyst@123")
        self.assertNotIn("two-factor", r.headers["Location"])

    def test_disable_needs_password_and_code(self):
        from core import totp
        c = login(self.app, "analyst", "Analyst@123")
        key, codes = self.enable(c)
        c.post("/profile/two-factor/disable", data={"csrf_token": csrf(c, "/profile/"), "password": "Analyst@123",
                                                    "code": "000000"})
        conn = database.connect(self.app.config["DATABASE"])
        self.assertEqual(conn.execute("SELECT totp_enabled FROM users WHERE username = 'analyst'").fetchone()[0], 1)
        c.post("/profile/two-factor/disable", data={"csrf_token": csrf(c, "/profile/"), "password": "Analyst@123",
                                                    "code": codes[1]})
        self.assertEqual(conn.execute("SELECT totp_enabled FROM users WHERE username = 'analyst'").fetchone()[0], 0)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM recovery_codes").fetchone()[0], 0)
        conn.close()

    def test_second_factor_failures_lock_the_account(self):
        c = login(self.app, "analyst", "Analyst@123")
        self.enable(c)
        c2, _ = self.sign_in("analyst", "Analyst@123")
        for _ in range(self.app.config["MAX_LOGIN_ATTEMPTS"]):
            c2.post("/login/two-factor", data={"csrf_token": csrf(c2, "/login"), "code": "000000"})
        conn = database.connect(self.app.config["DATABASE"])
        self.assertIsNotNone(conn.execute("SELECT locked_until FROM users WHERE username = 'analyst'").fetchone()[0])
        conn.close()


class AccountSecurityTests(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp = make_app()

    def tearDown(self):
        self.tmp.cleanup()

    def test_lockout_is_stored_and_admin_can_unlock(self):
        for _ in range(self.app.config["MAX_LOGIN_ATTEMPTS"]):
            login(self.app, "viewer", "wrong")
        conn = database.connect(self.app.config["DATABASE"])
        row = conn.execute("SELECT id, locked_until FROM users WHERE username = 'viewer'").fetchone()
        conn.close()
        self.assertIsNotNone(row["locked_until"])
        self.assertEqual(login(self.app, "viewer", "Viewer@123").get("/").status_code, 302)   # still locked
        from core import security
        security._failed_logins.clear()                     # a restart forgets memory, not the lock
        self.assertEqual(login(self.app, "viewer", "Viewer@123").get("/").status_code, 302)
        admin = login(self.app)
        self.assertIn("Unlock", admin.get("/users").text)
        admin.post(f"/users/{row['id']}/unlock", data={"csrf_token": csrf(admin, "/users")})
        self.assertEqual(login(self.app, "viewer", "Viewer@123").get("/").status_code, 200)

    def test_idle_timeout(self):
        c = login(self.app)
        self.assertEqual(c.get("/").status_code, 200)
        with c.session_transaction() as s:
            s["last_seen"] -= self.app.config["IDLE_TIMEOUT_MINUTES"] * 60 + 5
        r = c.get("/findings/")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login", r.headers["Location"])
        self.assertIn("without activity", c.get("/login").text)


class DataExportTests(unittest.TestCase):
    def test_zip_of_csv_files(self):
        import zipfile
        app, tmp = make_app()
        try:
            seed_small(app, hosts=10, per_host=30)
            c = login(app)
            r = c.get("/admin/export-data.zip")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.mimetype, "application/zip")
            z = zipfile.ZipFile(io.BytesIO(r.data))
            self.assertEqual(set(z.namelist()), {"README.txt", "assets.csv", "vulnerabilities.csv", "findings.csv",
                                                 "scans.csv"})
            conn = database.connect(app.config["DATABASE"])
            for name in ("assets", "vulnerabilities", "findings", "scans"):
                rows = list(csv.reader(io.TextIOWrapper(z.open(f"{name}.csv"), encoding="utf-8")))
                self.assertEqual(len(rows) - 1, conn.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0], name)
            self.assertTrue(any(cell.startswith("'=") for row in csv.reader(
                io.TextIOWrapper(z.open("vulnerabilities.csv"), encoding="utf-8")) for cell in row))   # formula-safe
            self.assertIn("DATA_EXPORT", [r[0] for r in conn.execute("SELECT action FROM audit_log")])
            conn.close()
            self.assertIn(login(app, "analyst", "Analyst@123").get("/admin/export-data.zip").status_code, (302, 403))
        finally:
            tmp.cleanup()



class PolishTests(unittest.TestCase):
    def test_no_version_number_and_centred_sign_in_panel(self):
        app, tmp = make_app()
        try:
            anon = app.test_client()
            for url in ("/login", "/register"):
                html = anon.get(url).text
                self.assertNotIn("2.0", html, url)
                body = html.split('class="auth-side-body"')[1].split('class="auth-side-foot')[0]
                self.assertIn("auth-mark", body)
                self.assertEqual(body.count("<li>"), 3)
            c = login(app)
            for url in ("/", "/findings/", "/profile/", "/users"):
                html = c.get(url).text
                self.assertNotIn(">VulnSight 2.0<", html, url)
                self.assertNotRegex(html, r"VulnSight\s+2\.0", url)
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()


class RiskAcceptanceTests(unittest.TestCase):
    """Request -> approve by another admin -> SLA paused -> automatic expiry reopens the finding."""

    def setUp(self):
        self.app, self.tmp = make_app()
        seed_small(self.app, hosts=2, per_host=3)
        self.db = database.connect(self.app.config["DATABASE"])
        self.fid = self.db.execute("SELECT id FROM findings ORDER BY id LIMIT 1").fetchone()[0]
        self.analyst = login(self.app, "analyst", "Analyst@123")
        self.admin = login(self.app)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def ask(self, client, **form):
        url = f"/findings/{self.fid}"
        data = {"csrf_token": csrf(client, url), "reason": "No vendor patch yet; host retired next quarter.",
                "expires_on": (date.today() + timedelta(days=30)).isoformat(), "compensating": "Port blocked"}
        data.update(form)
        return client.post(f"/remediation/findings/{self.fid}/exception", data=data)

    def exc(self):
        return self.db.execute("SELECT * FROM risk_exceptions ORDER BY id DESC LIMIT 1").fetchone()

    def decide(self, client, action, exc_id=None):
        return client.post(f"/remediation/exceptions/{exc_id or self.exc()['id']}/{action}",
                           data={"csrf_token": csrf(client, "/remediation/exceptions"), "note": "ok"})

    def test_request_validation(self):
        self.ask(self.analyst, reason="too short")
        self.assertIsNone(self.exc())
        self.ask(self.analyst, expires_on=(date.today() + timedelta(days=400)).isoformat())
        self.assertIsNone(self.exc())
        self.ask(self.analyst, approver="analyst")
        self.assertIsNone(self.exc())
        viewer = login(self.app, "viewer", "Viewer@123")
        self.assertEqual(self.ask(viewer).status_code, 403)
        self.ask(self.analyst)
        self.assertEqual(self.exc()["status"], "Pending")
        self.ask(self.analyst)          # a second open request is refused
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM risk_exceptions").fetchone()[0], 1)

    def test_approve_pauses_sla_and_shows_everywhere(self):
        self.db.execute("UPDATE findings SET due_date = '2020-01-01' WHERE id = ?", (self.fid,))
        self.db.commit()
        overdue = lambda: self.analyst.get("/findings/?overdue=1").text.count(f'href="/findings/{self.fid}"')  # noqa: E731
        self.assertTrue(overdue())
        self.ask(self.analyst)
        self.assertIn("Waiting for approval", self.admin.get("/remediation/exceptions").text)
        self.assertEqual(self.decide(self.analyst, "approve").status_code, 403)      # analysts cannot decide
        self.decide(self.admin, "approve")
        f = self.db.execute("SELECT * FROM findings WHERE id = ?", (self.fid,)).fetchone()
        self.assertEqual((self.exc()["status"], f["exception_id"]), ("Approved", self.exc()["id"]))
        self.assertFalse(overdue())                                               # SLA paused
        self.assertIn(f'href="/findings/{self.fid}"', self.analyst.get("/findings/?exception=1").text)
        detail = self.analyst.get(f"/findings/{self.fid}").text
        self.assertIn("Accepted until", detail)
        self.assertIn("Risk acceptance approved", detail)                         # history entry
        self.assertTrue(self.db.execute("SELECT 1 FROM audit_log WHERE action = 'EXCEPTION_APPROVED'").fetchone())
        self.decide(self.admin, "revoke")
        self.assertIsNone(self.db.execute("SELECT exception_id FROM findings WHERE id = ?", (self.fid,)).fetchone()[0])
        self.assertTrue(overdue())

    def test_segregation_of_duties(self):
        self.ask(self.admin)                       # an administrator's own request ...
        self.decide(self.admin, "approve")         # ... cannot be approved by the same person
        self.assertEqual(self.exc()["status"], "Pending")
        self.assertIn("your request", self.admin.get("/remediation/exceptions").text)
        from core.security import create_user      # a second administrator can approve it
        create_user(self.db, "admin2", "Second Admin", "Admin2@123!", "admin")
        self.decide(login(self.app, "admin2", "Admin2@123!"), "approve")
        self.assertEqual(self.exc()["status"], "Approved")

    def test_named_approver_only(self):
        from core.security import create_user
        create_user(self.db, "admin2", "Second Admin", "Admin2@123!", "admin")
        self.ask(self.analyst, approver="admin2")
        self.decide(self.admin, "approve")
        self.assertEqual(self.exc()["status"], "Pending")
        self.decide(login(self.app, "admin2", "Admin2@123!"), "reject")
        self.assertEqual(self.exc()["status"], "Rejected")

    def test_expiry_reopens_finding(self):
        from core.exceptions import expire_due
        self.db.execute("UPDATE findings SET status = 'In Progress' WHERE id = ?", (self.fid,))
        self.db.commit()
        self.ask(self.analyst)
        self.decide(self.admin, "approve")
        later = date.today() + timedelta(days=31)
        self.assertEqual(expire_due(self.db, later), 1)
        f = self.db.execute("SELECT * FROM findings WHERE id = ?", (self.fid,)).fetchone()
        self.assertEqual((f["status"], f["due_date"], f["exception_id"]), ("Open", later.isoformat(), None))
        self.assertEqual(self.exc()["status"], "Expired")
        self.assertEqual(expire_due(self.db, later), 0)
        self.assertIn("Expired", self.admin.get("/remediation/exceptions?tab=closed").text)

    def test_nav_count_and_sorting(self):
        self.ask(self.analyst)
        html = self.admin.get("/").text
        self.assertRegex(html, r'Risk acceptance</span>\s*<em class="count warn"[^>]*>1<')
        for key in ("finding", "risk", "requested", "expires"):
            self.assertEqual(self.admin.get(f"/remediation/exceptions?sort={key}&dir=asc").status_code, 200)


class CommentTests(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp = make_app()
        seed_small(self.app, hosts=1, per_host=2)
        self.db = database.connect(self.app.config["DATABASE"])
        self.fid = self.db.execute("SELECT id FROM findings LIMIT 1").fetchone()[0]
        self.url = f"/findings/{self.fid}"

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def post(self, client, body):
        return client.post(f"{self.url}/comments", data={"csrf_token": csrf(client, self.url), "body": body})

    def test_add_show_and_delete(self):
        analyst = login(self.app, "analyst", "Analyst@123")
        self.post(analyst, "Change ticket CHG-1042 raised <b>today</b>")
        html = analyst.get(self.url).text
        self.assertIn("Change ticket CHG-1042 raised &lt;b&gt;today&lt;/b&gt;", html)      # escaped
        self.post(analyst, "x" * 2001)
        self.post(analyst, "   ")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM finding_comments").fetchone()[0], 1)
        cid = self.db.execute("SELECT id FROM finding_comments").fetchone()[0]
        viewer = login(self.app, "viewer", "Viewer@123")
        self.assertEqual(self.post(viewer, "hello").status_code, 403)
        self.assertNotIn('name="body"', viewer.get(self.url).text)
        from core.security import create_user
        create_user(self.db, "analyst2", "Other Analyst", "Analyst2@123!", "analyst")
        other = login(self.app, "analyst2", "Analyst2@123!")
        r = other.post(f"{self.url}/comments/{cid}/delete", data={"csrf_token": csrf(other, self.url)})
        self.assertEqual(r.status_code, 403)                  # not their comment
        admin = login(self.app)
        admin.post(f"{self.url}/comments/{cid}/delete", data={"csrf_token": csrf(admin, self.url)})
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM finding_comments").fetchone()[0], 0)
        self.assertTrue(self.db.execute("SELECT 1 FROM audit_log WHERE action = 'COMMENT_DELETE'").fetchone())


class SavedFilterTests(unittest.TestCase):
    def setUp(self):
        self.app, self.tmp = make_app()
        self.c = login(self.app, "viewer", "Viewer@123")       # every role may save filters

    def tearDown(self):
        self.tmp.cleanup()

    def save(self, name, query, page="findings"):
        return self.c.post(f"/saved-filters/{page}", data={"csrf_token": csrf(self.c), "name": name, "query": query})

    def test_save_list_use_and_delete(self):
        r = self.save("Overdue P1", "priority=P1&overdue=1&page=4")
        self.assertEqual(r.headers["Location"], "/findings/?priority=P1&overdue=1")
        html = self.c.get("/findings/").text
        self.assertIn("Overdue P1", html)
        self.assertIn('href="?priority=P1&amp;overdue=1"', html)
        self.assertNotIn("Overdue P1", self.c.get("/assets/").text)          # per page
        self.save("Overdue P1", "priority=P1")                               # same name updates
        conn = database.connect(self.app.config["DATABASE"])
        rows = conn.execute("SELECT id, query FROM saved_filters").fetchall()
        self.assertEqual([r["query"] for r in rows], ["priority=P1"])
        self.save("", "priority=P2")
        self.save("Nothing", "page=2")
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM saved_filters").fetchone()[0], 1)
        self.assertEqual(self.save("x", "a=1", page="users").status_code, 404)
        other = login(self.app, "analyst", "Analyst@123")
        self.assertNotIn("Overdue P1", other.get("/findings/").text)
        r = other.post(f"/saved-filters/{rows[0]['id']}/delete", data={"csrf_token": csrf(other)})
        self.assertEqual(r.status_code, 404)                                  # not theirs
        self.c.post(f"/saved-filters/{rows[0]['id']}/delete", data={"csrf_token": csrf(self.c)})
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM saved_filters").fetchone()[0], 0)
        conn.close()

    def test_limit(self):
        from routes.saved import LIMIT
        for i in range(LIMIT + 1):
            self.save(f"f{i}", f"q={i}", page="vulnerabilities")
        conn = database.connect(self.app.config["DATABASE"])
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM saved_filters").fetchone()[0], LIMIT)
        conn.close()


class LabEndToEndTests(unittest.TestCase):
    """The real lab evidence, end to end: Nmap discovery -> OpenVAS baseline -> four services fixed
    (rexec 512, rsh 514, telnet 23, distcc 3632) -> OpenVAS rescan."""
    REAL = os.path.join(DATA, "samples", "real")
    FIXED_PORTS = (23, 512, 514, 3632)

    @classmethod
    def setUpClass(cls):
        from core.workflow import change_status
        cls.app, cls.tmp = make_app()
        cls.conn = database.connect(cls.app.config["DATABASE"])

        def load(name, scan_type):
            with open(os.path.join(cls.REAL, name), "rb") as fh:
                return run_import(cls.conn, name, fh.read(), "analyst", scan_type=scan_type)
        cls.discovery = load("nmap_lab.xml", "import")
        cls.baseline = load("openvas_baseline.xml", "baseline")
        cls.baseline_counts = dict(cls.conn.execute(
            "SELECT v.severity, COUNT(*) FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id "
            "GROUP BY v.severity").fetchall())
        cls.fixed = [r[0] for r in cls.conn.execute(
            f"SELECT id FROM findings WHERE port IN ({','.join('?' * len(cls.FIXED_PORTS))})", cls.FIXED_PORTS)]
        for fid in cls.fixed:
            change_status(cls.conn, fid, "Fixed", "analyst", "Service disabled on the lab target")
        cls.rescan = load("openvas_rescan.xml", "rescan")

    @classmethod
    def tearDownClass(cls):
        cls.conn.close()
        cls.tmp.cleanup()

    def finding(self, port, title_part):
        return self.conn.execute("SELECT f.* FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id "
                                 "WHERE f.port = ? AND v.title LIKE ?", (port, f"%{title_part}%")).fetchone()

    def test_discovery_and_baseline(self):
        self.assertEqual(self.discovery["source"], "Nmap")
        self.assertEqual(self.discovery["services"], 23)
        scans = self.conn.execute("SELECT scan_type, source FROM scans ORDER BY id").fetchall()
        self.assertEqual([tuple(s) for s in scans],
                         [("discovery", "Nmap"), ("baseline", "OpenVAS"), ("rescan", "OpenVAS")])
        self.assertEqual(self.baseline["new"], 59)
        self.assertEqual(self.baseline_counts, {"Critical": 10, "High": 6, "Medium": 38, "Low": 5})
        a = self.conn.execute("SELECT environment, exposure FROM assets WHERE ip_address = '192.168.56.101'").fetchone()
        self.assertEqual(tuple(a), ("Lab / Sandbox", "Isolated"))      # LAB_SUBNETS
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0], 1)

    def test_rescan_outcomes(self):
        self.assertEqual(len(self.fixed), 4)
        self.assertEqual((self.rescan["total"], self.rescan["closed"], self.rescan["reopened"],
                          self.rescan["needs_review"]), (53, 4, 0, 2))
        for fid in self.fixed:                                   # the four remediated services
            f = self.conn.execute("SELECT status FROM findings WHERE id = ?", (fid,)).fetchone()
            self.assertEqual(f["status"], "Closed")
        verified = self.conn.execute("SELECT COUNT(*) FROM reassessments WHERE result = 'Verified Fixed'").fetchone()[0]
        self.assertEqual(verified, 4)
        for port, title in ((8009, "Ghostcat"), (80, "phpinfo")):  # missed by the rescan, never fixed
            f = self.finding(port, title)
            self.assertEqual((f["status"], f["review_flag"]), ("Open", "Not re-detected"))
        others = self.conn.execute("SELECT status, review_flag, COUNT(*) FROM findings WHERE id NOT IN "
                                   f"({','.join(map(str, self.fixed))}) AND review_flag IS NULL "
                                   "GROUP BY status, review_flag").fetchall()
        self.assertEqual([tuple(r) for r in others], [("Open", None, 53)])

    def test_pages_show_the_lab_results(self):
        c = login(self.app, "analyst", "Analyst@123")
        self.assertIn("Not re-detected", c.get("/findings/?review=1").text + c.get("/remediation/reassessment").text)
        html = c.get("/import/").text
        for text in ("nmap_lab.xml", "openvas_baseline.xml", "openvas_rescan.xml", "OpenVAS baseline XML"):
            self.assertIn(text, html)
        r = c.get("/import/template/openvas-rescan")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"CLP-Lab-Baseline", r.data)
        r.close()
