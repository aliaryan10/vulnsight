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
  SortTests           every sortable header toggles asc / desc, shows an arrow, keeps the sort in the URL and pages
"""
import csv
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
        with open(os.path.join(DATA, "samples", "openvas_lab_report.xml"), "rb") as fh:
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
        self.assertIn("started in the background", c.get("/intel/").text)
        st = c.get("/intel/status").get_json()
        self.assertEqual(st["kev"]["state"], "done")
        self.assertFalse(st["kev"]["running"])
        self.assertIn("known-exploited", st["kev"]["message"])
        self.assertIn("Last run", c.get("/intel/").text)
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
        q = search.parse("priority:P1 os:linux", search.FINDINGS)
        self.assertEqual(q.ignored, ["os:linux"])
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
        found, html = self.rows("/findings/?q=priority:P9")
        self.assertEqual(found, set())
        self.assertIn("Priority must be P1, P2, P3 or P4", html)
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
        self.assertIn('data-insert="os:"', html)
        self.assertNotIn('data-insert="priority:"', html.split('class="search-field')[1].split("</div>\n  </div>")[0])
        self.assertIn('data-insert="priority:"', self.c.get("/findings/").text)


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


if __name__ == "__main__":
    unittest.main()
