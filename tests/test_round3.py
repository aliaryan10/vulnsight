"""
tests/test_round3.py - Tests for the third improvement round (run: python -m unittest -v).

Groups
  ExportTests         every CSV / JSON export downloads completely (streamed from its own connection)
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


if __name__ == "__main__":
    unittest.main()
