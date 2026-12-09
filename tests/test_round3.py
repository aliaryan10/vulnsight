"""
tests/test_round3.py - Tests for the third improvement round (run: python -m unittest -v).

Groups
  ExportTests         every CSV / JSON export downloads completely (streamed from its own connection)
"""
import csv
import io
import json
import os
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


if __name__ == "__main__":
    unittest.main()
