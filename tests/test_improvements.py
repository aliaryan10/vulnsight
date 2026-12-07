"""
tests/test_improvements.py - Tests for the second improvement round (run: python -m unittest -v).

Groups
  SignInPageTests     plain sign-in: monitoring notice, no demo accounts, request-access link
  TimezoneTests       timestamps stored in UTC, shown in config.TIMEZONE (Asia/Bahrain)
"""
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import database, timeutil                            # noqa: E402
from core.importer import run_import                            # noqa: E402


def make_app(**extra):
    from app import bootstrap, create_app
    tmp = tempfile.TemporaryDirectory()
    app = create_app(DATABASE=os.path.join(tmp.name, "t.db"), TESTING=True, **extra)
    conn = database.connect(app.config["DATABASE"])
    bootstrap(conn)
    conn.close()
    return app, tmp


def login(app, user="admin", pw="Admin@123"):
    c = app.test_client()
    tok = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").text).group(1)
    c.post("/login", data={"username": user, "password": pw, "csrf_token": tok})
    return c


def csrf(client, url="/"):
    return re.search(r'name="csrf_token" value="([^"]+)"', client.get(url).text).group(1)


class SignInPageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app, cls.tmp = make_app()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_login_page_is_plain(self):
        html = self.app.test_client().get("/login").text
        self.assertIn("Authorised users only. Activity on this system is monitored and logged.", html)
        self.assertIn("Request access", html)
        for gone in ("Admin@123", "Demo accounts", "Fix what matters first", "Welcome back", "gradient"):
            self.assertNotIn(gone, html)

    def test_register_page_matches(self):
        html = self.app.test_client().get("/register").text
        self.assertIn("auth-card", html)
        self.assertIn("monitored and logged", html)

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


if __name__ == "__main__":
    unittest.main()
