"""Production server (Waitress), new password on first sign-in, and the Help page."""
import os
import re
import socket
import subprocess
import sys
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import database                               # noqa: E402
from tests.test_improvements import DATA, csrf, login, make_app  # noqa: E402

ROOT = os.path.dirname(DATA)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class WaitressServerTests(unittest.TestCase):
    """python app.py (and run.bat) serve the app with Waitress, not Flask's development server."""

    def test_python_app_py_serves_with_waitress(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            port = free_port()
            env = {k: v for k, v in os.environ.items() if k not in ("SECRET_KEY", "FLASK_DEBUG")}
            env.update(PORT=str(port), DATABASE=os.path.join(tmp, "t.db"), FEEDS_ONLINE="0", PYTHONUNBUFFERED="1")
            proc = subprocess.Popen([sys.executable, "app.py"], cwd=ROOT, env=env, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                first = proc.stdout.readline()
                self.assertIn(f"Open http://127.0.0.1:{port}", first)
                for _ in range(50):
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{port}/login", timeout=5) as r:
                            self.assertEqual(r.status, 200)
                            self.assertEqual(r.headers["Server"], "VulnSight")
                        break
                    except OSError:
                        time.sleep(0.2)
                else:
                    self.fail("server did not answer")
            finally:
                proc.terminate()
                out = first + proc.communicate(timeout=10)[0]
            self.assertNotIn("development server", out)
            self.assertNotIn("Werkzeug", out)

    def test_waitress_is_a_requirement_and_run_bat_uses_app_py(self):
        with open(os.path.join(ROOT, "requirements.txt"), encoding="utf-8") as fh:
            self.assertRegex(fh.read(), r"(?m)^waitress>=")
        with open(os.path.join(ROOT, "run.bat"), encoding="utf-8") as fh:
            bat = fh.read()
        self.assertIn("python app.py", bat)
        self.assertNotIn("flask --app app run", bat)


class FirstSignInPasswordTests(unittest.TestCase):
    """Accounts that still have their default password must set a new one at the first sign-in."""

    def setUp(self):
        self.app, self.tmp = make_app()

    def tearDown(self):
        self.tmp.cleanup()

    def post_login(self, user, pw, nxt=""):
        c = self.app.test_client()
        tok = csrf(c, "/login")
        r = c.post("/login" + (f"?next={nxt}" if nxt else ""), data={"username": user, "password": pw, "csrf_token": tok})
        return c, r

    def set_password(self, c, new, confirm=None):
        return c.post("/login/new-password", data={"csrf_token": csrf(c, "/login/new-password"), "new": new,
                                                   "confirm": new if confirm is None else confirm})

    def audit_actions(self, user):
        conn = database.connect(self.app.config["DATABASE"])
        rows = [r[0] for r in conn.execute("SELECT action FROM audit_log WHERE username = ? ORDER BY id", (user,))]
        conn.close()
        return rows

    def test_each_default_account_is_sent_to_set_a_new_password(self):
        for user, pw in (("admin", "Admin@123"), ("analyst", "Analyst@123"), ("viewer", "Viewer@123")):
            c, r = self.post_login(user, pw)
            self.assertEqual(r.status_code, 302, user)
            self.assertTrue(r.headers["Location"].endswith("/login/new-password"), user)
            page = c.get("/login/new-password").text
            self.assertIn("Set a new password", page)
            self.assertIn("At least 10 characters", page)
            self.assertNotIn('class="sidebar"', page)                       # no way around it
            for url in ("/", "/findings/", "/profile/", "/help"):
                r = c.get(url)
                self.assertEqual(r.status_code, 302, url)
                self.assertTrue(r.headers["Location"].endswith("/login/new-password"), url)
            self.assertEqual(c.get("/notifications/count", headers={"X-Requested-With": "fetch"}).status_code, 403)

    def test_the_password_rules_apply(self):
        c, _ = self.post_login("analyst", "Analyst@123")
        self.assertIn("at least 10 characters", self.set_password(c, "short").text)
        self.assertIn("must not contain the username", self.set_password(c, "Analyst#2026x").text)
        # the named analysts also start with Analyst@123, which passes the rules for them: it is refused anyway
        m, r = self.post_login("m.haddad", "Analyst@123")
        self.assertTrue(r.headers["Location"].endswith("/login/new-password"))
        self.assertIn("different from the default", self.set_password(m, "Analyst@123").text)
        self.assertIn("do not match", self.set_password(c, "Br1ght#Harbour", "Br1ght#Harb0ur").text)
        self.assertEqual(c.get("/").status_code, 302)                       # still not through

    def test_after_the_change_everything_works_normally(self):
        c, _ = self.post_login("analyst", "Analyst@123", nxt="/findings/")
        r = self.set_password(c, "Br1ght#Harbour")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].endswith("/findings/"))      # continues where it was going
        page = c.get("/findings/")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Your new password is set", page.text)
        self.assertEqual(self.post_login("analyst", "Analyst@123")[1].status_code, 200)   # old one is gone
        c2, r = self.post_login("analyst", "Br1ght#Harbour")
        self.assertNotIn("new-password", r.headers["Location"])
        self.assertEqual(c2.get("/").status_code, 200)
        self.assertEqual(self.audit_actions("analyst")[:3], ["LOGIN_SUCCESS", "PASSWORD_CHANGE_REQUIRED", "PASSWORD_CHANGE"])
        conn = database.connect(self.app.config["DATABASE"])
        self.assertTrue(conn.execute("SELECT password_changed_at FROM users WHERE username = 'analyst'").fetchone()[0])
        conn.close()

    def test_other_accounts_are_not_asked(self):
        from core.security import create_user
        conn = database.connect(self.app.config["DATABASE"])
        create_user(conn, "dana", "Dana Ali", "Qu1et#Lagoon", "analyst")
        conn.close()
        c, r = self.post_login("dana", "Qu1et#Lagoon")
        self.assertNotIn("new-password", r.headers["Location"])
        self.assertEqual(c.get("/").status_code, 200)
        r = c.get("/login/new-password")
        self.assertEqual(r.status_code, 302)                                # nothing to change

    def test_sign_out_is_possible_from_the_change_page(self):
        c, _ = self.post_login("viewer", "Viewer@123")
        r = c.post("/logout", data={"csrf_token": csrf(c, "/login/new-password")})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(c.get("/login/new-password").status_code, 302)
        self.assertIn("/login", c.get("/").headers["Location"])

    def test_two_factor_accounts_change_it_after_the_second_factor(self):
        from core import totp
        conn = database.connect(self.app.config["DATABASE"])
        secret = totp.new_secret()
        conn.execute("UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE username = 'admin'", (secret,))
        conn.commit()
        conn.close()
        c, r = self.post_login("admin", "Admin@123")
        self.assertIn("/login/two-factor", r.headers["Location"])
        r = c.post("/login/two-factor", data={"csrf_token": csrf(c, "/login/two-factor"), "code": totp.code_at(secret)})
        self.assertTrue(r.headers["Location"].endswith("/login/new-password"))
        self.assertEqual(self.set_password(c, "Br1ght#Harbour").status_code, 302)
        self.assertEqual(c.get("/").status_code, 200)


if __name__ == "__main__":
    unittest.main()
