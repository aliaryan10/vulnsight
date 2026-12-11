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


if __name__ == "__main__":
    unittest.main()
