"""
tests/test_browser.py - checks in a real browser (Playwright + Chromium).

    pip install -r requirements-dev.txt
    python -m playwright install chromium

Skipped automatically when Playwright or its browser is not installed, so the rest of the
suite still runs anywhere. Set PLAYWRIGHT_CHROMIUM to use an existing Chromium binary.
"""
import os
import re
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import database                                       # noqa: E402
from tests.test_improvements import make_app                    # noqa: E402

try:
    from playwright.sync_api import sync_playwright
except ImportError:                                             # pragma: no cover
    sync_playwright = None

CHART_PAGES = ["/", "/reports/", "/remediation/reassessment"]


def chromium_path():
    for path in (os.environ.get("PLAYWRIGHT_CHROMIUM"), "/opt/pw-browsers/chromium"):
        if path and os.path.exists(path):
            return path
    return None


def seed(app):
    """A small but varied dataset: every chart has something to draw."""
    from core.importer import run_import
    from core.workflow import change_status, verify_finding
    rows = ["hostname,ip_address,title,cve_id,cvss_score,port"]
    for h in range(12):
        for i in range(10):
            rows.append(f"srv-{h:02d},10.1.{h}.5,Issue {i},CVE-2024-{1000 + i},{(i % 10) + 0.5},{8000 + i}")
    conn = database.connect(app.config["DATABASE"])
    run_import(conn, "base.csv", "\n".join(rows).encode(), "analyst", scan_type="baseline")
    ids = [r[0] for r in conn.execute("SELECT id FROM findings ORDER BY id LIMIT 30")]
    for n, fid in enumerate(ids):
        change_status(conn, fid, "Fixed", "analyst")
        if n % 3:
            verify_finding(conn, fid, n % 5 == 0, "analyst", "Manual", "checked")
    conn.close()


@unittest.skipIf(sync_playwright is None, "Playwright is not installed (pip install -r requirements-dev.txt)")
class BrowserTestCase(unittest.TestCase):
    """Runs the app on a local port and drives it with Chromium."""
    users = (("admin", "Admin@123"),)

    @classmethod
    def setUpClass(cls):
        from werkzeug.serving import make_server
        cls.app, cls.tmp = make_app()
        seed(cls.app)
        cls.server = make_server("127.0.0.1", 0, cls.app, threaded=True)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.pw = sync_playwright().start()
        try:
            cls.browser = cls.pw.chromium.launch(executable_path=chromium_path())
        except Exception as exc:                               # browser not installed
            cls.pw.stop()
            cls.server.shutdown()
            cls.tmp.cleanup()
            raise unittest.SkipTest(f"Chromium not available: {exc}")

    @classmethod
    def tearDownClass(cls):
        cls.browser.close()
        cls.pw.stop()
        cls.server.shutdown()
        cls.tmp.cleanup()

    def page_for(self, user="admin", password="Admin@123", width=1440):
        ctx = self.browser.new_context(viewport={"width": width, "height": 900})
        page = ctx.new_page()
        page.errors = []
        page.on("pageerror", lambda e: page.errors.append(str(e)))
        page.on("console", lambda m: page.errors.append(m.text) if m.type == "error" else None)
        page.on("requestfailed", lambda r: page.errors.append(f"request failed: {r.url}"))
        page.external = []
        page.on("request", lambda r: page.external.append(r.url)
                if not r.url.startswith((self.base, "data:", "blob:")) else None)
        page.goto(self.base + "/login")
        page.fill("input[name=username]", user)
        page.fill("input[name=password]", password)
        page.press("input[name=password]", "Enter")
        page.wait_for_load_state("networkidle")
        self.addCleanup(ctx.close)
        return page


HOVER_JS = """(canvas) => {
  const chart = Chart.getChart(canvas);
  if (!chart) return null;
  for (let d = 0; d < chart.data.datasets.length; d++) {
    const meta = chart.getDatasetMeta(d);
    if (meta.hidden) continue;
    const values = chart.data.datasets[d].data;
    for (let i = 0; i < meta.data.length; i++) {
      const v = values[i];
      if (v === null || v === undefined || v === 0 || (typeof v === 'object' && !v)) continue;
      const pos = meta.data[i].tooltipPosition(true);
      return { x: pos.x, y: pos.y, type: chart.config.type };
    }
  }
  return { empty: true };
}"""


class ChartTooltipTests(BrowserTestCase):
    def test_every_chart_shows_a_tooltip(self):
        page = self.page_for()
        hovered = 0
        for url in CHART_PAGES:
            page.goto(self.base + url)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(500)                       # chart animation
            canvases = page.query_selector_all("canvas")
            self.assertTrue(canvases, f"no chart on {url}")
            for canvas in canvases:
                canvas.scroll_into_view_if_needed()
                page.wait_for_timeout(450)
                target = canvas.evaluate(HOVER_JS)
                name = canvas.get_attribute("id") or "?"
                self.assertIsNotNone(target, f"{url} #{name}: not a Chart.js chart")
                if target.get("empty"):
                    continue
                box = canvas.bounding_box()
                page.mouse.move(box["x"] + target["x"], box["y"] + target["y"])
                page.wait_for_timeout(250)
                shown = canvas.evaluate("c => { const t = Chart.getChart(c).tooltip;"
                                        " return t.getActiveElements().length > 0 && t.opacity > 0 && t.body.length > 0 }")
                self.assertTrue(shown, f"{url} #{name}: no tooltip on hover")
                hovered += 1
                page.mouse.move(1, 1)
        self.assertGreaterEqual(hovered, 6)
        self.assertEqual(page.errors, [])
        self.assertEqual(page.external, [])            # nothing loaded from outside the app


if __name__ == "__main__":
    unittest.main()
