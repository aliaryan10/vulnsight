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
from tests.test_improvements import NEW_PASSWORD, make_app, password_now  # noqa: E402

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
        page.fill("input[name=password]", password_now(self.app, user, password))
        page.press("input[name=password]", "Enter")
        page.wait_for_load_state("networkidle")
        if "/login/new-password" in page.url:                  # first sign-in with a default password
            page.fill("input[name=new]", NEW_PASSWORD)
            page.fill("input[name=confirm]", NEW_PASSWORD)
            page.press("input[name=confirm]", "Enter")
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


AUDIT_PAGES = ["/", "/findings/", "/vulnerabilities/", "/assets/", "/remediation/", "/remediation/exceptions",
               "/remediation/reassessment", "/reports/", "/reports/executive", "/reports/compare", "/import/",
               "/intel/", "/risk-model", "/notifications/", "/profile/", "/help", "/search?q=issue",
               "/findings/?q=criticality:banana", "/findings/1", "/assets/1", "/vulnerabilities/1"]
OVERFLOW_JS = """() => {
  const out = [], de = document.documentElement;
  if (de.scrollWidth > de.clientWidth + 1) out.push(`page ${de.scrollWidth}>${de.clientWidth}`);
  document.querySelectorAll('.table-wrap, .card-x, .page-head, .topbar').forEach(el => {
    if (el.offsetParent !== null && el.scrollWidth > el.clientWidth + 1)
      out.push(`${el.className.split(' ')[0]} "${(el.closest('.card-x')?.querySelector('h2, b')?.textContent || '').trim().slice(0, 30)}" ${el.scrollWidth}>${el.clientWidth}`);
  });
  return out;
}"""


class LayoutAndConsoleTests(BrowserTestCase):
    """Every page for every role at 1366 and 1920 px: no console error, no external request,
    nothing wider than its box."""

    def test_pages_fit_and_log_no_errors(self):
        problems = []
        for user, pw in (("admin", "Admin@123"), ("analyst", "Analyst@123"), ("viewer", "Viewer@123")):
            for width in (1366, 1920):
                page = self.page_for(user, pw, width)
                for url in AUDIT_PAGES:
                    r = page.goto(self.base + url)
                    page.wait_for_load_state("networkidle")
                    if r.status != 200:
                        problems.append(f"{user}@{width} {url}: HTTP {r.status}")
                    for issue in page.evaluate(OVERFLOW_JS):
                        problems.append(f"{user}@{width} {url}: {issue}")
                problems += [f"{user}@{width}: {e}" for e in page.errors]
                problems += [f"{user}@{width}: external {u}" for u in page.external]
        self.assertEqual(problems, [])


class InteractionTests(BrowserTestCase):
    def test_priority_badge_explains_itself_on_hover(self):
        page = self.page_for()
        page.goto(self.base + "/findings/")
        badge = page.locator(".table-x .badge-x[class*=prio-]").first
        badge.hover()
        tip = page.locator(".vs-tip.show")
        tip.wait_for()
        self.assertRegex(tip.inner_text(), r"^P[1-4] · \w+: risk score .+, fix within \d+ days$")

    def test_cve_ids_on_threat_intelligence_stay_on_one_line(self):
        # With real KEV names the Name column squeezes the CVE column at 1366 px.
        # Squeeze every CVE cell to its narrowest; the ID must still be one line.
        page = self.page_for(width=1366)
        page.goto(self.base + "/intel/")
        lines = page.evaluate("""() => {
          const cells = [...document.querySelectorAll('#intelPage td')]
            .filter(td => /^CVE-\\d{4}-\\d+$/.test(td.textContent.trim()));
          cells.forEach(td => { td.style.width = '1px'; });
          return cells.map(td => { const r = document.createRange(); r.selectNodeContents(td);
            const tops = new Set([...r.getClientRects()].map(x => Math.round(x.top)));
            return [td.textContent.trim(), tops.size]; }); }""")
        self.assertTrue(lines, "no CVE cells found on the Threat Intelligence page")
        self.assertEqual([c for c, n in lines if n != 1], [])

    def test_bell_opens_and_marks_read(self):
        conn = database.connect(self.app.config["DATABASE"])
        from core.notifications import notify
        notify(conn, "analyst", "assigned", "VLN-000001 was assigned to you by admin", "/findings/1", key="t1")
        conn.commit()
        conn.close()
        page = self.page_for("analyst", "Analyst@123")
        self.assertEqual(page.locator("#bell .bell-count").inner_text(), "1")
        page.click("#bell [data-menu]")
        page.locator(".bell-menu .bell-title", has_text="VLN-000001 was assigned to you").wait_for()
        page.click(".bell-menu .bell-readall button")
        page.locator("#bell .bell-count").wait_for(state="detached")
        page.locator(".flash-stack .alert", has_text="marked read").wait_for()
        self.assertEqual(page.errors, [])

    def test_feed_refresh_updates_the_card_without_reload(self):
        page = self.page_for("analyst", "Analyst@123")
        page.goto(self.base + "/intel/")
        page.evaluate("window.__marker = 1")              # survives only if the page is not reloaded
        page.locator('.feed-card[data-feed="kev"] button[name=offline]').click()
        page.locator('.feed-card[data-feed="kev"] .feed-result', has_text="known-exploited CVEs loaded").wait_for(timeout=20000)
        self.assertEqual(page.evaluate("window.__marker"), 1)
        page.locator(".flash-stack .alert-success").wait_for()
        self.assertEqual(page.errors, [])

    def test_posted_form_button_shows_a_spinner(self):
        page = self.page_for()
        page.goto(self.base + "/findings/1")
        page.evaluate("""() => window.addEventListener('submit', (e) =>
            sessionStorage.setItem('busy', String(e.submitter.disabled) + (e.submitter.querySelector('.spinner-border') ? ' spinner' : '')))""")
        page.click("form[action$='/assign'] button[type=submit]")
        page.wait_for_load_state("networkidle")
        self.assertEqual(page.evaluate("sessionStorage.getItem('busy')"), "true spinner")
        page.locator(".flash-stack .alert", has_text="Assignment updated").wait_for()


if __name__ == "__main__":
    unittest.main()
