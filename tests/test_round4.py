"""Final-round tests: offline assets, search fields, threat intelligence, data realism,
priority explanations, notifications and My work."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import database                                       # noqa: E402
from tests.test_improvements import DATA, csrf, login, make_app  # noqa: E402,F401

ROOT = os.path.dirname(DATA)


class NoExternalRequestTests(unittest.TestCase):
    """The browser must never load anything from outside the network (internal bank network)."""
    # attributes / CSS that make the browser fetch something by itself
    LOADERS = re.compile(r"""(?:src|href|action|poster|data)\s*=\s*["']\s*(?:https?:)?//|url\(\s*["']?\s*(?:https?:)?//"""
                         r"""|@import\s+["']?\s*(?:https?:)?//|fetch\(\s*["']\s*(?:https?:)?//""", re.I)

    def files(self):
        for folder, exts in (("templates", (".html",)), ("static/css", (".css",)), ("static/js", (".js",)),
                             ("static/vendor", (".css",))):
            for dirpath, _, names in os.walk(os.path.join(ROOT, folder)):
                for n in names:
                    if n.endswith(exts):
                        yield os.path.join(dirpath, n)

    def test_no_external_loads_in_templates_css_js(self):
        offenders = []
        for path in self.files():
            with open(path, encoding="utf-8") as fh:
                for no, line in enumerate(fh, 1):
                    for m in self.LOADERS.finditer(line):
                        # plain hyperlinks the user clicks are allowed (<a href>), nothing that loads itself
                        if not re.search(r"<a\b[^>]*$", line[:m.start()]):
                            offenders.append(f"{os.path.relpath(path, ROOT)}:{no}: {line.strip()[:90]}")
        self.assertEqual(offenders, [])

    def test_fonts_are_self_hosted(self):
        css = open(os.path.join(ROOT, "static", "vendor", "fonts", "fonts.css"), encoding="utf-8").read()
        for family in ("Inter", "JetBrains Mono"):
            self.assertIn(f"font-family: '{family}'", css)
        for url in re.findall(r"url\(([^)]+)\)", css):
            self.assertTrue(os.path.exists(os.path.join(ROOT, "static", "vendor", "fonts", url)), url)

    def test_csp_allows_only_self(self):
        app, tmp = make_app()
        try:
            csp = login(app).get("/").headers["Content-Security-Policy"]
        finally:
            tmp.cleanup()
        self.assertNotIn("http", csp)
        self.assertIn("font-src 'self'", csp)
