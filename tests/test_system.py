"""
tests/test_system.py - Automated tests for VulnSight (run: python -m unittest -v).

Groups
  RiskEngineTests     FR3  components, owner role, controls, guard-rails, bands, SLA
  CvssTests           FR2  CVSS v3.1 calculator vs NVD scores
  WorkflowTests       FR5  allowed / blocked transitions, verification rules
  ImporterTests       FR1  CSV, OpenVAS XML, Nmap XML parsing, dedup, rescan
  EnrichmentTests     FR2  NVD and KEV parsing
  WebSecurityTests    authentication, RBAC, CSRF, security headers, pages load
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import database, risk_engine                       # noqa: E402
from core.enrichment import parse_kev, parse_nvd_cve           # noqa: E402
from core.importer import (parse_csv, parse_nmap_xml, parse_openvas_xml,  # noqa: E402
                           run_import)
from core.cvss import base_score                                # noqa: E402
from core.risk_engine import Model, calculate, due_date_for, score_to_priority  # noqa: E402
from core.workflow import WorkflowError, change_status, verify_finding  # noqa: E402

DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


def fresh_db():
    conn = database.connect(":memory:")
    database.init_schema(conn)
    return conn


# --------------------------------------------------------------------------- FR3
LAPTOP = {"asset_type": "Laptop", "device_class": "Endpoint", "criticality": 2, "data_sensitivity": "Internal",
          "environment": "Corporate / End-User", "exposure": "Internal", "privilege_level": "Standard",
          "owner_role": "Employee", "ctl_edr": "None", "ctl_waf": "None", "ctl_segmentation": "None"}
CVE = {"source": "NVD", "cve_id": "CVE-X", "cvss_score": 7.8, "cvss_vector": "CVSS:3.1/AV:L", "epss": 0.04}


def score(asset=None, vuln=None, port=0):
    return calculate({**LAPTOP, **(asset or {})}, {**CVE, **(vuln or {})}, port, Model())


class RiskEngineTests(unittest.TestCase):
    def test_components_add_up(self):
        r = score()
        self.assertAlmostEqual(r.base, round(sum(r.components.values()), 1), places=1)

    def test_maximum_context_scores_100(self):
        r = score({"criticality": 4, "data_sensitivity": "Restricted", "environment": "Production",
                   "exposure": "Internet-facing", "privilege_level": "Administrator"},
                  {"cvss_score": 10.0, "in_kev": 1})
        self.assertEqual((r.score, r.priority), (100.0, "P1"))

    def test_owner_role_changes_priority(self):
        """Mentor feedback: same vulnerability, CEO laptop ranks above an intern laptop."""
        ceo = score({"owner_role": "Chief Executive Officer (CEO)", "criticality": 4, "data_sensitivity": "Restricted"})
        intern = score({"owner_role": "Intern", "criticality": 1})
        self.assertGreater(ceo.score, intern.score + 15)
        self.assertLess(["P1", "P2", "P3", "P4"].index(ceo.priority), ["P1", "P2", "P3", "P4"].index(intern.priority))

    def test_admin_privilege_raises_access(self):
        self.assertGreater(score({"privilege_level": "Administrator"}).components["access"],
                           score().components["access"])

    def test_only_verified_controls_reduce_risk(self):
        self.assertEqual(score({"ctl_edr": "Claimed"}).components["controls"], 0)
        self.assertLess(score({"ctl_edr": "Verified"}).components["controls"], 0)
        self.assertTrue(score({"ctl_edr": "Claimed"}).gaps)

    def test_waf_only_on_web_ports(self):
        web = {"asset_type": "Web Server", "device_class": "Server", "exposure": "Internet-facing", "ctl_waf": "Verified"}
        self.assertLess(score(web, port=443).components["controls"], score(web, port=22).components["controls"])

    def test_rule_r1_kev_exposed(self):
        r = score({"exposure": "DMZ"}, {"cvss_score": 5.3, "in_kev": 1})
        self.assertGreaterEqual(r.score, 90)
        self.assertIn("R1", r.rules)

    def test_rule_r2_kev_internal(self):
        r = score({"criticality": 1}, {"cvss_score": 5.0, "in_kev": 1})
        self.assertGreaterEqual(r.score, 75)

    def test_rule_r3_informational(self):
        self.assertLessEqual(score({"exposure": "Internet-facing"}, {"cvss_score": 0}).score, 15)

    def test_rule_r4_low_severity_capped(self):
        r = score({"criticality": 4, "exposure": "Internet-facing", "privilege_level": "Administrator"},
                  {"cvss_score": 3.9, "epss": 0.9})
        self.assertLessEqual(r.score, 55)

    def test_epss_tiers(self):
        self.assertGreater(score(vuln={"epss": 0.6}).components["exploit"], score(vuln={"epss": 0.001}).components["exploit"])

    def test_unknown_exploit_data_is_a_gap(self):
        r = score(vuln={"source": "Non-CVE", "cve_id": None, "epss": None, "exploit_maturity": "Unknown"})
        self.assertTrue(any("xploit" in g for g in r.gaps))

    def test_budget_is_normalised(self):
        m = Model(budget={"severity": 80, "business": 40, "exposure": 24, "exploit": 36, "access": 20})
        self.assertAlmostEqual(sum(m.normalised_budget().values()), 100.0)

    def test_priority_bands_and_sla(self):
        self.assertEqual([score_to_priority(x) for x in (75, 60, 50, 49.9)], ["P1", "P2", "P3", "P4"])
        self.assertEqual(due_date_for("P1", "2026-01-01 00:00:00"), "2026-01-08")


class CvssTests(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(base_score("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"), 7.8)

    def test_catalogue_scores_match_vectors(self):
        import json
        with open(os.path.join(DATA, "cve_catalog.json"), encoding="utf-8") as fh:
            cves = json.load(fh)
        bad = [c["cve_id"] for c in cves if c.get("cvss_vector", "").startswith("CVSS:3")
               and abs(base_score(c["cvss_vector"]) - c["cvss_score"]) > 0.05]
        self.assertEqual(bad, [])


# --------------------------------------------------------------------------- FR5
class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.conn = fresh_db()
        csv_text = ("asset_tag,hostname,ip_address,title,cve_id,cvss_score\n"
                    "AST-001,web01,10.0.0.1,Test vuln,CVE-2021-44228,10.0\n")
        run_import(self.conn, "f.csv", csv_text.encode(), "tester")
        self.fid = self.conn.execute("SELECT id FROM findings").fetchone()[0]

    def tearDown(self):
        self.conn.close()

    def status(self):
        return self.conn.execute("SELECT status FROM findings WHERE id = ?", (self.fid,)).fetchone()[0]

    def test_happy_path_to_closed(self):
        for s in ("In Progress", "Fixed", "Retest"):
            change_status(self.conn, self.fid, s, "tester")
        verify_finding(self.conn, self.fid, still_vulnerable=False, user="tester")
        self.assertEqual(self.status(), "Closed")
        r = self.conn.execute("SELECT score_before, score_after FROM reassessments").fetchone()
        self.assertGreater(r[0], 0)
        self.assertEqual(r[1], 0)

    def test_cannot_close_without_verification(self):
        with self.assertRaises(WorkflowError):
            change_status(self.conn, self.fid, "Closed", "tester")

    def test_cannot_skip_to_retest(self):
        with self.assertRaises(WorkflowError):
            change_status(self.conn, self.fid, "Retest", "tester")

    def test_failed_verification_reopens(self):
        change_status(self.conn, self.fid, "Fixed", "tester")
        verify_finding(self.conn, self.fid, still_vulnerable=True, user="tester")
        row = self.conn.execute("SELECT status, reopen_count FROM findings").fetchone()
        self.assertEqual((row[0], row[1]), ("Open", 1))

    def test_history_is_recorded(self):
        change_status(self.conn, self.fid, "In Progress", "tester", "starting")
        n = self.conn.execute("SELECT COUNT(*) FROM remediation_history WHERE finding_id = ?", (self.fid,)).fetchone()[0]
        self.assertEqual(n, 2)   # "identified" + "In Progress"


# --------------------------------------------------------------------------- FR1
class ImporterTests(unittest.TestCase):
    def setUp(self):
        self.conn = fresh_db()

    def tearDown(self):
        self.conn.close()

    def test_csv_detection(self):
        self.assertEqual(len(parse_csv("title,cvss_score\nA,5\n")["findings"]), 1)
        self.assertEqual(len(parse_csv("asset_tag,hostname,criticality\nA,h,3\n")["assets"]), 1)

    def test_duplicates_are_merged(self):
        csv_text = b"hostname,title,cve_id,cvss_score,port\nh1,T,CVE-1,5,80\nh1,T,CVE-1,5,80\n"
        stats = run_import(self.conn, "a.csv", csv_text, "t")
        self.assertEqual((stats["new"], stats["updated"]), (1, 1))

    def test_openvas_xml(self):
        """The real baseline scan of the lab target: 59 results above Log level, as in the scanner's own report."""
        with open(os.path.join(DATA, "samples", "real", "openvas_baseline.xml"), encoding="utf-8") as fh:
            parsed = parse_openvas_xml(fh.read())
        self.assertEqual(len(parsed["findings"]), 59)
        f = parsed["findings"][0]
        self.assertEqual((f["cve_id"], f["port"], f["ip_address"], f["cvss_score"]),
                         ("CVE-1999-0618", 512, "192.168.56.101", 10.0))
        from collections import Counter
        from core.cvss import severity
        self.assertEqual(Counter(severity(x["cvss_score"]) for x in parsed["findings"]),
                         Counter(Critical=10, High=6, Medium=38, Low=5))

    def test_nmap_xml(self):
        with open(os.path.join(DATA, "samples", "real", "nmap_lab.xml"), encoding="utf-8") as fh:
            parsed = parse_nmap_xml(fh.read())
        self.assertEqual(len(parsed["assets"]), 1)
        self.assertEqual(parsed["assets"][0]["ip_address"], "192.168.56.101")
        ports = {s["port"] for s in parsed["services"]}
        self.assertEqual(len(ports), 23)
        self.assertTrue({21, 23, 512, 514, 8009} <= ports)     # distcc (3632) is outside Nmap's top 1000

    def test_xml_attack_blocked(self):
        evil = ('<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
                '<report><result><name>&x;</name></result></report>')
        with self.assertRaises(Exception):
            parse_openvas_xml(evil)

    def test_rescan_closes_and_reopens(self):
        base = (b"hostname,title,cve_id,cvss_score\nh1,A,CVE-A,9\nh1,B,CVE-B,7\nh1,C,CVE-C,5\n"
                b"h1,E,CVE-E,6\nh2,D,CVE-D,5\n")
        run_import(self.conn, "base.csv", base, "t", scan_type="baseline")

        def fid(cve):
            return self.conn.execute("SELECT f.id FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id "
                                     "WHERE v.cve_id = ?", (cve,)).fetchone()[0]
        change_status(self.conn, fid("CVE-A"), "Fixed", "t")    # fixed, and gone from the rescan
        change_status(self.conn, fid("CVE-B"), "Fixed", "t")    # claimed fixed, but still present
        rescan = b"hostname,title,cve_id,cvss_score\nh1,B,CVE-B,7\nh1,C,CVE-C,5\n"
        stats = run_import(self.conn, "re.csv", rescan, "t", scan_type="rescan")
        st = {r[0]: (r[1], r[2]) for r in self.conn.execute(
            "SELECT v.cve_id, f.status, f.review_flag FROM findings f JOIN vulnerabilities v ON v.id = f.vuln_id")}
        self.assertEqual(st["CVE-A"], ("Closed", None))             # Fixed + gone -> verified fixed
        self.assertEqual(st["CVE-B"], ("Open", None))               # fix failed -> reopened
        self.assertEqual(st["CVE-C"], ("Open", None))               # still open, still reported
        self.assertEqual(st["CVE-E"], ("Open", "Not re-detected"))  # never fixed, gone -> needs review
        self.assertEqual(st["CVE-D"], ("Open", None))               # other asset not in rescan scope
        self.assertEqual((stats["closed"], stats["reopened"], stats["needs_review"]), (1, 1, 1))


# --------------------------------------------------------------------------- FR2
class EnrichmentTests(unittest.TestCase):
    def test_parse_nvd(self):
        item = {"cve": {"id": "CVE-X", "published": "2021-12-10T10:15:09",
                        "descriptions": [{"lang": "en", "value": "desc"}],
                        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
                            "baseScore": 10.0, "vectorString": "CVSS:3.1/AV:N", "baseSeverity": "CRITICAL"}}]},
                        "weaknesses": [{"description": [{"value": "CWE-917"}]}]}}
        r = parse_nvd_cve(item)
        self.assertEqual((r["cvss_score"], r["cwe"], r["published"]), (10.0, "CWE-917", "2021-12-10"))

    def test_parse_kev(self):
        r = parse_kev({"vulnerabilities": [{"cveID": "cve-2021-44228", "dateAdded": "2021-12-10"}]})
        self.assertEqual(r[0][0], "CVE-2021-44228")


# --------------------------------------------------------------------------- Web
class WebSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app import bootstrap, create_app
        cls.tmp = tempfile.TemporaryDirectory()
        cls.app = create_app(DATABASE=os.path.join(cls.tmp.name, "t.db"), TESTING=True)
        conn = database.connect(cls.app.config["DATABASE"])
        bootstrap(conn)
        run_import(conn, "f.csv", b"hostname,title,cve_id,cvss_score\nh1,T,CVE-1,9\n", "t")
        conn.close()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def login(self, user="admin", pw="Admin@123"):
        import re
        c = self.app.test_client()
        tok = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/login").text).group(1)
        r = c.post("/login", data={"username": user, "password": pw, "csrf_token": tok})
        return c, r

    def test_requires_login(self):
        r = self.app.test_client().get("/findings/")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login", r.headers["Location"])

    def test_wrong_password_rejected(self):
        _, r = self.login(pw="wrong")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Invalid username or password", r.data)

    def test_post_without_csrf_rejected(self):
        c, _ = self.login()
        self.assertEqual(c.post("/findings/1/status", data={"status": "Fixed"}).status_code, 400)

    def test_viewer_cannot_modify(self):
        import re
        c, _ = self.login("viewer", "Viewer@123")
        tok = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/").text).group(1)
        r = c.post("/findings/1/status", data={"status": "Fixed", "csrf_token": tok})
        self.assertEqual(r.status_code, 403)

    def test_security_headers(self):
        r = self.app.test_client().get("/login")
        self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")

    def test_all_pages_load(self):
        c, _ = self.login()
        for url in ("/", "/findings/", "/findings/1", "/assets/", "/assets/1", "/assets/1/edit", "/vulnerabilities/",
                    "/vulnerabilities/1", "/vulnerabilities/new", "/search?q=web", "/remediation/",
                    "/remediation/reassessment", "/import/", "/intel/", "/reports/", "/reports/executive", "/reports/compare", "/reports/compare?asset=h1",
                    "/risk-model", "/users", "/audit"):
            self.assertEqual(c.get(url).status_code, 200, url)


    def test_exact_finding_id_search(self):
        c, _ = self.login()
        r = c.get("/findings/?q=1")
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].endswith("/findings/1"))
        self.assertEqual(c.get("/search?q=VLN-000001").headers["Location"].rsplit("/", 1)[-1], "1")

    def test_registration_needs_approval(self):
        import re
        c = self.app.test_client()
        tok = re.search(r'name="csrf_token" value="([^"]+)"', c.get("/register").text).group(1)
        c.post("/register", data={"csrf_token": tok, "full_name": "New User", "username": "new.user",
                                  "email": "n@example.com", "password": "Str0ng!Passw0rd", "confirm": "Str0ng!Passw0rd"})
        _, r = self.login("new.user", "Str0ng!Passw0rd")
        self.assertIn(b"waiting for administrator approval", r.data)

    def test_risk_preview_api(self):
        c, _ = self.login()
        r = c.get("/api/risk-preview?asset_type=Laptop&owner_role=Intern&cvss=9.8&kev=1&exposure=Internet-facing")
        self.assertEqual(r.json["priority"], "P1")


if __name__ == "__main__":
    unittest.main()
