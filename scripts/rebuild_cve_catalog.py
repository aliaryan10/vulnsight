"""
scripts/rebuild_cve_catalog.py - Rebuild data/cve_catalog.json from NVD records.

    python scripts/rebuild_cve_catalog.py <folder of NVD JSON responses, one per CVE>

For each catalogue CVE the NVD API 2.0 response (cves/2.0?cveId=...) is read and:

  * CVSS: NVD's primary NIST v3.1 score, the CNA's when NIST has not scored it (cvss_origin);
  * vendor / product: chosen by core.cpe (CISA KEV vendor, CNA, description, CPE counts), not the
    first CPE, which is often a Linux distribution re-listing an upstream issue;
  * products: every product of the asset model the CVE affects (decides which assets can have it);
  * CWE, description, published and lastModified from NVD;
  * EPSS from data/epss_snapshot.json, KEV fields from data/kev_snapshot.json.

The script prints every CVE whose vendor or score changed.
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core.cpe import affected_products, primary_product  # noqa: E402
from core.cvss import severity  # noqa: E402
from core.enrichment import pick_cvss, NIST_SOURCE  # noqa: E402
from scripts.generate_dataset import CVE_PRODUCT_TAG  # noqa: E402

DATA = os.path.join(ROOT, "data")
TECHNOLOGY = {"win11_24h2": "Windows 11 24H2", "win11_23h2": "Windows 11 23H2", "winsrv2016": "Windows Server 2016",
              "winsrv2019": "Windows Server 2019", "winsrv2022": "Windows Server 2022", "winsrv2025": "Windows Server 2025",
              "macos": "macOS", "ios": "iOS / iPadOS", "android": "Android", "postgresql": "PostgreSQL",
              "mysql": "MySQL", "mariadb": "MariaDB", "tomcat": "Apache Tomcat", "httpd": "Apache HTTP Server",
              "openssl": "OpenSSL", "debian": "Debian Linux", "ubuntu": "Ubuntu Linux", "iosxe": "Cisco IOS XE",
              "panos": "PAN-OS", "fortios": "FortiOS", "fortimanager": "FortiManager", "openssh": "OpenSSH",
              "dovecot": "Dovecot", "postfix": "Postfix", "vmware_ws": "VMware Workstation", "qemu": "QEMU"}


def load(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as fh:
        return json.load(fh)


def cwe_of(cve):
    weak = sorted(cve.get("weaknesses", []), key=lambda w: (w.get("source") != NIST_SOURCE, w.get("type") != "Primary"))
    values = [d.get("value", "") for w in weak for d in w.get("description", [])]
    return next((v for v in values if v.startswith("CWE-")), None) or next((v for v in values if v.startswith("NVD-CWE")), None)


def rebuild(nvd_dir: str) -> list[dict]:
    old = load("cve_catalog.json")
    kev = {v["cveID"]: v for v in load("kev_snapshot.json")["vulnerabilities"]}
    epss = load("epss_snapshot.json")["scores"]
    allowed = set(CVE_PRODUCT_TAG)
    out, changes, unmatched = [], [], []
    for c in old:
        path = os.path.join(nvd_dir, f"{c['cve_id']}.json")
        if not os.path.exists(path):
            if "--partial" in sys.argv:          # preview while records are still downloading
                continue
            raise SystemExit(f"missing NVD record for {c['cve_id']}")
        with open(path, encoding="utf-8") as fh:
            items = json.load(fh).get("vulnerabilities", [])
        if not items:
            raise SystemExit(f"NVD returned no record for {c['cve_id']}")
        cve = items[0]["cve"]
        k = kev.get(c["cve_id"])
        vendor, product = primary_product(cve, k)               # the real vendor and its main product
        products = affected_products(cve, vendor, allowed)        # what assets can carry it
        own = [p.split(":", 1)[1] for p in products if p.startswith(f"{vendor}:")]
        if vendor == c["vendor"] and c["product"] in own:
            product = c["product"]                                # unchanged
        elif own:
            product = primary_product(cve, k, allowed)[1] if primary_product(cve, k, allowed)[0] == vendor else own[0]
        if not products:
            unmatched.append((c["cve_id"], vendor))
        score, vector, origin = pick_cvss(cve.get("metrics", {}))
        e = epss.get(c["cve_id"]) or {}
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), c["description"])
        tag = CVE_PRODUCT_TAG.get(f"{vendor}:{product}") or (CVE_PRODUCT_TAG[products[0]] if products else None)
        rec = {
            "cve_id": c["cve_id"], "cvss_score": score, "severity": severity(score) if score is not None else None,
            "cvss_vector": vector, "cvss_origin": origin, "cwe": cwe_of(cve) or c.get("cwe"),
            "published": (cve.get("published") or "")[:10], "last_modified": (cve.get("lastModified") or "")[:19].replace("T", " "),
            "source_identifier": cve.get("sourceIdentifier"),
            "technology": TECHNOLOGY.get(tag, c.get("technology")), "vendor": vendor, "product": product,
            "products": products, "fixed_version": c.get("fixed_version"),
            "epss": e.get("epss", c.get("epss")), "epss_percentile": e.get("percentile", c.get("epss_percentile")),
            "epss_date": e.get("date", c.get("epss_date")),
            "kev": bool(k), "kev_status": "Known exploited" if k else None,
            "kev_date_added": k and k.get("dateAdded"), "kev_due": k and k.get("dueDate"),
            "kev_action": k and k.get("requiredAction"), "kev_name": k and k.get("vulnerabilityName"),
            "kev_ransomware": k and k.get("knownRansomwareCampaignUse"),
            "description": desc,
        }
        if c["vendor"] != vendor or c["cvss_score"] != score:
            what = "vendor" if c["vendor"] != vendor else "score"
            changes.append(f"[{what}] {c['cve_id']}: {c['vendor']}:{c['product']} {c['cvss_score']} -> "
                           f"{vendor}:{product} {score} ({origin}); affects {', '.join(products) or 'no modelled product'}")
        out.append(rec)
    return out, changes, unmatched


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        raise SystemExit(__doc__)
    catalog, changes, unmatched = rebuild(args[0])
    print("\n".join(changes))
    print(f"\n{len(changes)} CVEs changed; {len(unmatched)} affect no modelled product: {unmatched}")
    if "--dry-run" not in sys.argv:
        with open(os.path.join(DATA, "cve_catalog.json"), "w", encoding="utf-8") as fh:
            json.dump(catalog, fh, indent=1, ensure_ascii=False)
            fh.write("\n")
