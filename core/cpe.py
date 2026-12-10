"""
core/cpe.py - Which vendor and product a CVE is really about.

An NVD record lists every affected CPE: the upstream product and also the Linux distributions,
appliances and SDKs that ship it. CVE-2020-1472 (Microsoft Netlogon) lists Windows Server, but
also canonical:ubuntu_linux and debian:debian_linux because Samba implements the same protocol.
Taking the first CPE therefore assigns some CVEs to the wrong vendor.

The vendor is chosen from the strongest signal available:

    1. the CISA KEV entry (vendorProject / product), when the CVE is known exploited
    2. the CNA that published the CVE (secure@microsoft.com -> microsoft), unless it is only a
       distribution re-publishing an upstream issue
    3. a vendor named in the title or description
    4. the vendor with the most affected CPEs, distributions counted last

and the product is that vendor's most frequently listed product (or, with `allowed`, the
best product of that vendor that the asset model knows).
"""
from __future__ import annotations

import re
from collections import Counter

# Distributions and integrators that re-list upstream components in their own CPEs
DOWNSTREAM = {"canonical", "debian", "fedoraproject", "redhat", "opensuse", "suse", "netapp", "siemens",
              "apple_inc_downstream"}
# CNA e-mail domains whose CVEs are about their own products
CNA_VENDOR = {"microsoft.com": "microsoft", "apple.com": "apple", "google.com": "google", "android.com": "google",
              "chromium.org": "google", "cisco.com": "cisco", "fortinet.com": "fortinet",
              "paloaltonetworks.com": "paloaltonetworks", "vmware.com": "vmware", "broadcom.com": "vmware",
              "oracle.com": "oracle", "apache.org": "apache", "openssl.org": "openssl", "mariadb.org": "mariadb",
              "postgresql.org": "postgresql", "ubuntu.com": "canonical", "canonical.com": "canonical",
              "debian.org": "debian", "redhat.com": "redhat", "mozilla.org": "mozilla", "adobe.com": "adobe"}
# KEV vendorProject names that differ from the CPE vendor
KEV_VENDOR = {"paloaltonetworks": "paloaltonetworks", "openbsd": "openbsd", "vmware": "vmware",
              "broadcom": "vmware", "linux": "linux", "theapachesoftwarefoundation": "apache"}


def _key(s: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def vulnerable_cpes(cve: dict) -> list[tuple[str, str, str]]:
    """(part, vendor, product) of every vulnerable CPE in an NVD 'cve' object, in order."""
    out = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if len(parts) > 4 and match.get("vulnerable", True):
                    out.append((parts[2], parts[3], parts[4]))
    return out


def primary_vendor(cve: dict, kev: dict | None = None, cpes=None) -> tuple[str | None, str]:
    """(vendor, reason) for an NVD 'cve' object."""
    cpes = cpes if cpes is not None else vulnerable_cpes(cve)
    vendors = Counter(v for _, v, _ in cpes)
    if not vendors:
        return None, "no CPE"
    by_key = {_key(v): v for v in vendors}
    if kev:
        k = _key(kev.get("vendorProject"))
        k = KEV_VENDOR.get(k, k)
        if k in by_key:
            return by_key[k], "CISA KEV vendor"
        prod = _key(kev.get("product"))
        hit = [v for _, v, p in cpes if _key(p) == prod or (prod and prod in _key(p))]
        if hit:
            return Counter(hit).most_common(1)[0][0], "CISA KEV product"
    domain = (cve.get("sourceIdentifier") or "").split("@")[-1].lower()
    cna = next((v for d, v in CNA_VENDOR.items() if domain == d or domain.endswith("." + d)), None)
    if cna and cna in vendors and cna not in DOWNSTREAM:
        return cna, "CNA"
    text = " ".join([next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""),
                     cve.get("cisaVulnerabilityName") or ""]).lower()
    named = [v for v in vendors if v not in DOWNSTREAM and len(v) > 2
             and re.search(rf"\b{re.escape(v.replace('_', ' '))}\b", text)]
    if named:
        return max(named, key=lambda v: vendors[v]), "named in description"
    if cna and cna in vendors:                       # a distribution's own advisory
        return cna, "CNA"
    upstream = [v for v in vendors if v not in DOWNSTREAM]
    pool = upstream or list(vendors)
    return max(pool, key=lambda v: (vendors[v], -list(vendors).index(v))), "most affected CPEs"


def primary_product(cve: dict, kev: dict | None = None, allowed=None) -> tuple[str | None, str | None]:
    """(vendor, product). With `allowed` (a set of 'vendor:product'), the product is the best
    allowed one of the chosen vendor; for an open-source component with no allowed product of its
    own, an allowed distribution package that ships it (e.g. debian:debian_linux) is used."""
    cpes = vulnerable_cpes(cve)
    vendor, _ = primary_vendor(cve, kev, cpes)
    if vendor is None:
        return None, None
    products = Counter(p for _, v, p in cpes if v == vendor)
    if allowed is None:
        return vendor, max(products, key=lambda p: (products[p], p))
    own = [p for p in products if f"{vendor}:{p}" in allowed]
    if own:
        return vendor, max(own, key=lambda p: (products[p], p))     # most listed, then newest name
    if vendor not in CLOSED_SOURCE:
        ships = Counter((v, p) for _, v, p in cpes if f"{v}:{p}" in allowed and v in DOWNSTREAM)
        if ships:
            v, p = max(ships, key=lambda vp: (ships[vp], vp))
            return v, p
    return vendor, None


# Vendors whose products are never shipped as a distribution package
CLOSED_SOURCE = {"microsoft", "apple", "google", "cisco", "fortinet", "paloaltonetworks", "vmware", "oracle",
                 "adobe", "citrix", "ivanti", "sonicwall", "juniper"}


def affected_products(cve: dict, vendor: str | None, allowed) -> list[str]:
    """Every allowed 'vendor:product' the CVE affects for its primary vendor (e.g. each Windows
    Server version for a Netlogon CVE); for an open-source component, also the allowed distribution
    packages that ship it. These decide which assets can carry a finding for the CVE."""
    if vendor is None:
        return []
    cpes = vulnerable_cpes(cve)
    own = sorted({f"{v}:{p}" for _, v, p in cpes if v == vendor and f"{v}:{p}" in allowed})
    if vendor in CLOSED_SOURCE:
        return own
    ships = sorted({f"{v}:{p}" for _, v, p in cpes if v in DOWNSTREAM and f"{v}:{p}" in allowed})
    return own + [s for s in ships if s not in own]
