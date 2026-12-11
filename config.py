"""
config.py - Central configuration for VulnSight.

All tunable values live here so they can be explained (and changed) in one place.
Values can be overridden with environment variables when deploying.
"""
import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    # ---- Application identity ------------------------------------------------
    APP_NAME = os.environ.get("APP_NAME", "VulnSight")
    APP_TAGLINE = "Risk-Based Vulnerability Management"

    # ---- Security ------------------------------------------------------------
    # Signs sessions and pending two-factor setups. If SECRET_KEY is not set, a random key is
    # generated once and kept in SECRET_KEY_FILE (instance/secret_key next to the database,
    # excluded from Git), so sign-ins survive a restart (security.load_secret_key).
    SECRET_KEY = os.environ.get("SECRET_KEY") or None
    SECRET_KEY_FILE = os.environ.get("SECRET_KEY_FILE")     # default: secret_key beside DATABASE
    SESSION_COOKIE_HTTPONLY = True          # JavaScript cannot read the session cookie
    SESSION_COOKIE_SAMESITE = "Lax"         # Mitigates cross-site request forgery
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME = 60 * 60 * 8  # 8-hour working session
    MAX_LOGIN_ATTEMPTS = 5                    # Account lock-out threshold
    LOCKOUT_SECONDS = 300                     # Lock-out duration (5 minutes)
    IDLE_TIMEOUT_MINUTES = 30                 # Signed out after this long without activity
    TWO_FACTOR_ISSUER = os.environ.get("TWO_FACTOR_ISSUER", "VulnSight")   # name shown in the authenticator app

    # ---- Storage -------------------------------------------------------------
    DATABASE = os.environ.get("DATABASE", os.path.join(BASE_DIR, "instance", "vulnsight.db"))
    DATA_DIR = os.path.join(BASE_DIR, "data")

    # ---- File import ---------------------------------------------------------
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024     # 16 MB upload limit
    ALLOWED_IMPORT_EXTENSIONS = {"csv", "json", "xml"}

    # ---- Threat-intelligence feeds (public sources named in the proposal) ----
    NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_API_KEY = os.environ.get("NVD_API_KEY")   # Optional: raises NVD rate limit
    EPSS_API_URL = "https://api.first.org/data/v1/epss"
    CISA_KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
                    "known_exploited_vulnerabilities.json")
    FEED_TIMEOUT = 20                             # Seconds before a feed request gives up
    # Internal networks without internet access: FEEDS_ONLINE=0 makes every refresh use the
    # bundled snapshots in data/ and no request ever leaves the server.
    FEEDS_ONLINE = os.environ.get("FEEDS_ONLINE", "1") != "0"

    # ---- Nmap discovery -> exposure ------------------------------------------
    # A host with open services on a public address is Internet-facing; inside a DMZ subnet
    # it is DMZ; elsewhere on a private network it is Internal; with no open ports it is
    # Isolated (core/importer.py: exposure_from_scan). Globally routable addresses are always
    # public; PUBLIC_SUBNETS adds the documentation ranges that the synthetic dataset uses
    # in place of real public IPs. Both lists match the dataset's address plan.
    PUBLIC_SUBNETS = [s for s in os.environ.get(
        "PUBLIC_SUBNETS", "203.0.113.0/24,198.51.100.0/24,192.0.2.0/24").split(",") if s]
    DMZ_SUBNETS = [s for s in os.environ.get("DMZ_SUBNETS", "172.20.0.0/16").split(",") if s]
    # ---- Seeded dataset --------------------------------------------------------
    # "flask seed-demo" builds the dataset as of this date (overridable with --as-of), so
    # every run produces exactly the same data and figures.
    SEED_AS_OF = os.environ.get("SEED_AS_OF", "2026-12-07")
    # Read a seeded dataset as of its seed date: overdue, SLA, due-soon, notifications and the
    # "as of" labels use the seed date as "today", so the dashboard, reports and screenshots give
    # the same figures on any day. Applies only to a database built by "flask seed-demo" (it
    # records the date); imported scans always keep their real import time. Set
    # FREEZE_TODAY_TO_SEED=0 to measure everything against the real date.
    FREEZE_TODAY_TO_SEED = os.environ.get("FREEZE_TODAY_TO_SEED", "1").lower() not in ("0", "false", "no", "off")

    # Lab network (host-only VirtualBox range by default). Hosts found here are always
    # Exposure = Isolated and Environment = Lab / Sandbox, whatever ports they have open.
    LAB_SUBNETS = [s for s in os.environ.get("LAB_SUBNETS", "192.168.56.0/24").split(",") if s]

    # ---- Time zone -----------------------------------------------------------
    # Timestamps are stored in UTC and shown in this zone (IANA name). Bahrain is UTC+3
    # all year. UTC_OFFSET_FALLBACK is used only if the tz database is unavailable.
    TIMEZONE = os.environ.get("TIMEZONE", "Asia/Bahrain")
    UTC_OFFSET_FALLBACK = 3

    # ---- UI ------------------------------------------------------------------
    PAGE_SIZE = 25
    ALLOW_REGISTRATION = os.environ.get("ALLOW_REGISTRATION", "1") == "1"   # self-service sign-up (admin approval)
