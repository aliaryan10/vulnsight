"""
config.py - Central configuration for VulnSight.

All tunable values live here so they can be explained (and changed) in one place.
Values can be overridden with environment variables when deploying.
"""
import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    # ---- Application identity ------------------------------------------------
    APP_NAME = os.environ.get("APP_NAME", "VulnSight")
    APP_TAGLINE = "Risk-Based Vulnerability Management"

    # ---- Security ------------------------------------------------------------
    # A random key is generated if none is supplied. Set SECRET_KEY in production
    # so that sessions survive a restart.
    SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    SESSION_COOKIE_HTTPONLY = True          # JavaScript cannot read the session cookie
    SESSION_COOKIE_SAMESITE = "Lax"         # Mitigates cross-site request forgery
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    PERMANENT_SESSION_LIFETIME = 60 * 60 * 8  # 8-hour working session
    MAX_LOGIN_ATTEMPTS = 5                    # Account lock-out threshold
    LOCKOUT_SECONDS = 300                     # Lock-out duration (5 minutes)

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

    # ---- Time zone -----------------------------------------------------------
    # Timestamps are stored in UTC and shown in this zone (IANA name). Bahrain is UTC+3
    # all year. UTC_OFFSET_FALLBACK is used only if the tz database is unavailable.
    TIMEZONE = os.environ.get("TIMEZONE", "Asia/Bahrain")
    UTC_OFFSET_FALLBACK = 3

    # ---- UI ------------------------------------------------------------------
    PAGE_SIZE = 25
    ALLOW_REGISTRATION = os.environ.get("ALLOW_REGISTRATION", "1") == "1"   # self-service sign-up (admin approval)
