"""
timeutil.py - Local-time display.

Timestamps are stored in UTC ("YYYY-MM-DD HH:MM:SS") so that sorting and SLA arithmetic
are unambiguous. They are converted to the organisation's time zone (config.TIMEZONE,
Asia/Bahrain by default, UTC+3) only when shown to a person.
"""
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from config import Config


def _setting(name):
    try:
        from flask import current_app
        return current_app.config.get(name, getattr(Config, name))
    except RuntimeError:                      # outside an application context (CLI scripts)
        return getattr(Config, name)


def local_tz():
    """The configured display time zone. Falls back to a fixed offset if the tz database
    is missing (Windows without the tzdata package)."""
    name = _setting("TIMEZONE")
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        return timezone(timedelta(hours=_setting("UTC_OFFSET_FALLBACK")), name)


def parse_utc(value) -> datetime | None:
    """Parse a stored UTC timestamp. Returns None for empty or unparseable values."""
    if not value:
        return None
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00")[:25])
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def has_time(value) -> bool:
    """True when a stored value carries a time of day (date-only values such as SLA due
    dates are calendar dates and must not be shifted between zones)."""
    return isinstance(value, datetime) or len(str(value or "")) > 10


def to_local(value) -> datetime | None:
    dt = parse_utc(value)
    return dt.astimezone(local_tz()) if dt else None


def local_now() -> datetime:
    return datetime.now(timezone.utc).astimezone(local_tz())


def local_today() -> str:
    """Today's calendar date in the display time zone (used for SLA / overdue checks)."""
    return local_now().strftime("%Y-%m-%d")


def tz_label() -> str:
    """e.g. 'Asia/Bahrain (UTC+03:00)'."""
    off = local_now().utcoffset() or timedelta(0)
    sign = "+" if off >= timedelta(0) else "-"
    mins = abs(int(off.total_seconds())) // 60
    return f"{_setting('TIMEZONE')} (UTC{sign}{mins // 60:02d}:{mins % 60:02d})"
