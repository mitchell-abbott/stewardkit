"""Cross-platform configured timestamp formatting for StewardKit logs and docs."""

from __future__ import annotations

from datetime import datetime, timezone, tzinfo as tzinfo_base
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from stewardkit.config import VALID_CLOCK_FORMATS, ConfigError, resolve_timezone

_MONTH_ABBR: tuple[str, ...] = (
    "",
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)


def format_configured_timestamp(
    timezone_setting: str,
    clock_format: str,
    *,
    now: datetime | None = None,
) -> str:
    """Format a timestamp per `[stewardkit.docs].timezone` and `clock_format`.

    Uses pure Python integer formatting (no POSIX-only `%-d`/`%-I` directives)
    so output is identical across macOS, Linux, and Windows. Falls back safely
    to UTC when IANA tzdata is unavailable.
    """
    if clock_format not in VALID_CLOCK_FORMATS:
        valid = ", ".join(VALID_CLOCK_FORMATS)
        raise ValueError(f"invalid clock_format {clock_format!r}: expected one of {valid}")

    resolved_name = "UTC"
    tz: tzinfo_base = timezone.utc
    try:
        resolved_name = resolve_timezone(timezone_setting)
        tz = ZoneInfo(resolved_name)
    except (ConfigError, ZoneInfoNotFoundError, ValueError, OSError):
        resolved_name = "UTC"
        tz = timezone.utc

    if now is None:
        base_dt = datetime.now(timezone.utc)
    elif now.tzinfo is None or now.utcoffset() is None:
        base_dt = now.replace(tzinfo=timezone.utc)
    else:
        base_dt = now

    dt = base_dt.astimezone(tz)
    month_abbr = _MONTH_ABBR[dt.month]
    tz_label = dt.tzname() or resolved_name or "UTC"

    if clock_format == "12h":
        hour12 = dt.hour % 12 or 12
        ampm = "AM" if dt.hour < 12 else "PM"
        return f"{month_abbr} {dt.day}, {dt.year}, {hour12}:{dt.minute:02d} {ampm} {tz_label}"
    return f"{month_abbr} {dt.day}, {dt.year}, {dt.hour:02d}:{dt.minute:02d} {tz_label}"
