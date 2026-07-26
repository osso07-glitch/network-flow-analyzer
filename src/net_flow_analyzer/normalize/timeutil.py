"""Timestamp parsing for flow records (epoch, ISO-8601, naive + tz)."""

from __future__ import annotations

from datetime import datetime, timezone
from zoneinfo import ZoneInfo


class TimestampParseError(ValueError):
    """Raised when a timestamp value cannot be parsed."""


def parse_timestamp(
    value: object,
    *,
    tz_name: str = "UTC",
    allow_none: bool = False,
) -> datetime | None:
    """Parse a timestamp into timezone-aware UTC.

    Accepted forms:
    - ``int`` / ``float`` (and numeric strings): Unix epoch seconds (fractional OK)
    - ISO-8601 / RFC3339 with offset or ``Z`` → convert to UTC
    - Naive datetime / ISO without offset → localize with ``tz_name`` (default UTC), then UTC
    - Unparseable → raise ``TimestampParseError``, or return ``None`` if ``allow_none``
    """
    if value is None or value == "":
        if allow_none:
            return None
        raise TimestampParseError("empty timestamp")

    # Already a datetime
    if isinstance(value, datetime):
        if value.tzinfo is None:
            tz = ZoneInfo(tz_name)
            return value.replace(tzinfo=tz).astimezone(timezone.utc)
        return value.astimezone(timezone.utc)

    # Numeric epoch (int/float)
    if isinstance(value, bool):
        # bool is int subclass; never treat as epoch
        if allow_none:
            return None
        raise TimestampParseError(f"bad timestamp {value!r}")

    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            if allow_none:
                return None
            raise TimestampParseError(f"bad epoch timestamp {value!r}") from exc

    s = str(value).strip()
    if not s or s in ("-", "(empty)"):
        if allow_none:
            return None
        raise TimestampParseError(f"empty timestamp {value!r}")

    # Numeric string → epoch
    try:
        epoch = float(s)
        # Heuristic: pure numeric (no T/space date) treated as epoch
        if "T" not in s and ":" not in s and not any(c.isalpha() for c in s if c not in "eE+-."):
            return datetime.fromtimestamp(epoch, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        pass

    # ISO-8601 / RFC3339
    iso = s
    if iso.endswith("Z"):
        iso = iso[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError as exc:
        if allow_none:
            return None
        raise TimestampParseError(f"bad timestamp {value!r}") from exc

    if dt.tzinfo is None:
        tz = ZoneInfo(tz_name)
        return dt.replace(tzinfo=tz).astimezone(timezone.utc)
    return dt.astimezone(timezone.utc)
