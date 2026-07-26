"""Timestamp parsing tests."""

from datetime import datetime, timezone

import pytest

from net_flow_analyzer.normalize.timeutil import TimestampParseError, parse_timestamp


def test_epoch_float_and_int():
    dt = parse_timestamp(1710213248.123456)
    assert dt.tzinfo is not None
    assert dt.year == 2024
    assert abs(dt.timestamp() - 1710213248.123456) < 1e-3

    dt_i = parse_timestamp(1710213248)
    assert dt_i.timestamp() == 1710213248.0


def test_epoch_string():
    dt = parse_timestamp("1710213248.5")
    assert abs(dt.timestamp() - 1710213248.5) < 1e-6


def test_iso_with_offset_to_utc():
    dt = parse_timestamp("2026-03-12T05:14:08+02:00")
    assert dt == datetime(2026, 3, 12, 3, 14, 8, tzinfo=timezone.utc)


def test_iso_z():
    dt = parse_timestamp("2026-03-12T03:14:08.123000Z")
    assert dt == datetime(2026, 3, 12, 3, 14, 8, 123000, tzinfo=timezone.utc)


def test_naive_localized_with_tz_name():
    dt = parse_timestamp("2026-03-12T12:00:00", tz_name="UTC")
    assert dt == datetime(2026, 3, 12, 12, 0, 0, tzinfo=timezone.utc)

    dt_ny = parse_timestamp("2026-06-15T12:00:00", tz_name="America/New_York")
    # EDT (UTC-4)
    assert dt_ny == datetime(2026, 6, 15, 16, 0, 0, tzinfo=timezone.utc)


def test_unparseable_raises():
    with pytest.raises(TimestampParseError):
        parse_timestamp("not-a-time")


def test_unparseable_allow_none():
    assert parse_timestamp("not-a-time", allow_none=True) is None
    assert parse_timestamp(None, allow_none=True) is None
    assert parse_timestamp("", allow_none=True) is None
