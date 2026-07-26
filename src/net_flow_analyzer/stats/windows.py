"""Time bucketing and sliding-window helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Sequence

import pandas as pd


def floor_to_bucket(ts: datetime | pd.Timestamp, minutes: int) -> pd.Timestamp:
    """Floor UTC timestamp to a multiple of ``minutes`` minutes from epoch."""
    if minutes < 1:
        raise ValueError("minutes must be >= 1")
    t = pd.Timestamp(ts)
    if t.tzinfo is None:
        t = t.tz_localize("UTC")
    else:
        t = t.tz_convert("UTC")
    epoch = pd.Timestamp("1970-01-01", tz="UTC")
    delta = t - epoch
    total_seconds = int(delta.total_seconds())
    bucket_seconds = minutes * 60
    floored = (total_seconds // bucket_seconds) * bucket_seconds
    return epoch + pd.Timedelta(seconds=floored)


def bucket_counts(
    timestamps: Sequence[datetime | pd.Timestamp] | pd.Series,
    *,
    minutes: int = 10,
) -> pd.Series:
    """Count events/flows per UTC bucket (observed buckets only — no zero-fill).

    Returns a Series indexed by bucket start (UTC), values are counts.
    """
    if len(timestamps) == 0:
        return pd.Series(dtype="int64")
    s = pd.to_datetime(pd.Series(list(timestamps)), utc=True)
    buckets = s.map(lambda t: floor_to_bucket(t, minutes))
    counts = buckets.value_counts().sort_index()
    counts.index.name = "bucket_start"
    counts.name = "count"
    return counts.astype("int64")


@dataclass
class WindowHit:
    t_start: datetime
    t_end: datetime
    count: int
    unique_secondary: set[str] = field(default_factory=set)
    flow_ids: list[str] = field(default_factory=list)
    peak: int = 0  # filled during merge


def sliding_window_counts(
    events: Sequence[dict[str, Any]],
    *,
    window: timedelta,
    min_count: int = 1,
    secondary_key: str = "dst_ip",
    ts_key: str = "timestamp",
    id_key: str = "flow_id",
) -> list[WindowHit]:
    """Two-pointer sliding window over rows sorted by timestamp.

    Each event dict needs ``ts_key``, ``id_key``, and ``secondary_key``.
    Records every window position with ``count >= min_count``.
    """
    if not events:
        return []
    ordered = sorted(events, key=lambda e: e[ts_key])
    hits: list[WindowHit] = []
    left = 0
    n = len(ordered)
    for right in range(n):
        ts_r = ordered[right][ts_key]
        if isinstance(ts_r, pd.Timestamp):
            ts_r = ts_r.to_pydatetime()
        while left <= right:
            ts_l = ordered[left][ts_key]
            if isinstance(ts_l, pd.Timestamp):
                ts_l = ts_l.to_pydatetime()
            if ts_r - ts_l <= window:
                break
            left += 1
        count = right - left + 1
        if count < min_count:
            continue
        window_events = ordered[left : right + 1]
        secondary = {str(e.get(secondary_key) or "") for e in window_events}
        secondary.discard("")
        t0 = window_events[0][ts_key]
        t1 = window_events[-1][ts_key]
        if isinstance(t0, pd.Timestamp):
            t0 = t0.to_pydatetime()
        if isinstance(t1, pd.Timestamp):
            t1 = t1.to_pydatetime()
        hits.append(
            WindowHit(
                t_start=t0 if t0.tzinfo else t0.replace(tzinfo=timezone.utc),
                t_end=t1 if t1.tzinfo else t1.replace(tzinfo=timezone.utc),
                count=count,
                unique_secondary=secondary,
                flow_ids=[str(e[id_key]) for e in window_events if id_key in e],
                peak=count,
            )
        )
    return hits


def merge_overlapping_intervals(hits: Iterable[WindowHit]) -> list[WindowHit]:
    """Merge overlapping or touching intervals (c.t0 <= last.t1 only).

    Peak count = max window count; secondary/flow_ids are unions.
    """
    ordered = sorted(hits, key=lambda h: (h.t_start, h.t_end))
    if not ordered:
        return []
    merged: list[WindowHit] = []
    for c in ordered:
        if merged and c.t_start <= merged[-1].t_end:
            last = merged[-1]
            last.t_end = max(last.t_end, c.t_end)
            last.peak = max(last.peak, c.count, last.peak)
            last.count = last.peak
            last.unique_secondary |= c.unique_secondary
            seen = set(last.flow_ids)
            for fid in c.flow_ids:
                if fid not in seen:
                    last.flow_ids.append(fid)
                    seen.add(fid)
        else:
            merged.append(
                WindowHit(
                    t_start=c.t_start,
                    t_end=c.t_end,
                    count=c.count,
                    unique_secondary=set(c.unique_secondary),
                    flow_ids=list(c.flow_ids),
                    peak=c.count,
                )
            )
    return merged


def utc_day_key(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    else:
        ts = ts.astimezone(timezone.utc)
    return ts.strftime("%Y-%m-%d")
