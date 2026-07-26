"""Shared two-pointer sliding window + merge for port/host scan detectors.

Locked algorithm (design D1/D2): O(n) multiset counters per src_ip;
merge overlapping or touching intervals only within (src_ip, UTC calendar day).
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable

import pandas as pd

from net_flow_analyzer.stats.windows import utc_day_key

SAMPLE_CAP = 10


@dataclass
class ScanCandidate:
    """One window position that satisfied a scan candidate predicate."""

    t0: datetime
    t1: datetime
    peak_ports: int
    peak_hosts: int
    n_flows: int
    flow_ids: list[str] = field(default_factory=list)
    sample_ports: list[Any] = field(default_factory=list)
    sample_dsts: list[str] = field(default_factory=list)
    # flow_id -> conn_state (for unsuccessful-frac after merge)
    flow_states: dict[str, str] = field(default_factory=dict)

    @property
    def conn_state_unsuccessful_frac(self) -> float:
        from net_flow_analyzer.detectors._common import UNSUCCESSFUL_CONN_STATES

        if not self.flow_states:
            return 0.0
        vals = list(self.flow_states.values())
        bad = sum(1 for s in vals if s in UNSUCCESSFUL_CONN_STATES)
        return bad / len(vals)

    @property
    def any_conn_state(self) -> bool:
        return any(bool(s) for s in self.flow_states.values())


CandidatePredicate = Callable[[int, int], bool]  # (n_ports, n_hosts) -> bool


def _as_utc_dt(ts: Any) -> datetime:
    if isinstance(ts, pd.Timestamp):
        t = ts.to_pydatetime()
    elif isinstance(ts, datetime):
        t = ts
    else:
        t = pd.Timestamp(ts).to_pydatetime()
    if t.tzinfo is None:
        return t.replace(tzinfo=timezone.utc)
    return t.astimezone(timezone.utc)


def _port_key(val: Any) -> Any | None:
    """Return a hashable port key, or None if missing/null."""
    if val is None:
        return None
    try:
        if pd.isna(val):
            return None
    except (TypeError, ValueError):
        pass
    # empty string
    if isinstance(val, str) and val.strip() == "":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return val


def _dst_key(val: Any) -> str | None:
    if val is None:
        return None
    s = str(val).strip()
    return s if s else None


def scan_candidates_for_src(
    rows: pd.DataFrame,
    *,
    window: timedelta,
    predicate: CandidatePredicate,
) -> list[ScanCandidate]:
    """Two-pointer true sliding window over rows sorted by timestamp.

    ``rows`` must be a single-src group with columns timestamp, dst_ip, dst_port,
    flow_id (optional), conn_state (optional). Streaming Counter multisets —
    no O(n²) nunique recompute.
    """
    if rows is None or len(rows) == 0:
        return []

    work = rows.sort_values("timestamp", kind="mergesort").reset_index(drop=True)
    n = len(work)
    timestamps = [_as_utc_dt(t) for t in work["timestamp"].tolist()]
    ports = [_port_key(v) for v in work["dst_port"].tolist()] if "dst_port" in work.columns else [None] * n
    dsts = [_dst_key(v) for v in work["dst_ip"].tolist()] if "dst_ip" in work.columns else [None] * n
    if "flow_id" in work.columns:
        fids = [str(v) if v is not None and str(v) != "" else f"row:{i}" for i, v in enumerate(work["flow_id"].tolist())]
    else:
        fids = [f"row:{i}" for i in range(n)]
    if "conn_state" in work.columns:
        states = [str(v) if v is not None and str(v) != "nan" else "" for v in work["conn_state"].tolist()]
    else:
        states = [""] * n

    port_counts: Counter[Any] = Counter()
    host_counts: Counter[str] = Counter()
    candidates: list[ScanCandidate] = []
    left = 0

    for right in range(n):
        # add rows[right]
        pk = ports[right]
        if pk is not None:
            port_counts[pk] += 1
        dk = dsts[right]
        if dk is not None:
            host_counts[dk] += 1

        ts_r = timestamps[right]
        while left <= right and (ts_r - timestamps[left]) > window:
            pk_l = ports[left]
            if pk_l is not None:
                port_counts[pk_l] -= 1
                if port_counts[pk_l] <= 0:
                    del port_counts[pk_l]
            dk_l = dsts[left]
            if dk_l is not None:
                host_counts[dk_l] -= 1
                if host_counts[dk_l] <= 0:
                    del host_counts[dk_l]
            left += 1

        n_ports = len(port_counts)
        n_hosts = len(host_counts)
        if not predicate(n_ports, n_hosts):
            continue

        window_fids = fids[left : right + 1]
        window_states = states[left : right + 1]
        flow_states = {fid: st for fid, st in zip(window_fids, window_states)}
        sample_ports = list(port_counts.keys())[:SAMPLE_CAP]
        sample_dsts = list(host_counts.keys())[:SAMPLE_CAP]
        candidates.append(
            ScanCandidate(
                t0=timestamps[left],
                t1=timestamps[right],
                peak_ports=n_ports,
                peak_hosts=n_hosts,
                n_flows=right - left + 1,
                flow_ids=list(window_fids),
                sample_ports=sample_ports,
                sample_dsts=sample_dsts,
                flow_states=flow_states,
            )
        )

    return candidates


def merge_scan_candidates(candidates: Iterable[ScanCandidate]) -> list[ScanCandidate]:
    """Merge overlapping or touching intervals (c.t0 <= last.t1 only).

    On merge: t1 = max; peak_* = max; union samples and flow_ids/states.
    Does **not** merge when c.t0 > last.t1 (gap).
    """
    ordered = sorted(candidates, key=lambda c: (c.t0, c.t1))
    if not ordered:
        return []
    merged: list[ScanCandidate] = []
    for c in ordered:
        if merged and c.t0 <= merged[-1].t1:
            last = merged[-1]
            last.t1 = max(last.t1, c.t1)
            last.peak_ports = max(last.peak_ports, c.peak_ports)
            last.peak_hosts = max(last.peak_hosts, c.peak_hosts)
            # union flow ids preserving order
            seen = set(last.flow_ids)
            for fid in c.flow_ids:
                if fid not in seen:
                    last.flow_ids.append(fid)
                    seen.add(fid)
            last.flow_states.update(c.flow_states)
            last.n_flows = len(last.flow_states) if last.flow_states else len(last.flow_ids)
            # union samples (cap)
            for p in c.sample_ports:
                if p not in last.sample_ports:
                    last.sample_ports.append(p)
            last.sample_ports = last.sample_ports[:SAMPLE_CAP]
            for d in c.sample_dsts:
                if d not in last.sample_dsts:
                    last.sample_dsts.append(d)
            last.sample_dsts = last.sample_dsts[:SAMPLE_CAP]
        else:
            merged.append(
                ScanCandidate(
                    t0=c.t0,
                    t1=c.t1,
                    peak_ports=c.peak_ports,
                    peak_hosts=c.peak_hosts,
                    n_flows=c.n_flows,
                    flow_ids=list(c.flow_ids),
                    sample_ports=list(c.sample_ports),
                    sample_dsts=list(c.sample_dsts),
                    flow_states=dict(c.flow_states),
                )
            )
    return merged


def run_scan_windows(
    df: pd.DataFrame,
    *,
    window: timedelta,
    predicate: CandidatePredicate,
) -> list[tuple[str, ScanCandidate]]:
    """Group by src_ip, slide, partition by UTC day of t0, merge.

    Returns list of (src_ip, merged_candidate).
    Drops empty src_ip before groupby.
    """
    if df is None or df.empty:
        return []
    if "src_ip" not in df.columns or "timestamp" not in df.columns:
        return []

    work = df[df["src_ip"].astype(str).str.len() > 0]
    if work.empty:
        return []

    out: list[tuple[str, ScanCandidate]] = []
    for src_ip, group in work.groupby(work["src_ip"].astype(str), sort=False):
        cands = scan_candidates_for_src(group, window=window, predicate=predicate)
        if not cands:
            continue
        by_day: dict[str, list[ScanCandidate]] = {}
        for c in cands:
            by_day.setdefault(utc_day_key(c.t0), []).append(c)
        for day_cands in by_day.values():
            for m in merge_scan_candidates(day_cands):
                out.append((str(src_ip), m))
    return out


def scan_confidence(
    candidate: ScanCandidate,
    *,
    base: float,
) -> tuple[float, list[str]]:
    """Confidence boost from conn_state unsuccessful fraction (design D1/D2)."""
    tags: list[str] = []
    frac = candidate.conn_state_unsuccessful_frac
    if frac >= 0.5:
        return 0.9, tags + ["mostly_unsuccessful"]
    if candidate.any_conn_state:
        return 0.85, tags
    return float(base), tags
