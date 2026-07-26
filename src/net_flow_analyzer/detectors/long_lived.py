"""D5 — long_lived: flows exceeding duration thresholds."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pandas as pd

from net_flow_analyzer.core.models import AnalysisContext, Finding
from net_flow_analyzer.detectors._common import make_finding
from net_flow_analyzer.detectors.registry import DetectorSpec, ParamSpec, register

MAX_FINDINGS = 200

_SIX_HOURS = 6 * 3600
_DAY = 24 * 3600

_PARAMS = (
    ParamSpec(
        name="min_duration_seconds",
        kind="float",
        label="Min duration (s)",
        default=3600.0,
        min=60,
        max=864000,
        help="Absolute floor (1h default)",
    ),
    ParamSpec(
        name="min_bytes",
        kind="int",
        label="Min bytes",
        default=0,
        min=0,
        max=10**15,
        help="Ignore empty long idles if raised",
    ),
)


def conversation_key(src_ip: str, dst_ip: str, dst_port: Any, proto: str) -> str:
    """Entity id: ``{src_ip}↔{dst_ip}:{dst_port}/{proto}``."""
    port_s = "" if dst_port is None or (isinstance(dst_port, float) and pd.isna(dst_port)) else str(int(dst_port) if _is_intish(dst_port) else dst_port)
    return f"{src_ip}↔{dst_ip}:{port_s}/{proto or 'unknown'}"


def _is_intish(v: Any) -> bool:
    try:
        int(v)
        return True
    except (TypeError, ValueError):
        return False


def _severity(duration: float) -> str:
    if duration >= _DAY:
        return "critical"
    if duration >= _SIX_HOURS:
        return "high"
    return "medium"


def _as_utc(ts: Any) -> datetime:
    if isinstance(ts, pd.Timestamp):
        t = ts.to_pydatetime()
    elif isinstance(ts, datetime):
        t = ts
    else:
        t = pd.Timestamp(ts).to_pydatetime()
    if t.tzinfo is None:
        return t.replace(tzinfo=timezone.utc)
    return t.astimezone(timezone.utc)


def apply_long_lived(
    df: pd.DataFrame,
    params: dict[str, Any],
    ctx: AnalysisContext,
) -> list[Finding]:
    min_duration = float(params.get("min_duration_seconds", 3600.0))
    min_bytes = int(params.get("min_bytes", 0))

    if df is None or df.empty or "duration" not in df.columns:
        return []

    work = df.copy()
    dur = pd.to_numeric(work["duration"], errors="coerce")
    work = work.assign(_duration=dur)
    work = work[work["_duration"].notna() & (work["_duration"] >= min_duration)]
    if min_bytes > 0:
        if "bytes_total" not in work.columns:
            return []
        bt = pd.to_numeric(work["bytes_total"], errors="coerce").fillna(0)
        work = work[bt >= min_bytes]
    if work.empty:
        return []

    # Deterministic order: duration DESC, flow_id ASC
    if "flow_id" not in work.columns:
        work = work.assign(flow_id=[f"row:{i}" for i in range(len(work))])
    work = work.sort_values(
        by=["_duration", "flow_id"],
        ascending=[False, True],
        kind="mergesort",
    ).reset_index(drop=True)

    n_total = len(work)
    if n_total > MAX_FINDINGS:
        work = work.iloc[:MAX_FINDINGS]
        msg = f"long_lived truncated: {n_total}→{MAX_FINDINGS}"
        warnings = getattr(ctx, "warnings", None)
        if isinstance(warnings, list):
            warnings.append(msg)

    findings: list[Finding] = []
    for _, row in work.iterrows():
        duration = float(row["_duration"])
        src_ip = str(row.get("src_ip") or "")
        dst_ip = str(row.get("dst_ip") or "")
        dst_port = row.get("dst_port")
        proto = str(row.get("proto") or "unknown")
        conv = conversation_key(src_ip, dst_ip, dst_port, proto)
        fid = str(row.get("flow_id") or "")
        bytes_total = int(row["bytes_total"]) if "bytes_total" in row.index and pd.notna(row.get("bytes_total")) else 0

        t_start = _as_utc(row["timestamp"]) if "timestamp" in row.index and pd.notna(row.get("timestamp")) else datetime.now(timezone.utc)
        t_end = t_start
        if "timestamp_end" in row.index and row.get("timestamp_end") is not None and not (isinstance(row.get("timestamp_end"), float) and pd.isna(row.get("timestamp_end"))):
            try:
                if pd.notna(row.get("timestamp_end")):
                    t_end = _as_utc(row["timestamp_end"])
            except (TypeError, ValueError):
                t_end = t_start + timedelta(seconds=duration)
        else:
            t_end = t_start + timedelta(seconds=duration)

        findings.append(
            make_finding(
                ctx=ctx,
                detector_id="long_lived",
                title=f"Long-lived flow: {duration:.0f}s {conv}",
                description=(
                    f"Flow duration {duration:.1f}s exceeds "
                    f"min_duration_seconds={min_duration}."
                ),
                severity=_severity(duration),
                confidence=0.8,
                t_start=t_start,
                t_end=t_end,
                entity_type="conversation",
                entity_id=conv,
                metrics={
                    "duration": duration,
                    "bytes_total": bytes_total,
                    "min_duration_seconds": min_duration,
                },
                evidence={
                    "rule": f"duration >= {min_duration}",
                    "conversation_key": conv,
                    "flow_id": fid,
                },
                flow_ids=[fid] if fid else [],
                flow_count=1,
                tags=["duration", "long_lived"],
            )
        )
    return findings


register(
    DetectorSpec(
        id="long_lived",
        name="Long-lived flow",
        description="Flows exceeding duration thresholds (C2 / tunnels / forgotten sessions).",
        category="rule",
        params=_PARAMS,
        default_enabled=True,
        requires_min_flows=None,
        apply=apply_long_lived,
    )
)
