"""D3 — volume_spike: bucket rate spike vs leave-one-out / MAD baseline."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pandas as pd

from net_flow_analyzer.core.models import AnalysisContext, Finding
from net_flow_analyzer.detectors._common import ensure_timestamp_series, make_finding
from net_flow_analyzer.detectors.registry import DetectorSpec, ParamSpec, register
from net_flow_analyzer.stats.scores import flag_zscore_buckets
from net_flow_analyzer.stats.windows import floor_to_bucket

_MIN_OBSERVED_BUCKETS = 8

_PARAMS = (
    ParamSpec(
        name="bucket_minutes",
        kind="int",
        label="Bucket size (minutes)",
        default=10,
        min=1,
        max=1440,
        help="Time bucket width",
    ),
    ParamSpec(
        name="z_threshold",
        kind="float",
        label="Z-score threshold",
        default=3.0,
        min=1,
        max=10,
        help="Z / robust-z flag threshold",
    ),
    ParamSpec(
        name="metric",
        kind="enum",
        label="Metric",
        default="bytes",
        options=["bytes", "flows"],
        help="What to aggregate per bucket",
    ),
    ParamSpec(
        name="group_by",
        kind="enum",
        label="Group by",
        default="global",
        options=["global", "src_ip"],
        help="Grouping key",
    ),
    ParamSpec(
        name="min_bucket_bytes",
        kind="int",
        label="Min bucket bytes",
        default=10000,
        min=0,
        max=10**12,
        help="Absolute floor when metric=bytes",
    ),
    ParamSpec(
        name="min_bucket_flows",
        kind="int",
        label="Min bucket flows",
        default=5,
        min=1,
        max=1000000,
        help="Absolute floor when metric=flows",
    ),
    ParamSpec(
        name="baseline_mode",
        kind="enum",
        label="Baseline mode",
        default="leave_one_out",
        options=["leave_one_out", "mad"],
        help="leave_one_out excludes the candidate bucket; mad is robust to multi-spikes",
    ),
)


def _severity_from_z(z: float) -> str:
    if z >= 5:
        return "critical"
    if z >= 4:
        return "high"
    return "medium"


def _entity_meta(group_by: str, key: str) -> tuple[str, str]:
    if group_by == "src_ip":
        return "src_ip", key
    return "global", "global"


def _bucket_series(
    group: pd.DataFrame,
    *,
    minutes: int,
    metric: str,
) -> pd.Series:
    """Observed-bucket aggregation (no zero-fill).

    metric=bytes → sum(bytes_total); metric=flows → flow count.
    """
    ts = ensure_timestamp_series(group)
    buckets = ts.map(lambda t: floor_to_bucket(t, minutes))
    work = group.assign(_bucket=buckets)
    if metric == "flows":
        series = work.groupby("_bucket", sort=True).size()
    else:
        # default / "bytes"
        if "bytes_total" not in work.columns:
            return pd.Series(dtype="float64")
        bt = pd.to_numeric(work["bytes_total"], errors="coerce").fillna(0)
        series = work.assign(_bt=bt).groupby("_bucket", sort=True)["_bt"].sum()
    series.index.name = "bucket_start"
    series.name = "value"
    return series.astype("float64")


def apply_volume_spike(
    df: pd.DataFrame,
    params: dict[str, Any],
    ctx: AnalysisContext,
) -> list[Finding]:
    bucket_minutes = int(params.get("bucket_minutes", 10))
    z_threshold = float(params.get("z_threshold", 3.0))
    metric = str(params.get("metric", "bytes"))
    group_by = str(params.get("group_by", "global"))
    min_bucket_bytes = int(params.get("min_bucket_bytes", 10000))
    min_bucket_flows = int(params.get("min_bucket_flows", 5))
    baseline_mode = str(params.get("baseline_mode", "leave_one_out"))

    if metric not in ("bytes", "flows"):
        metric = "bytes"
    if baseline_mode not in ("leave_one_out", "mad"):
        baseline_mode = "leave_one_out"
    if group_by not in ("global", "src_ip"):
        group_by = "global"

    # Floor for selected metric only (both ParamSpecs always present in UI).
    min_bucket_value = float(min_bucket_flows if metric == "flows" else min_bucket_bytes)
    floor_key = "min_bucket_flows" if metric == "flows" else "min_bucket_bytes"
    floor_value = min_bucket_flows if metric == "flows" else min_bucket_bytes

    if df is None or df.empty:
        return []

    # Service-level floor also applied in detect_service; guard here for standalone use.
    min_flows = int(getattr(ctx, "min_flows_for_stats", 50) or 50)
    if len(df) < min_flows:
        return []

    work = df.copy()
    work["_ts"] = ensure_timestamp_series(work)

    if group_by == "src_ip":
        work = work[work["src_ip"].astype(str).str.len() > 0]
        if work.empty:
            return []
        groups = work.groupby(work["src_ip"].astype(str), sort=False)
    else:
        groups = [("global", work)]

    findings: list[Finding] = []

    for key, group in groups:
        if group.empty:
            continue
        values = _bucket_series(group, minutes=bucket_minutes, metric=metric)
        if len(values) < _MIN_OBSERVED_BUCKETS:
            continue

        flags = flag_zscore_buckets(
            values,
            z_threshold=z_threshold,
            min_bucket_count=min_bucket_value,
            baseline_mode=baseline_mode,
            min_other_buckets=7,
        )
        # sigma~0 (and MAD=0) already skipped inside flag_zscore_buckets via z_score/robust_z_score.

        entity_type, entity_id = _entity_meta(group_by, str(key))
        for fl in flags:
            bstart = fl.bucket_start
            if isinstance(bstart, pd.Timestamp):
                t_start = bstart.to_pydatetime()
            else:
                t_start = pd.Timestamp(bstart, tz="UTC").to_pydatetime()
            if t_start.tzinfo is None:
                from datetime import timezone

                t_start = t_start.replace(tzinfo=timezone.utc)
            t_end = t_start + timedelta(minutes=bucket_minutes)

            # flow ids in this bucket
            bfloor = group["_ts"].map(lambda t: floor_to_bucket(t, bucket_minutes))
            bts = pd.Timestamp(bstart)
            if bts.tzinfo is None:
                bts = bts.tz_localize("UTC")
            in_bucket = group.loc[bfloor == bts]
            if "flow_id" in in_bucket.columns:
                fids = [str(x) for x in in_bucket["flow_id"].tolist()]
            else:
                fids = []

            z = float(fl.score)
            value = float(fl.count)  # BucketFlag.count holds the bucket aggregate value
            severity = _severity_from_z(z)

            evidence: dict[str, Any] = {
                "formula": (
                    "0.6745*(x-median)/MAD"
                    if baseline_mode == "mad"
                    else "(x - mean_-i) / std_-i"
                ),
                "baseline_mode": baseline_mode,
                "value": value,
                "z": z,
                "bucket_start": str(bstart),
                "metric": metric,
                floor_key: floor_value,
            }
            if baseline_mode == "mad":
                evidence["median"] = fl.median
                evidence["mad"] = fl.mad
            else:
                evidence["mean"] = fl.mean
                evidence["std"] = fl.std

            unit = "flows" if metric == "flows" else "bytes"
            entity_suffix = "" if entity_id == "global" else f" for {entity_id}"
            findings.append(
                make_finding(
                    ctx=ctx,
                    detector_id="volume_spike",
                    title=(
                        f"Volume spike (z={z:.1f}): {value:.0f} {unit}"
                        f"{entity_suffix} in {bucket_minutes}m"
                    ),
                    description=(
                        f"{metric.capitalize()} volume in bucket starting "
                        f"{t_start.isoformat()} exceeded z_threshold={z_threshold} "
                        f"(baseline_mode={baseline_mode}, group_by={group_by})."
                    ),
                    severity=severity,
                    confidence=min(0.95, 0.6 + abs(z) * 0.05),
                    t_start=t_start,
                    t_end=t_end,
                    entity_type=entity_type,
                    entity_id=entity_id,
                    metrics={
                        "value": value,
                        "z": z,
                        "bucket_minutes": bucket_minutes,
                        "z_threshold": z_threshold,
                        "metric": metric,
                        "baseline_mode": baseline_mode,
                        "group_by": group_by,
                        "mean": fl.mean,
                        "std": fl.std,
                        "median": fl.median,
                        "mad": fl.mad,
                        floor_key: floor_value,
                    },
                    evidence=evidence,
                    flow_ids=fids,
                    flow_count=len(in_bucket),
                    tags=["volume_spike", metric, baseline_mode],
                )
            )
    return findings


register(
    DetectorSpec(
        id="volume_spike",
        name="Volume spike",
        description=(
            "Bytes or flow-count spike vs leave-one-out or MAD baseline "
            "on observed time buckets (non-circular)."
        ),
        category="statistical",
        params=_PARAMS,
        default_enabled=True,
        requires_min_flows=None,
        apply=apply_volume_spike,
    )
)
