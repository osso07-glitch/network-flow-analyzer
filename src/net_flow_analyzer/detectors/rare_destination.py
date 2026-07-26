"""D4 — rare_destination: low-prevalence destination IPs with non-trivial volume."""

from __future__ import annotations

from typing import Any

import pandas as pd

from net_flow_analyzer.core.models import AnalysisContext, Finding
from net_flow_analyzer.detectors._common import ensure_timestamp_series, make_finding
from net_flow_analyzer.detectors.registry import DetectorSpec, ParamSpec, register

_PARAMS = (
    ParamSpec(
        name="max_prevalence",
        kind="float",
        label="Max prevalence",
        default=0.05,
        min=0.001,
        max=0.5,
        help="Flag if dst share of flows ≤ this",
    ),
    ParamSpec(
        name="min_flows",
        kind="int",
        label="Min flows",
        default=5,
        min=1,
        max=10000,
        help="Min flows to that destination",
    ),
    ParamSpec(
        name="min_total_flows",
        kind="int",
        label="Min total flows",
        default=100,
        min=10,
        max=10000000,
        help="Skip detector if fewer flows in filtered frame",
    ),
    ParamSpec(
        name="min_bytes",
        kind="int",
        label="Min bytes",
        default=0,
        min=0,
        max=10**15,
        help="Optional byte floor (0 = off)",
    ),
)


def apply_rare_destination(
    df: pd.DataFrame,
    params: dict[str, Any],
    ctx: AnalysisContext,
) -> list[Finding]:
    max_prevalence = float(params.get("max_prevalence", 0.05))
    min_flows = int(params.get("min_flows", 5))
    min_total_flows = int(params.get("min_total_flows", 100))
    min_bytes = int(params.get("min_bytes", 0))

    if df is None or df.empty:
        return []

    # Design: skip if len(df) < max(requires_min_flows=100, min_total_flows).
    requires_min_flows = 100
    skip_below = max(requires_min_flows, min_total_flows)
    if len(df) < skip_below:
        return []

    work = df[df["dst_ip"].astype(str).str.len() > 0].copy()
    if work.empty:
        return []

    n = len(work)
    if n < skip_below:
        return []

    work["_ts"] = ensure_timestamp_series(work)
    if "bytes_total" in work.columns:
        work["_bt"] = pd.to_numeric(work["bytes_total"], errors="coerce").fillna(0)
    else:
        work["_bt"] = 0

    counts = work.groupby(work["dst_ip"].astype(str), sort=False).size()
    byte_sums = work.groupby(work["dst_ip"].astype(str), sort=False)["_bt"].sum()

    findings: list[Finding] = []
    for dst, count in counts.items():
        count = int(count)
        if count < min_flows:
            continue
        prevalence = count / n
        if prevalence > max_prevalence:
            continue
        bytes_sum = float(byte_sums.get(dst, 0))
        if min_bytes > 0 and bytes_sum < min_bytes:
            continue

        group = work[work["dst_ip"].astype(str) == str(dst)]
        t_start = group["_ts"].min().to_pydatetime()
        t_end = group["_ts"].max().to_pydatetime()
        if "flow_id" in group.columns:
            fids = [str(x) for x in group["flow_id"].tolist()]
        else:
            fids = []

        findings.append(
            make_finding(
                ctx=ctx,
                detector_id="rare_destination",
                title=(
                    f"Rare destination: {dst} "
                    f"({count}/{n} = {prevalence:.1%} of flows)"
                ),
                description=(
                    f"Destination {dst} accounts for {prevalence:.2%} of flows "
                    f"(≤ max_prevalence={max_prevalence}) with ≥{min_flows} flows."
                ),
                severity="medium" if prevalence > 0.01 else "high",
                confidence=0.7,
                t_start=t_start,
                t_end=t_end,
                entity_type="dst_ip",
                entity_id=str(dst),
                metrics={
                    "count": count,
                    "prevalence": prevalence,
                    "bytes_total_sum": bytes_sum,
                    "N": n,
                    "max_prevalence": max_prevalence,
                    "min_flows": min_flows,
                },
                evidence={
                    "rule": (
                        f"count(dst)/N <= {max_prevalence} AND count(dst) >= {min_flows}"
                        + (f" AND bytes_sum >= {min_bytes}" if min_bytes > 0 else "")
                    ),
                    "max_prevalence": max_prevalence,
                    "min_flows": min_flows,
                },
                flow_ids=fids,
                flow_count=count,
                tags=["rare_destination", "prevalence"],
            )
        )
    return findings


register(
    DetectorSpec(
        id="rare_destination",
        name="Rare destination",
        description=(
            "Destination IPs with low prevalence in the file but non-trivial "
            "flow volume (min_flows / max_prevalence <= min_total_flows invariant)."
        ),
        category="statistical",
        params=_PARAMS,
        default_enabled=True,
        requires_min_flows=100,
        apply=apply_rare_destination,
    )
)
