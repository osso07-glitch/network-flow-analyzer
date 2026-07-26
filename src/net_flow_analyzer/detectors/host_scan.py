"""D2 — host_scan: horizontal scan (many hosts, few ports) from one source."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pandas as pd

from net_flow_analyzer.core.models import AnalysisContext, Finding
from net_flow_analyzer.detectors._common import make_finding
from net_flow_analyzer.detectors._scan_window import (
    run_scan_windows,
    scan_confidence,
)
from net_flow_analyzer.detectors.registry import DetectorSpec, ParamSpec, register

_PARAMS = (
    ParamSpec(
        name="window_minutes",
        kind="int",
        label="Window (minutes)",
        default=10,
        min=1,
        max=240,
        help="Sliding window width",
    ),
    ParamSpec(
        name="min_hosts",
        kind="int",
        label="Min hosts",
        default=30,
        min=5,
        max=100000,
        help="Distinct dst IPs",
    ),
    ParamSpec(
        name="max_ports",
        kind="int",
        label="Max ports",
        default=3,
        min=1,
        max=100,
        help="Keep horizontal focus",
    ),
)


def _severity(peak_hosts: int, min_hosts: int) -> str:
    if peak_hosts >= 3 * min_hosts or peak_hosts >= 100:
        return "high"
    return "medium"


def apply_host_scan(
    df: pd.DataFrame,
    params: dict[str, Any],
    ctx: AnalysisContext,
) -> list[Finding]:
    window_minutes = int(params.get("window_minutes", 10))
    min_hosts = int(params.get("min_hosts", 30))
    max_ports = int(params.get("max_ports", 3))

    if df is None or df.empty:
        return []

    # Detector-local: non-empty dst_ip for host counting path.
    work = df
    if "dst_ip" in work.columns:
        work = work[work["dst_ip"].astype(str).str.len() > 0]
    if work.empty:
        return []

    window = timedelta(minutes=window_minutes)

    def predicate(n_ports: int, n_hosts: int) -> bool:
        return n_hosts >= min_hosts and n_ports <= max_ports

    findings: list[Finding] = []
    for src_ip, m in run_scan_windows(work, window=window, predicate=predicate):
        peak_hosts = m.peak_hosts
        peak_ports = m.peak_ports
        severity = _severity(peak_hosts, min_hosts)
        confidence, extra_tags = scan_confidence(m, base=0.75)
        tags = ["scan", "horizontal", *extra_tags]
        frac = m.conn_state_unsuccessful_frac
        findings.append(
            make_finding(
                ctx=ctx,
                detector_id="host_scan",
                title=(
                    f"Host scan: {peak_hosts} destinations from {src_ip} "
                    f"in {window_minutes}m"
                ),
                description=(
                    f"Source {src_ip} contacted {peak_hosts} distinct destinations "
                    f"on ≤{max_ports} ports within a {window_minutes}m sliding "
                    f"window (min_hosts={min_hosts})."
                ),
                severity=severity,
                confidence=confidence,
                t_start=m.t0,
                t_end=m.t1,
                entity_type="src_ip",
                entity_id=src_ip,
                metrics={
                    "peak_hosts": peak_hosts,
                    "peak_ports": peak_ports,
                    "n_flows": m.n_flows,
                    "window_minutes": window_minutes,
                    "min_hosts": min_hosts,
                    "max_ports": max_ports,
                },
                evidence={
                    "rule": (
                        f"n_hosts >= {min_hosts} AND n_ports <= {max_ports} "
                        f"within window_minutes={window_minutes}"
                    ),
                    "sample_dsts": list(m.sample_dsts),
                    "sample_ports": list(m.sample_ports),
                    "merge": "overlapping_or_touching_per_src_utc_day",
                    "conn_state_unsuccessful_frac": round(frac, 4),
                },
                flow_ids=m.flow_ids,
                flow_count=m.n_flows,
                tags=tags,
            )
        )
    return findings


register(
    DetectorSpec(
        id="host_scan",
        name="Host scan",
        description="Horizontal host sweep by source IP (many hosts, few ports).",
        category="rule",
        params=_PARAMS,
        default_enabled=True,
        requires_min_flows=None,
        apply=apply_host_scan,
    )
)
