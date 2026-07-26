"""D1 — port_scan: vertical scan (many ports, few hosts) from one source."""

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
        default=5,
        min=1,
        max=120,
        help="Sliding window width",
    ),
    ParamSpec(
        name="min_ports",
        kind="int",
        label="Min ports",
        default=20,
        min=5,
        max=10000,
        help="Distinct dst ports to flag",
    ),
    ParamSpec(
        name="max_hosts",
        kind="int",
        label="Max hosts",
        default=5,
        min=1,
        max=1000,
        help="Cap hosts to prefer vertical scan",
    ),
)


def _severity(peak_ports: int, min_ports: int) -> str:
    # Locked: peak_ports only — no host-based severity branch.
    if peak_ports >= 3 * min_ports or peak_ports >= 50:
        return "high"
    return "medium"


def apply_port_scan(
    df: pd.DataFrame,
    params: dict[str, Any],
    ctx: AnalysisContext,
) -> list[Finding]:
    window_minutes = int(params.get("window_minutes", 5))
    min_ports = int(params.get("min_ports", 20))
    max_hosts = int(params.get("max_hosts", 5))

    if df is None or df.empty:
        return []

    window = timedelta(minutes=window_minutes)

    def predicate(n_ports: int, n_hosts: int) -> bool:
        return n_ports >= min_ports and n_hosts <= max_hosts

    findings: list[Finding] = []
    for src_ip, m in run_scan_windows(df, window=window, predicate=predicate):
        peak_ports = m.peak_ports
        peak_hosts = m.peak_hosts
        severity = _severity(peak_ports, min_ports)
        confidence, extra_tags = scan_confidence(m, base=0.7)
        tags = ["scan", "vertical", *extra_tags]
        frac = m.conn_state_unsuccessful_frac
        findings.append(
            make_finding(
                ctx=ctx,
                detector_id="port_scan",
                title=(
                    f"Port scan: {peak_ports} ports from {src_ip} "
                    f"in {window_minutes}m"
                ),
                description=(
                    f"Source {src_ip} contacted {peak_ports} distinct destination "
                    f"ports on ≤{max_hosts} hosts within a {window_minutes}m sliding "
                    f"window (min_ports={min_ports})."
                ),
                severity=severity,
                confidence=confidence,
                t_start=m.t0,
                t_end=m.t1,
                entity_type="src_ip",
                entity_id=src_ip,
                metrics={
                    "peak_ports": peak_ports,
                    "peak_hosts": peak_hosts,
                    "n_flows": m.n_flows,
                    "window_minutes": window_minutes,
                    "min_ports": min_ports,
                    "max_hosts": max_hosts,
                },
                evidence={
                    "rule": (
                        f"n_ports >= {min_ports} AND n_hosts <= {max_hosts} "
                        f"within window_minutes={window_minutes}"
                    ),
                    "sample_ports": list(m.sample_ports),
                    "sample_dsts": list(m.sample_dsts),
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
        id="port_scan",
        name="Port scan",
        description="Vertical port scan by source IP (many ports, few hosts).",
        category="rule",
        params=_PARAMS,
        default_enabled=True,
        requires_min_flows=None,
        apply=apply_port_scan,
    )
)
