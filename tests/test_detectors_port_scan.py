"""Port scan detector: vertical separation, severity, merge touch rule."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pandas as pd

from net_flow_analyzer.core.models import AnalysisContext
from net_flow_analyzer.detectors.port_scan import apply_port_scan
from net_flow_analyzer.detectors.host_scan import apply_host_scan
from net_flow_analyzer.detectors.registry import (
    clear_registry_for_tests,
    ensure_catalog_loaded,
    get_detector,
)


def _ctx() -> AnalysisContext:
    return AnalysisContext(source_id="s1", analysis_id="a1")


def _ts(base: datetime, seconds: float) -> datetime:
    return base + timedelta(seconds=seconds)


def _vertical_frame(*, n_ports: int = 25, n_hosts: int = 1) -> pd.DataFrame:
    """RFC5737 external → many ports on few internal hosts within 3 minutes."""
    base = datetime(2026, 3, 12, 10, 0, 0, tzinfo=timezone.utc)
    src = "203.0.113.50"
    rows = []
    for i in range(n_ports):
        host_idx = i % n_hosts
        rows.append(
            {
                "flow_id": f"v:{i}",
                "timestamp": _ts(base, i * 5),  # 5s apart → all within ~2m
                "src_ip": src,
                "dst_ip": f"10.0.0.{host_idx + 1}",
                "dst_port": 1000 + i,
                "proto": "tcp",
                "conn_state": "S0",
                "bytes_total": 0,
            }
        )
    return pd.DataFrame(rows)


def test_port_scan_params_registered():
    clear_registry_for_tests()
    ensure_catalog_loaded()
    spec = get_detector("port_scan")
    p = spec.default_params()
    assert p["window_minutes"] == 5
    assert p["min_ports"] == 20
    assert p["max_hosts"] == 5
    assert spec.apply is not None


def test_vertical_separation_under_defaults():
    """≥25 ports on one host → port_scan; 0 host_scan under defaults."""
    df = _vertical_frame(n_ports=25, n_hosts=1)
    ctx = _ctx()
    port_findings = apply_port_scan(df, {}, ctx)
    host_findings = apply_host_scan(df, {}, ctx)
    assert len(port_findings) >= 1
    assert len(host_findings) == 0
    f = port_findings[0]
    assert f.detector_id == "port_scan"
    assert f.entity_type == "src_ip"
    assert f.entity_id == "203.0.113.50"
    assert f.metrics["peak_ports"] >= 20
    assert "vertical" in f.tags
    assert "scan" in f.tags


def test_severity_peak_ports_only_no_host_branch():
    """high if peak_ports ≥ 3×min_ports or ≥50; else medium. No host branch."""
    # 20 ports → medium (not ≥60 and not ≥50)
    df = _vertical_frame(n_ports=20, n_hosts=1)
    med = apply_port_scan(df, {"min_ports": 20}, _ctx())
    assert len(med) >= 1
    assert med[0].severity == "medium"

    # 50 ports → high via absolute floor
    df50 = _vertical_frame(n_ports=50, n_hosts=1)
    hi = apply_port_scan(df50, {"min_ports": 20}, _ctx())
    assert len(hi) >= 1
    assert hi[0].severity == "high"
    assert hi[0].metrics["peak_ports"] >= 50


def test_confidence_mostly_unsuccessful():
    df = _vertical_frame(n_ports=25, n_hosts=1)
    findings = apply_port_scan(df, {}, _ctx())
    assert findings[0].confidence == 0.9
    assert "mostly_unsuccessful" in findings[0].tags


def test_merge_touching_windows_single_finding():
    """Overlapping/touching candidate intervals merge to one finding."""
    base = datetime(2026, 3, 12, 10, 0, 0, tzinfo=timezone.utc)
    src = "203.0.113.50"
    rows = []
    # Two dense bursts that form touching candidate spans after windowing.
    # Burst A: ports 0..24 at t=0..24s
    for i in range(25):
        rows.append(
            {
                "flow_id": f"a:{i}",
                "timestamp": _ts(base, i),
                "src_ip": src,
                "dst_ip": "10.0.0.1",
                "dst_port": 2000 + i,
                "proto": "tcp",
                "conn_state": "REJ",
                "bytes_total": 0,
            }
        )
    # Burst B: continues immediately (touch) with more ports still in 5m window
    for i in range(25):
        rows.append(
            {
                "flow_id": f"b:{i}",
                "timestamp": _ts(base, 25 + i),
                "src_ip": src,
                "dst_ip": "10.0.0.1",
                "dst_port": 3000 + i,
                "proto": "tcp",
                "conn_state": "REJ",
                "bytes_total": 0,
            }
        )
    df = pd.DataFrame(rows)
    findings = apply_port_scan(df, {"min_ports": 20, "window_minutes": 5}, _ctx())
    assert len(findings) == 1
    assert findings[0].metrics["peak_ports"] >= 20
    assert findings[0].evidence["merge"] == "overlapping_or_touching_per_src_utc_day"


def test_merge_gap_does_not_bridge():
    """Candidates with gap (c.t0 > last.t1) must not merge."""
    base = datetime(2026, 3, 12, 10, 0, 0, tzinfo=timezone.utc)
    src = "198.51.100.10"
    rows = []
    # Burst 1
    for i in range(25):
        rows.append(
            {
                "flow_id": f"g1:{i}",
                "timestamp": _ts(base, i),
                "src_ip": src,
                "dst_ip": "10.0.0.2",
                "dst_port": 4000 + i,
                "proto": "tcp",
                "conn_state": "S0",
                "bytes_total": 0,
            }
        )
    # Gap of 10 minutes, then burst 2 (new ports)
    gap_start = 10 * 60
    for i in range(25):
        rows.append(
            {
                "flow_id": f"g2:{i}",
                "timestamp": _ts(base, gap_start + i),
                "src_ip": src,
                "dst_ip": "10.0.0.2",
                "dst_port": 5000 + i,
                "proto": "tcp",
                "conn_state": "S0",
                "bytes_total": 0,
            }
        )
    df = pd.DataFrame(rows)
    findings = apply_port_scan(df, {"min_ports": 20, "window_minutes": 5}, _ctx())
    assert len(findings) == 2
