"""Host scan detector: horizontal separation and confidence parity."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pandas as pd

from net_flow_analyzer.core.models import AnalysisContext
from net_flow_analyzer.detectors.host_scan import apply_host_scan
from net_flow_analyzer.detectors.port_scan import apply_port_scan
from net_flow_analyzer.detectors.registry import (
    clear_registry_for_tests,
    ensure_catalog_loaded,
    get_detector,
)


def _ctx() -> AnalysisContext:
    return AnalysisContext(source_id="s1", analysis_id="a1")


def _horizontal_frame(*, n_hosts: int = 35, port: int = 80) -> pd.DataFrame:
    """One src → many dst IPs, single port (horizontal fan-out)."""
    base = datetime(2026, 3, 12, 11, 0, 0, tzinfo=timezone.utc)
    src = "203.0.113.60"
    rows = []
    for i in range(n_hosts):
        # Spread across /24 to get distinct hosts
        rows.append(
            {
                "flow_id": f"h:{i}",
                "timestamp": base + timedelta(seconds=i * 2),
                "src_ip": src,
                "dst_ip": f"10.1.{i // 250}.{i % 250 + 1}",
                "dst_port": port,
                "proto": "tcp",
                "conn_state": "S0",
                "bytes_total": 0,
            }
        )
    return pd.DataFrame(rows)


def test_host_scan_params_registered():
    clear_registry_for_tests()
    ensure_catalog_loaded()
    spec = get_detector("host_scan")
    p = spec.default_params()
    assert p["window_minutes"] == 10
    assert p["min_hosts"] == 30
    assert p["max_ports"] == 3
    assert spec.apply is not None


def test_horizontal_separation_under_defaults():
    """Many hosts, few ports → host_scan; 0 port_scan under defaults."""
    df = _horizontal_frame(n_hosts=35, port=80)
    ctx = _ctx()
    host_findings = apply_host_scan(df, {}, ctx)
    port_findings = apply_port_scan(df, {}, ctx)
    assert len(host_findings) >= 1
    assert len(port_findings) == 0
    f = host_findings[0]
    assert f.detector_id == "host_scan"
    assert f.entity_id == "203.0.113.60"
    assert f.metrics["peak_hosts"] >= 30
    assert f.metrics["peak_ports"] <= 3
    assert "horizontal" in f.tags
    assert "scan" in f.tags


def test_host_scan_severity():
    # 30 hosts → medium (not ≥90 and not ≥100)
    df = _horizontal_frame(n_hosts=30)
    med = apply_host_scan(df, {"min_hosts": 30}, _ctx())
    assert len(med) >= 1
    assert med[0].severity == "medium"

    # 100 hosts → high
    df100 = _horizontal_frame(n_hosts=100)
    hi = apply_host_scan(df100, {"min_hosts": 30}, _ctx())
    assert len(hi) >= 1
    assert hi[0].severity == "high"


def test_host_scan_confidence_unsuccessful_boost():
    df = _horizontal_frame(n_hosts=35)
    findings = apply_host_scan(df, {}, _ctx())
    assert findings[0].confidence == 0.9
    assert "mostly_unsuccessful" in findings[0].tags


def test_host_scan_confidence_with_mixed_states():
    """Any conn_state present but <50% unsuccessful → 0.85."""
    base = datetime(2026, 3, 12, 12, 0, 0, tzinfo=timezone.utc)
    src = "203.0.113.70"
    rows = []
    for i in range(35):
        # Mostly SF (successful)
        rows.append(
            {
                "flow_id": f"m:{i}",
                "timestamp": base + timedelta(seconds=i),
                "src_ip": src,
                "dst_ip": f"10.2.0.{i + 1}",
                "dst_port": 443,
                "proto": "tcp",
                "conn_state": "SF" if i > 5 else "S0",
                "bytes_total": 100,
            }
        )
    df = pd.DataFrame(rows)
    findings = apply_host_scan(df, {}, _ctx())
    assert len(findings) >= 1
    assert findings[0].confidence == 0.85
    assert "mostly_unsuccessful" not in findings[0].tags
