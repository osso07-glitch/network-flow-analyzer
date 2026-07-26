"""Volume-spike detector: leave-one-out / MAD, dual floors, 20× spike."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pandas as pd
import pytest

from net_flow_analyzer.core.models import AnalysisContext
from net_flow_analyzer.detectors.registry import (
    clear_registry_for_tests,
    ensure_catalog_loaded,
    get_detector,
)
from net_flow_analyzer.detectors.volume_spike import apply_volume_spike


def _ctx(**kwargs) -> AnalysisContext:
    base = dict(source_id="s1", analysis_id="a1", min_flows_for_stats=20)
    base.update(kwargs)
    return AnalysisContext(**base)


def _params(**overrides) -> dict:
    p = {
        "bucket_minutes": 10,
        "z_threshold": 3.0,
        "metric": "bytes",
        "group_by": "global",
        "min_bucket_bytes": 10000,
        "min_bucket_flows": 5,
        "baseline_mode": "leave_one_out",
    }
    p.update(overrides)
    return p


def _steady_then_spike_bytes(
    *,
    n_baseline_buckets: int = 10,
    baseline_lo: int = 1000,
    baseline_hi: int = 2000,
    spike_mult: int = 20,
    bucket_minutes: int = 10,
) -> pd.DataFrame:
    """Alternating low/high baseline buckets then one ~20× median spike.

    Baseline must have non-zero variance so leave-one-out std / MAD are not ~0.
    """
    base = datetime(2026, 3, 12, 4, 0, 0, tzinfo=timezone.utc)
    rows = []
    eid = 0
    for b in range(n_baseline_buckets):
        bt = baseline_lo if b % 2 == 0 else baseline_hi
        rows.append(
            {
                "flow_id": f"f{eid}",
                "timestamp": base + timedelta(minutes=b * bucket_minutes + 1),
                "src_ip": "10.0.0.1",
                "dst_ip": "203.0.113.10",
                "proto": "tcp",
                "bytes_total": bt,
                "conn_state": "SF",
            }
        )
        eid += 1
    # Spike ~20× the typical baseline level (use mid of lo/hi as reference).
    ref = (baseline_lo + baseline_hi) // 2
    spike_bytes = ref * spike_mult
    rows.append(
        {
            "flow_id": f"f{eid}",
            "timestamp": base + timedelta(minutes=n_baseline_buckets * bucket_minutes + 1),
            "src_ip": "10.0.0.1",
            "dst_ip": "203.0.113.10",
            "proto": "tcp",
            "bytes_total": spike_bytes,
            "conn_state": "SF",
        }
    )
    return pd.DataFrame(rows)


def _steady_then_spike_flows(
    *,
    n_baseline_buckets: int = 10,
    baseline_flows: int = 2,
    spike_flows: int = 40,
    bucket_minutes: int = 10,
) -> pd.DataFrame:
    base = datetime(2026, 3, 12, 4, 0, 0, tzinfo=timezone.utc)
    rows = []
    eid = 0
    for b in range(n_baseline_buckets):
        n = baseline_flows if b % 2 == 0 else baseline_flows - 1
        n = max(1, n)
        for j in range(n):
            rows.append(
                {
                    "flow_id": f"f{eid}",
                    "timestamp": base
                    + timedelta(minutes=b * bucket_minutes, seconds=j * 5),
                    "src_ip": "10.0.0.1",
                    "dst_ip": f"203.0.113.{j % 5}",
                    "proto": "tcp",
                    "bytes_total": 100,
                    "conn_state": "SF",
                }
            )
            eid += 1
    spike_t = base + timedelta(minutes=n_baseline_buckets * bucket_minutes)
    for j in range(spike_flows):
        rows.append(
            {
                "flow_id": f"f{eid}",
                "timestamp": spike_t + timedelta(seconds=j * 5),
                "src_ip": "10.0.0.1",
                "dst_ip": "203.0.113.99",
                "proto": "tcp",
                "bytes_total": 100,
                "conn_state": "SF",
            }
        )
        eid += 1
    return pd.DataFrame(rows)


def test_volume_spike_registered():
    clear_registry_for_tests()
    ensure_catalog_loaded()
    spec = get_detector("volume_spike")
    assert spec.category == "statistical"
    assert spec.requires_min_flows is None
    assert spec.apply is not None
    p = spec.default_params()
    assert p["baseline_mode"] == "leave_one_out"
    assert p["metric"] == "bytes"
    assert p["min_bucket_bytes"] == 10000
    assert p["min_bucket_flows"] == 5
    names = {x.name for x in spec.params}
    assert "min_bucket_bytes" in names and "min_bucket_flows" in names
    mode = next(x for x in spec.params if x.name == "baseline_mode")
    assert "mad" in (mode.options or [])


def test_20x_byte_spike_leave_one_out():
    """Steady low byte buckets then one 20× spike → ≥1 finding."""
    df = _steady_then_spike_bytes(baseline_lo=1000, baseline_hi=2000, spike_mult=20)
    # 11 flows; lower min_flows_for_stats for synthetic size.
    # Floor below baseline so only z decides; design default 10000 also passes on spike.
    findings = apply_volume_spike(
        df,
        _params(min_bucket_bytes=500, baseline_mode="leave_one_out"),
        _ctx(min_flows_for_stats=5),
    )
    assert len(findings) >= 1
    f = findings[0]
    assert f.detector_id == "volume_spike"
    assert f.metrics["value"] == pytest.approx(30000)  # ref=1500 * 20
    assert f.metrics["z"] >= 3.0
    assert f.metrics["baseline_mode"] == "leave_one_out"
    assert f.evidence["metric"] == "bytes"
    assert "mean" in f.evidence
    assert "std" in f.evidence
    assert f.evidence["value"] == pytest.approx(30000)
    # Leave-one-out baseline must not be contaminated by the spike
    assert f.metrics["mean"] is not None
    assert f.metrics["mean"] < 3000
    assert f.severity in ("medium", "high", "critical")


def test_20x_byte_spike_mad():
    df = _steady_then_spike_bytes(baseline_lo=1000, baseline_hi=2000, spike_mult=20)
    findings = apply_volume_spike(
        df,
        _params(min_bucket_bytes=500, baseline_mode="mad"),
        _ctx(min_flows_for_stats=5),
    )
    assert len(findings) >= 1
    f = findings[0]
    assert f.metrics["baseline_mode"] == "mad"
    assert f.evidence["formula"].startswith("0.6745")
    assert f.metrics["z"] >= 3.0
    assert f.metrics["value"] == pytest.approx(30000)


def test_flow_metric_spike():
    df = _steady_then_spike_flows(baseline_flows=2, spike_flows=40)
    findings = apply_volume_spike(
        df,
        _params(metric="flows", min_bucket_flows=5, baseline_mode="leave_one_out"),
        _ctx(min_flows_for_stats=10),
    )
    assert len(findings) >= 1
    f = findings[0]
    assert f.metrics["metric"] == "flows"
    assert f.metrics["value"] == 40
    assert f.metrics["z"] >= 3.0
    assert "min_bucket_flows" in f.evidence
    assert "min_bucket_bytes" not in f.evidence


def test_bytes_floor_suppresses_small_spike():
    """z may pass but absolute min_bucket_bytes floor suppresses finding."""
    # baseline ~150–300, spike 20× mid ≈ 4500 but floor at 10000 → no flag
    df = _steady_then_spike_bytes(
        baseline_lo=150, baseline_hi=300, spike_mult=20
    )
    findings = apply_volume_spike(
        df,
        _params(min_bucket_bytes=10000, baseline_mode="leave_one_out"),
        _ctx(min_flows_for_stats=5),
    )
    assert findings == []


def test_sigma_near_zero_skips():
    """Identical bucket values → std~0 → z_score returns None → no findings."""
    base = datetime(2026, 3, 12, 4, 0, 0, tzinfo=timezone.utc)
    rows = []
    for b in range(10):
        rows.append(
            {
                "flow_id": f"f{b}",
                "timestamp": base + timedelta(minutes=b * 10 + 1),
                "src_ip": "10.0.0.1",
                "dst_ip": "203.0.113.1",
                "proto": "tcp",
                "bytes_total": 50000,  # constant, above floor
                "conn_state": "SF",
            }
        )
    df = pd.DataFrame(rows)
    findings = apply_volume_spike(
        df,
        _params(min_bucket_bytes=1000, baseline_mode="leave_one_out"),
        _ctx(min_flows_for_stats=5),
    )
    assert findings == []


def test_insufficient_buckets_skips():
    # 5 buckets only (< 8)
    df = _steady_then_spike_bytes(n_baseline_buckets=4, spike_mult=20)
    findings = apply_volume_spike(
        df,
        _params(min_bucket_bytes=500),
        _ctx(min_flows_for_stats=1),
    )
    assert findings == []


def test_min_flows_for_stats_guard():
    df = _steady_then_spike_bytes()
    findings = apply_volume_spike(
        df,
        _params(min_bucket_bytes=500),
        _ctx(min_flows_for_stats=10_000),
    )
    assert findings == []


def test_severity_buckets():
    # Craft a very large spike for critical (z >= 5)
    df = _steady_then_spike_bytes(
        baseline_lo=1000, baseline_hi=2000, spike_mult=100
    )
    findings = apply_volume_spike(
        df,
        _params(min_bucket_bytes=500, z_threshold=3.0),
        _ctx(min_flows_for_stats=5),
    )
    assert len(findings) >= 1
    assert findings[0].severity == "critical"
    assert findings[0].metrics["z"] >= 5


def test_group_by_src_ip():
    base = datetime(2026, 3, 12, 4, 0, 0, tzinfo=timezone.utc)
    rows = []
    eid = 0
    # Two sources: only one spikes; alternating baseline for non-zero std
    for src, spike in (("10.0.0.1", True), ("10.0.0.2", False)):
        for b in range(10):
            bt = 1000 if b % 2 == 0 else 2000
            rows.append(
                {
                    "flow_id": f"f{eid}",
                    "timestamp": base + timedelta(minutes=b * 10 + 1),
                    "src_ip": src,
                    "dst_ip": "203.0.113.1",
                    "proto": "tcp",
                    "bytes_total": bt,
                    "conn_state": "SF",
                }
            )
            eid += 1
        rows.append(
            {
                "flow_id": f"f{eid}",
                "timestamp": base + timedelta(minutes=100 + 1),
                "src_ip": src,
                "dst_ip": "203.0.113.1",
                "proto": "tcp",
                "bytes_total": 30000 if spike else 1500,
                "conn_state": "SF",
            }
        )
        eid += 1
    df = pd.DataFrame(rows)
    findings = apply_volume_spike(
        df,
        _params(group_by="src_ip", min_bucket_bytes=500),
        _ctx(min_flows_for_stats=10),
    )
    assert len(findings) >= 1
    assert all(f.entity_type == "src_ip" for f in findings)
    assert any(f.entity_id == "10.0.0.1" for f in findings)
    assert not any(f.entity_id == "10.0.0.2" for f in findings)
