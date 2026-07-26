"""Rare-destination detector: prevalence math, requires_min_flows, ParamSpecs."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pandas as pd
import pytest

from net_flow_analyzer.core.models import AnalysisContext
from net_flow_analyzer.detectors.rare_destination import apply_rare_destination
from net_flow_analyzer.detectors.registry import (
    clear_registry_for_tests,
    ensure_catalog_loaded,
    get_detector,
)


def _ctx() -> AnalysisContext:
    return AnalysisContext(source_id="s1", analysis_id="a1")


def _params(**overrides) -> dict:
    p = {
        "max_prevalence": 0.05,
        "min_flows": 5,
        "min_total_flows": 100,
        "min_bytes": 0,
    }
    p.update(overrides)
    return p


def _synthetic_rare(
    *,
    n_common: int = 100,
    n_rare: int = 5,
    rare_dst: str = "198.51.100.250",
    common_dst: str = "203.0.113.10",
    rare_bytes: int = 500,
) -> pd.DataFrame:
    """≥100 flows; one rare dst with 5–8 flows (p ≤ 0.05).

    Defaults: 5 rare / 105 total ≈ 0.0476 ≤ 0.05.
    """
    base = datetime(2026, 3, 12, 8, 0, 0, tzinfo=timezone.utc)
    rows = []
    eid = 0
    for i in range(n_common):
        # Keep common mass on a few heavy destinations (high prevalence).
        dst = common_dst if i % 2 == 0 else "203.0.113.11"
        rows.append(
            {
                "flow_id": f"f{eid}",
                "timestamp": base + timedelta(seconds=i),
                "src_ip": "10.0.0.1",
                "dst_ip": dst,
                "proto": "tcp",
                "bytes_total": 1000,
                "conn_state": "SF",
            }
        )
        eid += 1
    for i in range(n_rare):
        rows.append(
            {
                "flow_id": f"f{eid}",
                "timestamp": base + timedelta(seconds=1000 + i),
                "src_ip": "10.0.0.2",
                "dst_ip": rare_dst,
                "proto": "tcp",
                "bytes_total": rare_bytes,
                "conn_state": "SF",
            }
        )
        eid += 1
    return pd.DataFrame(rows)


def test_rare_destination_registered():
    clear_registry_for_tests()
    ensure_catalog_loaded()
    spec = get_detector("rare_destination")
    assert spec.category == "statistical"
    assert spec.requires_min_flows == 100
    assert spec.apply is not None
    p = spec.default_params()
    # Defaults invariant: min_flows / max_prevalence <= min_total_flows
    assert p["min_flows"] / p["max_prevalence"] <= p["min_total_flows"]
    assert p["min_total_flows"] == 100
    assert p["max_prevalence"] == 0.05
    assert p["min_flows"] == 5
    assert p["min_bytes"] == 0
    # Full ParamSpec ranges
    by_name = {x.name: x for x in spec.params}
    assert by_name["max_prevalence"].min == 0.001
    assert by_name["max_prevalence"].max == 0.5
    assert by_name["min_flows"].min == 1
    assert by_name["min_flows"].max == 10000
    assert by_name["min_total_flows"].min == 10
    assert by_name["min_total_flows"].max == 10000000
    assert by_name["min_bytes"].min == 0
    assert by_name["min_bytes"].max == 10**15


def test_prevalence_invariant_defaults():
    """Locked: 5 / 0.05 = 100 <= min_total_flows default."""
    clear_registry_for_tests()
    ensure_catalog_loaded()
    p = get_detector("rare_destination").default_params()
    assert p["min_flows"] / p["max_prevalence"] == pytest.approx(100.0)
    assert p["min_flows"] / p["max_prevalence"] <= p["min_total_flows"]


def test_flags_rare_destination():
    df = _synthetic_rare(n_common=100, n_rare=5)
    assert len(df) == 105
    findings = apply_rare_destination(df, _params(), _ctx())
    assert len(findings) >= 1
    rare = [f for f in findings if f.entity_id == "198.51.100.250"]
    assert len(rare) == 1
    f = rare[0]
    assert f.detector_id == "rare_destination"
    assert f.entity_type == "dst_ip"
    assert f.confidence == 0.7
    assert f.metrics["count"] == 5
    assert f.metrics["N"] == 105
    assert f.metrics["prevalence"] == pytest.approx(5 / 105)
    assert f.metrics["prevalence"] <= 0.05
    assert f.metrics["bytes_total_sum"] == pytest.approx(5 * 500)
    assert "max_prevalence" in f.evidence
    assert "min_flows" in f.evidence
    assert "rule" in f.evidence


def test_skips_when_below_requires_min_flows():
    """Fewer than 100 flows → no findings (requires_min_flows=100)."""
    df = _synthetic_rare(n_common=20, n_rare=6)
    assert len(df) < 100
    findings = apply_rare_destination(df, _params(), _ctx())
    assert findings == []


def test_skips_when_min_total_flows_raised():
    df = _synthetic_rare(n_common=100, n_rare=5)
    findings = apply_rare_destination(
        df, _params(min_total_flows=10_000), _ctx()
    )
    assert findings == []


def test_min_flows_floor():
    """Rare dst with only 3 flows < min_flows=5 → not flagged."""
    df = _synthetic_rare(n_common=100, n_rare=3)
    findings = apply_rare_destination(df, _params(), _ctx())
    assert not any(f.entity_id == "198.51.100.250" for f in findings)


def test_prevalence_ceiling():
    """Dst with high share is not rare even if count >= min_flows."""
    # 50/100 = 0.5 > 0.05
    base = datetime(2026, 3, 12, tzinfo=timezone.utc)
    rows = []
    for i in range(50):
        rows.append(
            {
                "flow_id": f"a{i}",
                "timestamp": base + timedelta(seconds=i),
                "src_ip": "10.0.0.1",
                "dst_ip": "203.0.113.1",
                "proto": "tcp",
                "bytes_total": 100,
            }
        )
    for i in range(50):
        rows.append(
            {
                "flow_id": f"b{i}",
                "timestamp": base + timedelta(seconds=100 + i),
                "src_ip": "10.0.0.1",
                "dst_ip": "203.0.113.2",
                "proto": "tcp",
                "bytes_total": 100,
            }
        )
    findings = apply_rare_destination(pd.DataFrame(rows), _params(), _ctx())
    assert findings == []


def test_min_bytes_filter():
    df = _synthetic_rare(n_common=100, n_rare=5, rare_bytes=10)
    findings = apply_rare_destination(
        df, _params(min_bytes=1000), _ctx()
    )
    # 5*10 = 50 < 1000
    assert not any(f.entity_id == "198.51.100.250" for f in findings)

    findings_ok = apply_rare_destination(
        df, _params(min_bytes=40), _ctx()
    )
    assert any(f.entity_id == "198.51.100.250" for f in findings_ok)


def test_empty_dst_ip_excluded_from_N():
    base = datetime(2026, 3, 12, tzinfo=timezone.utc)
    rows = []
    for i in range(100):
        rows.append(
            {
                "flow_id": f"f{i}",
                "timestamp": base + timedelta(seconds=i),
                "src_ip": "10.0.0.1",
                "dst_ip": "203.0.113.1",
                "proto": "tcp",
                "bytes_total": 100,
            }
        )
    for i in range(5):
        rows.append(
            {
                "flow_id": f"r{i}",
                "timestamp": base + timedelta(seconds=200 + i),
                "src_ip": "10.0.0.2",
                "dst_ip": "198.51.100.9",
                "proto": "tcp",
                "bytes_total": 100,
            }
        )
    # empty dst rows should not inflate N for prevalence denom after filter
    for i in range(20):
        rows.append(
            {
                "flow_id": f"e{i}",
                "timestamp": base + timedelta(seconds=300 + i),
                "src_ip": "10.0.0.3",
                "dst_ip": "",
                "proto": "tcp",
                "bytes_total": 100,
            }
        )
    df = pd.DataFrame(rows)
    findings = apply_rare_destination(df, _params(), _ctx())
    rare = [f for f in findings if f.entity_id == "198.51.100.9"]
    assert len(rare) == 1
    # N is non-empty dst only: 100 + 5 = 105 (empty rows dropped)
    assert rare[0].metrics["N"] == 105
    assert rare[0].metrics["prevalence"] == pytest.approx(5 / 105)
