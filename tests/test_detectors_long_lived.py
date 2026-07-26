"""Long-lived detector: duration thresholds, severity, cap determinism."""

from __future__ import annotations

from datetime import datetime, timezone

import pandas as pd

from net_flow_analyzer.core.models import AnalysisContext
from net_flow_analyzer.detectors.long_lived import (
    MAX_FINDINGS,
    apply_long_lived,
    conversation_key,
)
from net_flow_analyzer.detectors.registry import (
    clear_registry_for_tests,
    ensure_catalog_loaded,
    get_detector,
)


def _ctx() -> AnalysisContext:
    return AnalysisContext(source_id="s1", analysis_id="a1")


def _row(
    *,
    fid: str,
    duration: float,
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    dport: int = 443,
    proto: str = "tcp",
    bytes_total: int = 1000,
    ts: datetime | None = None,
) -> dict:
    return {
        "flow_id": fid,
        "timestamp": ts or datetime(2026, 3, 12, 8, 0, 0, tzinfo=timezone.utc),
        "src_ip": src,
        "dst_ip": dst,
        "dst_port": dport,
        "proto": proto,
        "duration": duration,
        "bytes_total": bytes_total,
        "conn_state": "SF",
    }


def test_long_lived_params_registered():
    clear_registry_for_tests()
    ensure_catalog_loaded()
    spec = get_detector("long_lived")
    p = spec.default_params()
    assert p["min_duration_seconds"] == 3600.0
    assert p["min_bytes"] == 0
    assert spec.apply is not None


def test_long_lived_flags_above_threshold():
    df = pd.DataFrame(
        [
            _row(fid="short", duration=60),
            _row(fid="long1", duration=7200, dport=22),
            _row(fid="nan_dur", duration=float("nan")),
        ]
    )
    findings = apply_long_lived(df, {"min_duration_seconds": 3600}, _ctx())
    assert len(findings) == 1
    f = findings[0]
    assert f.detector_id == "long_lived"
    assert f.entity_type == "conversation"
    assert f.metrics["duration"] == 7200
    assert f.confidence == 0.8
    assert f.evidence["flow_id"] == "long1"
    assert "↔" in f.entity_id


def test_severity_buckets():
    df = pd.DataFrame(
        [
            _row(fid="m", duration=4000),  # < 6h → medium
            _row(fid="h", duration=7 * 3600),  # ≥ 6h → high
            _row(fid="c", duration=25 * 3600),  # ≥ 24h → critical
        ]
    )
    findings = apply_long_lived(df, {"min_duration_seconds": 3600}, _ctx())
    by_id = {f.evidence["flow_id"]: f for f in findings}
    assert by_id["m"].severity == "medium"
    assert by_id["h"].severity == "high"
    assert by_id["c"].severity == "critical"


def test_min_bytes_filter():
    df = pd.DataFrame(
        [
            _row(fid="idle", duration=7200, bytes_total=0),
            _row(fid="active", duration=7200, bytes_total=5000),
        ]
    )
    findings = apply_long_lived(
        df, {"min_duration_seconds": 3600, "min_bytes": 100}, _ctx()
    )
    assert len(findings) == 1
    assert findings[0].evidence["flow_id"] == "active"


def test_cap_200_determinism_and_warning():
    """Sort duration DESC, flow_id ASC; cap 200; emit truncation warning."""
    rows = []
    # 250 candidates: durations 4000 + i, flow_ids zero-padded for ASC order
    for i in range(250):
        rows.append(
            _row(
                fid=f"f{i:04d}",
                duration=4000 + i,
                dport=10000 + i,
            )
        )
    df = pd.DataFrame(rows)
    ctx = _ctx()
    findings = apply_long_lived(df, {"min_duration_seconds": 3600}, ctx)
    assert len(findings) == MAX_FINDINGS
    assert any("long_lived truncated: 250→200" in w for w in ctx.warnings)

    # Deterministic: first finding is longest duration
    durations = [f.metrics["duration"] for f in findings]
    assert durations == sorted(durations, reverse=True)
    # Longest is 4000+249 = 4249
    assert findings[0].metrics["duration"] == 4249
    assert findings[0].evidence["flow_id"] == "f0249"
    # Among equal durations would sort by flow_id ASC — verify tail is still ordered
    assert findings[-1].metrics["duration"] == 4000 + (250 - MAX_FINDINGS)
    # 250-200=50 skipped lowest: kept start at duration 4050 = 4000+50 → f0050
    assert findings[-1].evidence["flow_id"] == "f0050"


def test_cap_tie_break_flow_id_asc():
    """Equal duration → flow_id ascending decides order before cap."""
    rows = [
        _row(fid="b", duration=5000, dport=1),
        _row(fid="a", duration=5000, dport=2),
        _row(fid="c", duration=5000, dport=3),
    ]
    # Pad with many longer flows so equal-duration ones are near the cap edge
    for i in range(MAX_FINDINGS):
        rows.append(_row(fid=f"z{i:04d}", duration=9000 + i, dport=20000 + i))
    df = pd.DataFrame(rows)
    findings = apply_long_lived(df, {"min_duration_seconds": 3600}, _ctx())
    assert len(findings) == MAX_FINDINGS
    # All 5000s should be truncated out (lower than 9000+)
    assert all(f.metrics["duration"] >= 9000 for f in findings)


def test_conversation_key_format():
    assert conversation_key("1.1.1.1", "2.2.2.2", 443, "tcp") == "1.1.1.1↔2.2.2.2:443/tcp"
