"""Flows/findings codec + Parquet round-trip tests."""

from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from net_flow_analyzer.core.codecs import (
    FINDING_PARQUET_COLUMNS,
    FLOW_PARQUET_COLUMNS,
    findings_from_jsonable,
    findings_to_frame,
    findings_to_jsonable,
    flows_to_frame,
    frame_to_findings,
    frame_to_flows,
)
from net_flow_analyzer.core.models import Finding, FlowRecord, coalesce_total


def _sample_finding() -> Finding:
    ts = datetime(2026, 3, 12, 3, 10, 0, tzinfo=timezone.utc)
    te = datetime(2026, 3, 12, 3, 15, 0, tzinfo=timezone.utc)
    return Finding(
        finding_id="f3a91c02",
        analysis_id="analysis_20260312_101500_ab12cd34",
        source_id="conn_log_a1b2c3d4",
        detector_id="port_scan",
        title="Port scan: 87 ports from 10.0.0.15",
        description="Source exceeded unique destination-port threshold.",
        severity="high",
        confidence=0.9,
        t_start=ts,
        t_end=te,
        entity_type="src_ip",
        entity_id="10.0.0.15",
        metrics={
            "unique_dst_ports": 87,
            "window_seconds": 300,
        },
        evidence={
            "rule": "count(unique dst_port) >= 20",
            "sample_ports": [22, 80, 443],
        },
        flow_ids=["conn_log_a1b2c3d4:40", "conn_log_a1b2c3d4:41"],
        flow_count=87,
        tags=["scan", "threshold"],
        created_at=datetime(2026, 3, 12, 10, 15, 1, tzinfo=timezone.utc),
    )


def _sample_flow() -> FlowRecord:
    return FlowRecord(
        flow_id="conn_log_a1b2c3d4:42",
        timestamp=datetime(2026, 3, 12, 3, 14, 8, 123000, tzinfo=timezone.utc),
        timestamp_end=datetime(2026, 3, 12, 3, 14, 10, 500000, tzinfo=timezone.utc),
        src_ip="10.0.0.15",
        dst_ip="203.0.113.50",
        src_port=51234,
        dst_port=443,
        proto="tcp",
        service="ssl",
        duration=2.377,
        bytes_orig=1200,
        bytes_resp=48000,
        bytes_total=coalesce_total(1200, 48000),
        pkts_orig=12,
        pkts_resp=30,
        pkts_total=coalesce_total(12, 30),
        conn_state="SF",
        history="ShADadfF",
        direction="outbound",
        is_private_src=True,
        is_private_dst=False,
        zeek_uid="CHhAvVGS1DHFjwGM9",
        line_no=42,
        parser_id="zeek_conn_tsv_v1",
        tags=["sample"],
        raw="1710213248.123456\tCHhAvVGS1DHFjwGM9\t10.0.0.15\t51234",
    )


def test_findings_frame_columns_and_roundtrip():
    f = _sample_finding()
    df = findings_to_frame([f])
    assert list(df.columns) == FINDING_PARQUET_COLUMNS
    assert "metrics" not in df.columns
    assert "metrics_json" in df.columns
    assert "flow_ids_json" in df.columns
    assert isinstance(df.loc[0, "metrics_json"], str)

    back = frame_to_findings(df)
    assert len(back) == 1
    assert back[0].finding_id == f.finding_id
    assert back[0].metrics["unique_dst_ports"] == 87
    assert back[0].flow_ids == f.flow_ids
    assert back[0].tags == ["scan", "threshold"]
    assert back[0].confidence == 0.9
    assert back[0].t_start.tzinfo is not None


def test_findings_empty_frame():
    df = findings_to_frame([])
    assert list(df.columns) == FINDING_PARQUET_COLUMNS
    assert frame_to_findings(df) == []


def test_findings_parquet_roundtrip(tmp_path: Path):
    f = _sample_finding()
    path = tmp_path / "findings.parquet"
    df = findings_to_frame([f])
    df.to_parquet(path, index=False)
    loaded = pd.read_parquet(path)
    back = frame_to_findings(loaded)
    assert back[0].entity_id == "10.0.0.15"
    assert back[0].evidence["sample_ports"] == [22, 80, 443]


def test_findings_jsonable_roundtrip():
    f = _sample_finding()
    rows = findings_to_jsonable([f])
    back = findings_from_jsonable(rows)
    assert back[0].title == f.title
    assert back[0].metrics == f.metrics


def test_flows_frame_and_parquet(tmp_path: Path):
    e = _sample_flow()
    df = flows_to_frame([e])
    assert list(df.columns) == FLOW_PARQUET_COLUMNS
    assert "tags" not in df.columns
    assert "tags_json" in df.columns
    assert df.loc[0, "bytes_total"] == 49200
    assert str(df["timestamp"].dtype).startswith("datetime64")
    assert df["timestamp"].dt.tz is not None

    path = tmp_path / "flows.parquet"
    df.to_parquet(path, index=False)
    loaded = pd.read_parquet(path)
    back = frame_to_flows(loaded)
    assert back[0].flow_id == e.flow_id
    assert back[0].src_ip == "10.0.0.15"
    assert back[0].tags == ["sample"]
    assert back[0].src_port == 51234
    assert back[0].dst_port == 443
    assert back[0].bytes_total == 49200
    assert back[0].timestamp.tzinfo is not None


def test_flows_empty_frame():
    df = flows_to_frame([])
    assert list(df.columns) == FLOW_PARQUET_COLUMNS
    assert frame_to_flows(df) == []


def test_flows_nullable_sides_and_coalesce(tmp_path: Path):
    """Only resp bytes set → total 100; null ports survive frame + Parquet round-trip."""
    ts = datetime(2026, 3, 12, 3, 14, 8, tzinfo=timezone.utc)
    r = FlowRecord(
        flow_id="s:1",
        timestamp=ts,
        src_ip="10.0.0.1",
        dst_ip="203.0.113.1",
        src_port=None,
        dst_port=None,
        proto="icmp",
        direction="outbound",
        is_private_src=True,
        is_private_dst=False,
        line_no=1,
        parser_id="zeek_conn_tsv_v1",
        bytes_orig=None,
        bytes_resp=100,
        bytes_total=coalesce_total(None, 100),
        pkts_orig=None,
        pkts_resp=None,
        pkts_total=coalesce_total(None, None),
        duration=None,
        timestamp_end=None,
    )
    assert r.bytes_total == 100
    df = flows_to_frame([r])
    back = frame_to_flows(df)
    assert back[0].bytes_total == 100
    assert back[0].bytes_orig is None
    assert back[0].bytes_resp == 100
    assert back[0].src_port is None
    assert back[0].timestamp_end is None
    assert back[0].duration is None

    path = tmp_path / "flows_nullable.parquet"
    df.to_parquet(path, index=False)
    loaded = frame_to_flows(pd.read_parquet(path))
    assert loaded[0].bytes_total == 100
    assert loaded[0].bytes_resp == 100
    assert loaded[0].src_port is None
