"""Domain model round-trip tests."""

from datetime import datetime, timezone

from net_flow_analyzer.core import FlowRecord as FlowRecordPublic
from net_flow_analyzer.core.models import (
    AnalysisConfig,
    AnalysisContext,
    AnalysisSummary,
    Direction,
    EntityType,
    Finding,
    FlowRecord,
    ParseReport,
    Severity,
    SourceInfo,
    coalesce_total,
)


def test_core_package_reexports_models():
    assert FlowRecordPublic is FlowRecord



def test_coalesce_total_only_resp():
    """K18: only resp=100 (orig unset) → total 100."""
    assert coalesce_total(None, 100) == 100
    assert coalesce_total(None, None) == 0
    assert coalesce_total(10, 20) == 30
    assert coalesce_total(0, 0) == 0


def test_source_info_roundtrip():
    s = SourceInfo(
        source_id="conn_log_a1b2c3d4",
        ingest_id="ingest_20260312_101500_ff00aa11",
        original_name="conn.log",
        format="zeek_conn_tsv",
        raw_path="data/raw/conn_log_a1b2c3d4/ingest_x/original.log",
        n_bytes=4096,
        created_at="2026-03-12T10:15:00+00:00",
        tz_name="UTC",
    )
    assert SourceInfo.from_dict(s.to_dict()).source_id == s.source_id
    assert SourceInfo.from_dict(s.to_dict()).n_bytes == 4096
    assert SourceInfo.from_dict(s.to_dict()).format == "zeek_conn_tsv"


def test_parse_report_roundtrip():
    r = ParseReport(
        source_id="conn_log_a1b2c3d4",
        parse_job_id="parse_20260312_101501_bb",
        parser_id="zeek_conn_tsv_v1",
        n_lines=100,
        n_flows=95,
        n_unparsed=5,
        unparsed_rate=0.05,
        duration_ms=12,
        flows_path="data/flows/conn_log_a1b2c3d4/flows.parquet",
        unparsed_path="data/flows/conn_log_a1b2c3d4/unparsed.jsonl",
        flows_sha256="abc",
        warnings=["high unparsed rate"],
        unparsed_samples=[{"line_no": 3, "raw": "junk", "reason": "no_match"}],
        created_at="2026-03-12T10:15:01+00:00",
    )
    back = ParseReport.from_dict(r.to_dict())
    assert back.n_flows == 95
    assert back.flows_sha256 == "abc"
    assert back.unparsed_samples[0]["reason"] == "no_match"


def test_analysis_config_defaults():
    cfg = AnalysisConfig(source_id="s1")
    assert cfg.min_flows_for_stats == 50
    assert cfg.exclude_private_src is False
    assert cfg.only_outbound is False
    back = AnalysisConfig.from_dict(cfg.to_dict())
    assert back.detector_ids == []
    assert back.params == {}


def test_analysis_context_from_config():
    cfg = AnalysisConfig(
        source_id="s1",
        min_flows_for_stats=100,
        only_outbound=True,
    )
    ctx = AnalysisContext.from_config(cfg, analysis_id="a1")
    assert ctx.source_id == "s1"
    assert ctx.analysis_id == "a1"
    assert ctx.min_flows_for_stats == 100
    assert ctx.only_outbound is True


def test_flow_record_and_finding_json():
    ts = datetime(2026, 3, 12, 3, 14, 8, 123000, tzinfo=timezone.utc)
    te = datetime(2026, 3, 12, 3, 14, 10, 500000, tzinfo=timezone.utc)
    flow = FlowRecord(
        flow_id="conn_log_a1b2c3d4:42",
        timestamp=ts,
        timestamp_end=te,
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
        direction=Direction.OUTBOUND.value,
        is_private_src=True,
        is_private_dst=False,
        zeek_uid="CHhAvVGS1DHFjwGM9",
        line_no=42,
        parser_id="zeek_conn_tsv_v1",
        tags=["sample"],
        raw="1710213248.123456\t...",
    )
    d = flow.to_dict()
    assert d["timestamp"].startswith("2026-03-12")
    assert d["bytes_total"] == 49200
    back = FlowRecord.from_dict(d)
    assert back.src_ip == "10.0.0.15"
    assert back.tags == ["sample"]
    assert back.bytes_total == 49200

    # only resp set → total 100 via from_dict recompute path (omit bytes_total/pkts_total)
    recovered = FlowRecord.from_dict(
        {
            "flow_id": "x:1",
            "timestamp": ts.isoformat(),
            "src_ip": "10.0.0.1",
            "dst_ip": "203.0.113.1",
            "proto": "tcp",
            "direction": None,  # explicit null → unknown
            "is_private_src": True,
            "is_private_dst": False,
            "line_no": 1,
            "parser_id": "zeek_conn_tsv_v1",
            "bytes_orig": None,
            "bytes_resp": 100,
            "pkts_orig": None,
            "pkts_resp": None,
        }
    )
    assert recovered.bytes_total == 100
    assert recovered.pkts_total == 0
    assert recovered.direction == Direction.UNKNOWN.value

    f = Finding(
        finding_id="f3a91c02",
        analysis_id="analysis_x",
        source_id="conn_log_a1b2c3d4",
        detector_id="port_scan",
        title="Port scan",
        description="threshold exceeded",
        severity=Severity.HIGH.value,
        confidence=0.9,
        t_start=ts,
        t_end=ts,
        entity_type="src_ip",
        entity_id="10.0.0.15",
        metrics={"unique_dst_ports": 87},
        evidence={"rule": "count>=10"},
        flow_ids=["conn_log_a1b2c3d4:42"],
        flow_count=87,
        tags=["scan"],
        created_at=ts,
    )
    fd = f.to_dict()
    fback = Finding.from_dict(fd)
    assert fback.metrics["unique_dst_ports"] == 87
    assert fback.flow_ids == ["conn_log_a1b2c3d4:42"]

    # explicit null severity/entity_type → defaults
    f_null = Finding.from_dict(
        {
            **fd,
            "severity": None,
            "entity_type": None,
        }
    )
    assert f_null.severity == Severity.LOW.value
    assert f_null.entity_type == EntityType.GLOBAL.value


def test_analysis_summary_status():
    s = AnalysisSummary(
        analysis_id="a1",
        source_id="s1",
        parse_job_id="p1",
        flows_sha256="sha",
        status="ok",
        n_findings=2,
        by_detector={"port_scan": 2},
        by_severity={"high": 2},
        duration_ms=5,
        warnings=[],
        findings_path="data/findings/a1",
        config_path="data/findings/a1/analysis_config.json",
        analyzer_version="0.1.0",
        created_at="2026-03-12T10:15:01+00:00",
    )
    assert AnalysisSummary.from_dict(s.to_dict()).by_detector["port_scan"] == 2
