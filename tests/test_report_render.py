"""Report render tests — HTML/MD escape of untrusted finding text."""

from datetime import datetime, timezone

from net_flow_analyzer.core.models import (
    AnalysisSummary,
    Finding,
    ParseReport,
    SourceInfo,
)
from net_flow_analyzer.export.report_render import (
    findings_by_entity,
    render_html_report,
    render_markdown_report,
)


def _fixtures():
    ts = datetime(2026, 3, 12, 10, 0, 0, tzinfo=timezone.utc)
    source = SourceInfo(
        source_id="flow_test",
        ingest_id="ingest_x",
        original_name="conn.log",
        format="zeek_conn_tsv",
        raw_path="/tmp/conn.log",
        n_bytes=100,
        created_at=ts.isoformat(),
    )
    parse = ParseReport(
        source_id="flow_test",
        parse_job_id="parse_1",
        parser_id="zeek_conn_tsv_v1",
        n_lines=10,
        n_flows=9,
        n_unparsed=1,
        unparsed_rate=0.1,
        duration_ms=5,
        flows_path="/tmp/f.parquet",
        unparsed_path="/tmp/u.jsonl",
        flows_sha256="abc",
        warnings=[],
        unparsed_samples=[],
        created_at=ts.isoformat(),
    )
    summary = AnalysisSummary(
        analysis_id="analysis_1",
        source_id="flow_test",
        parse_job_id="parse_1",
        flows_sha256="abc",
        status="ok",
        n_findings=1,
        by_detector={"port_scan": 1},
        by_severity={"high": 1},
        duration_ms=10,
        warnings=[],
        findings_path="/tmp/f",
        config_path="/tmp/c",
        analyzer_version="0.1.0",
        created_at=ts.isoformat(),
    )
    evil = Finding(
        finding_id="evil01",
        analysis_id="analysis_1",
        source_id="flow_test",
        detector_id="port_scan",
        title='<script>alert("xss")</script> Port scan',
        description="Host <b>scanner</b> from 203.0.113.1 & co",
        severity="high",
        confidence=0.9,
        t_start=ts,
        t_end=ts,
        entity_type="src_ip",
        entity_id='203.0.113.1"><img src=x onerror=alert(1)>',
        metrics={"peak_ports": 50, "n_flows": 50},
        evidence={"rule": "peak_ports >= min_ports"},
        flow_ids=["flow_test:1"],
        flow_count=50,
        tags=["scan"],
        created_at=ts,
    )
    return source, parse, summary, [evil]


def test_html_escapes_script_in_title():
    source, parse, summary, findings = _fixtures()
    html_doc = render_html_report(
        source=source, parse=parse, summary=summary, findings=findings
    )
    assert "<script>" not in html_doc
    assert "alert(" not in html_doc or "&" in html_doc  # may appear escaped context
    assert "&lt;script&gt;" in html_doc
    assert "<img" not in html_doc
    assert "&lt;img" in html_doc or "onerror" not in html_doc
    # entity id payload must not appear raw with quote breakout
    assert '"><img' not in html_doc


def test_markdown_escapes_angle_brackets():
    source, parse, summary, findings = _fixtures()
    md = render_markdown_report(
        source=source, parse=parse, summary=summary, findings=findings
    )
    assert "<script>" not in md
    assert "&lt;script&gt;" in md
    assert "Port scan" in md
    assert "Network Flow Analyzer" in md
    assert "flow_ids" in md or "Sample flow_ids" in md


def test_html_contains_structure():
    source, parse, summary, findings = _fixtures()
    html_doc = render_html_report(
        source=source, parse=parse, summary=summary, findings=findings
    )
    assert "<!DOCTYPE html>" in html_doc
    assert "Confidential" in html_doc
    assert "Network Flow Analyzer" in html_doc


def test_findings_by_entity_groups_and_orders():
    source, parse, summary, findings = _fixtures()
    ts = findings[0].t_start
    extra = Finding(
        finding_id="evil02",
        analysis_id="analysis_1",
        source_id="flow_test",
        detector_id="host_scan",
        title="Host scan",
        description="many hosts",
        severity="medium",
        confidence=0.7,
        t_start=ts,
        t_end=ts,
        entity_type="src_ip",
        entity_id="10.0.0.1",
        metrics={},
        evidence={},
        flow_ids=[],
        flow_count=0,
        tags=[],
        created_at=ts,
    )
    # two findings on same evil entity → that entity first by count
    groups = findings_by_entity(findings + [findings[0], extra])
    keys = list(groups.keys())
    assert keys[0].startswith("203.0.113.1")
    assert len(groups[keys[0]]) == 2
    assert "10.0.0.1" in groups


def test_markdown_includes_flow_kpis_when_provided():
    source, parse, summary, findings = _fixtures()
    md = render_markdown_report(
        source=source,
        parse=parse,
        summary=summary,
        findings=findings,
        flow_kpis={
            "n_flows": 9,
            "n_unique_src": 2,
            "n_unique_dst": 5,
            "sum_bytes": 1000,
            "t_min": "2026-03-12T09:00:00+00:00",
            "t_max": "2026-03-12T10:00:00+00:00",
        },
        top_talkers=[{"src_ip": "10.0.0.1", "n_flows": 5, "bytes_total": 500}],
    )
    assert "## Flow KPIs" in md
    assert "n_flows:** 9" in md or "n_flows:** 9" in md.replace(" ", "")
    assert "10.0.0.1" in md
    assert "Top talkers" in md
