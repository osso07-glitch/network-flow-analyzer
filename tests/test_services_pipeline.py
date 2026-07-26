"""Headless parse → detect pipeline integration (PR9, no Streamlit).

Acceptance under defaults (design sample strategy):
  portscan  → ≥1 port_scan; 0 host_scan
  hostscan  → ≥1 host_scan; 0 port_scan
  volume_spike / rare_dst / long_lived fire
  dual-write artifacts exist
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from net_flow_analyzer.config import PROJECT_ROOT
from net_flow_analyzer.core.models import AnalysisConfig
from net_flow_analyzer.export.findings_export import export_findings
from net_flow_analyzer.meta.db import get_analysis
from net_flow_analyzer.services.detect_service import load_findings, run_analysis
from net_flow_analyzer.services.ingest_service import store_upload
from net_flow_analyzer.services.parse_service import parse_source

SAMPLES = PROJECT_ROOT / "data" / "samples"


@pytest.fixture(autouse=True)
def _isolate_data(tmp_path, monkeypatch):
    data = tmp_path / "data"
    meta = tmp_path / "meta"
    for sub in ("raw", "flows", "baselines", "findings", "_uploads", "samples"):
        (data / sub).mkdir(parents=True)
    meta.mkdir()
    monkeypatch.setattr("net_flow_analyzer.config.DATA_DIR", data)
    monkeypatch.setattr("net_flow_analyzer.config.META_DIR", meta)
    monkeypatch.setattr("net_flow_analyzer.config.RAW_DIR", data / "raw")
    monkeypatch.setattr("net_flow_analyzer.config.FLOWS_DIR", data / "flows")
    monkeypatch.setattr("net_flow_analyzer.config.BASELINES_DIR", data / "baselines")
    monkeypatch.setattr("net_flow_analyzer.config.FINDINGS_DIR", data / "findings")
    monkeypatch.setattr("net_flow_analyzer.config.UPLOADS_DIR", data / "_uploads")
    monkeypatch.setattr("net_flow_analyzer.config.SAMPLES_DIR", data / "samples")
    monkeypatch.setattr("net_flow_analyzer.config.DB_PATH", meta / "app.db")
    monkeypatch.setattr("net_flow_analyzer.services.ingest_service.RAW_DIR", data / "raw")
    monkeypatch.setattr("net_flow_analyzer.services.parse_service.RAW_DIR", data / "raw")
    monkeypatch.setattr("net_flow_analyzer.services.parse_service.FLOWS_DIR", data / "flows")
    monkeypatch.setattr("net_flow_analyzer.services.parse_service.SAMPLES_DIR", data / "samples")
    monkeypatch.setattr("net_flow_analyzer.services.detect_service.FINDINGS_DIR", data / "findings")
    monkeypatch.setattr("net_flow_analyzer.export.findings_export.FINDINGS_DIR", data / "findings")
    monkeypatch.setattr("net_flow_analyzer.meta.db.DB_PATH", meta / "app.db")
    yield data


def _ingest_parse(sample_name: str):
    info = store_upload(SAMPLES / sample_name)
    report = parse_source(info.source_id)
    return info, report


def _assert_dual_write(summary) -> Path:
    out = Path(summary.findings_path)
    assert (out / "analysis_config.json").is_file()
    assert (out / "findings.parquet").is_file()
    assert (out / "findings.json").is_file()
    assert (out / "summary.json").is_file()
    cfg = json.loads((out / "analysis_config.json").read_text(encoding="utf-8"))
    assert cfg["parse_job_id"] == summary.parse_job_id
    assert cfg["flows_sha256"] == summary.flows_sha256
    assert cfg["analysis_id"] == summary.analysis_id
    return out


def test_portscan_fires_port_scan_not_host_scan():
    info, report = _ingest_parse("zeek_conn_portscan.log")
    assert report.n_flows > 0

    summary = run_analysis(info.source_id)
    assert summary.status in ("ok", "warn")
    assert summary.parse_job_id == report.parse_job_id
    assert summary.flows_sha256 == report.flows_sha256
    assert summary.by_detector.get("port_scan", 0) >= 1
    assert summary.by_detector.get("host_scan", 0) == 0

    _assert_dual_write(summary)
    findings = load_findings(summary.analysis_id)
    assert any(f.detector_id == "port_scan" for f in findings)
    assert not any(f.detector_id == "host_scan" for f in findings)

    row = get_analysis(summary.analysis_id)
    assert row is not None
    assert row["status"] in ("ok", "warn")
    assert row["n_findings"] == summary.n_findings


def test_hostscan_fires_host_scan_not_port_scan():
    info, report = _ingest_parse("zeek_conn_hostscan.log")
    assert report.n_flows > 0

    summary = run_analysis(info.source_id)
    assert summary.status in ("ok", "warn")
    assert summary.by_detector.get("host_scan", 0) >= 1
    assert summary.by_detector.get("port_scan", 0) == 0
    _assert_dual_write(summary)


def test_volume_spike_fires():
    info, report = _ingest_parse("zeek_conn_volume_spike.log")
    assert report.n_flows > 0
    summary = run_analysis(info.source_id)
    assert summary.by_detector.get("volume_spike", 0) >= 1
    _assert_dual_write(summary)


def test_rare_destination_fires():
    info, report = _ingest_parse("zeek_conn_rare_dst.log")
    assert report.n_flows >= 100
    summary = run_analysis(info.source_id)
    assert summary.by_detector.get("rare_destination", 0) >= 1
    _assert_dual_write(summary)


def test_long_lived_fires():
    info, report = _ingest_parse("zeek_conn_long_lived.log")
    assert report.n_flows > 0
    summary = run_analysis(info.source_id)
    assert summary.by_detector.get("long_lived", 0) >= 1
    _assert_dual_write(summary)


def test_full_default_detectors_dual_write_and_export():
    info, _ = _ingest_parse("zeek_conn_portscan.log")
    summary = run_analysis(info.source_id)
    assert summary.n_findings >= 1
    assert summary.analyzer_version
    _assert_dual_write(summary)

    findings = load_findings(summary.analysis_id)
    assert len(findings) == summary.n_findings

    jp = export_findings(summary.analysis_id, "json")
    assert jp.is_file()
    data = json.loads(jp.read_text(encoding="utf-8"))
    assert len(data) == summary.n_findings
    cp = export_findings(summary.analysis_id, "csv")
    assert cp.is_file()


def test_detector_subset_config():
    info, _ = _ingest_parse("zeek_conn_portscan.log")
    summary = run_analysis(
        info.source_id,
        AnalysisConfig(source_id=info.source_id, detector_ids=["port_scan"]),
    )
    assert "port_scan" in summary.by_detector
    assert "volume_spike" not in summary.by_detector
    assert "host_scan" not in summary.by_detector


def test_sqlite_always_on_ok_path():
    info, report = _ingest_parse("zeek_conn_long_lived.log")
    summary = run_analysis(info.source_id)
    row = get_analysis(summary.analysis_id)
    assert row is not None
    assert row["parse_job_id"] == report.parse_job_id
    assert row["flows_sha256"] == report.flows_sha256
    assert row["findings_path"]


def test_cli_parse_detect():
    from net_flow_analyzer.cli import main

    sample = SAMPLES / "zeek_conn_unparsed_noise.log"
    import io
    from contextlib import redirect_stdout

    buf = io.StringIO()
    with redirect_stdout(buf):
        try:
            main(["parse", str(sample)])
        except SystemExit as e:
            assert e.code == 0
    payload = json.loads(buf.getvalue())
    source_id = payload["source_id"]
    assert payload["n_flows"] >= 1
    assert payload["n_unparsed"] >= 1

    buf2 = io.StringIO()
    with redirect_stdout(buf2):
        try:
            main(["detect", "--source-id", source_id, "--detectors", "long_lived"])
        except SystemExit as e:
            assert e.code in (0, 2)
    summary = json.loads(buf2.getvalue())
    assert summary["source_id"] == source_id
    assert "n_findings" in summary
    assert "by_detector" in summary


def test_cli_analyze_portscan():
    from net_flow_analyzer.cli import main

    sample = SAMPLES / "zeek_conn_portscan.log"
    import io
    from contextlib import redirect_stdout, redirect_stderr

    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            main(["analyze", str(sample), "-q"])
        except SystemExit as e:
            assert e.code in (0, 2)
    analysis_id = out.getvalue().strip()
    assert analysis_id.startswith("analysis_")

    findings = load_findings(analysis_id)
    assert any(f.detector_id == "port_scan" for f in findings)
    assert not any(f.detector_id == "host_scan" for f in findings)
