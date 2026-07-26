"""CLI smoke tests (no Streamlit server)."""

from __future__ import annotations

import io
import json
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from net_flow_analyzer.cli import main
from net_flow_analyzer.config import PROJECT_ROOT

SAMPLES = PROJECT_ROOT / "data" / "samples"


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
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
    monkeypatch.setattr("net_flow_analyzer.services.report_service.FINDINGS_DIR", data / "findings")
    monkeypatch.setattr("net_flow_analyzer.meta.db.DB_PATH", meta / "app.db")
    yield data


def _run(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        try:
            main(argv)
            code = 0
        except SystemExit as e:
            code = int(e.code or 0)
    return code, buf.getvalue()


def test_list_detectors():
    code, out = _run(["list-detectors"])
    assert code == 0
    data = json.loads(out)
    ids = {d["id"] for d in data}
    assert "port_scan" in ids
    assert "host_scan" in ids
    assert "volume_spike" in ids
    assert "rare_destination" in ids
    assert "long_lived" in ids
    assert len(data) == 5


def test_analyze_report_and_inventory():
    code, out = _run(
        [
            "analyze",
            str(SAMPLES / "zeek_conn_portscan.log"),
            "--detectors",
            "port_scan",
            "--report",
        ]
    )
    assert code == 0
    # last JSON object on stdout is the analysis summary
    summary = json.loads(out)
    assert summary["n_findings"] >= 1
    assert summary["analysis_id"]
    assert "by_detector" in summary
    assert "port_scan" in summary["by_detector"]
    assert "unparsed_rate" in summary
    assert "n_flows" in summary
    assert summary["n_flows"] >= 1

    code2, out2 = _run(
        ["report", "--analysis-id", summary["analysis_id"], "--format", "md"]
    )
    assert code2 == 0
    path = out2.strip()
    assert path.endswith("report.md")
    assert Path(path).is_file()

    code3, out3 = _run(["list-sources", "--with-analyses"])
    assert code3 == 0
    sources = json.loads(out3)
    assert len(sources) >= 1
    assert sources[0]["source_id"] == summary["source_id"]
    assert sources[0].get("analyses")

    code4, out4 = _run(["list-analyses", "--source-id", summary["source_id"]])
    assert code4 == 0
    analyses = json.loads(out4)
    assert any(a["analysis_id"] == summary["analysis_id"] for a in analyses)


def test_version_flag():
    code, out = _run(["--version"])
    assert code == 0
    assert "0.1.0" in out
