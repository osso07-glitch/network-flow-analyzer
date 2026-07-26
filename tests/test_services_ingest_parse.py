"""Ingest + parse service integration tests.

No detector_id assertions — parse counts, unparsed_rate, and sha only.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from net_flow_analyzer.config import PROJECT_ROOT
from net_flow_analyzer.meta.db import get_analysis, list_parse_jobs, list_sources, log_analysis
from net_flow_analyzer.services.ingest_service import (
    assess_source_size,
    list_sample_logs,
    store_upload,
)
from net_flow_analyzer.services.parse_service import (
    DETECT_COLUMNS,
    get_source_info,
    load_flows,
    load_parse_report,
    load_sample,
    parse_source,
)

SAMPLES = PROJECT_ROOT / "data" / "samples"

EXPECTED_SAMPLES = (
    "zeek_conn_portscan.log",
    "zeek_conn_hostscan.log",
    "zeek_conn_volume_spike.log",
    "zeek_conn_rare_dst.log",
    "zeek_conn_long_lived.log",
    "zeek_conn_mixed.json",
    "zeek_conn_unparsed_noise.log",
)


@pytest.fixture(autouse=True)
def _isolate_data(tmp_path, monkeypatch):
    """Point data/meta dirs at tmp so tests don't pollute the repo tree."""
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
    # services import paths at module level — rebind those too
    monkeypatch.setattr("net_flow_analyzer.services.ingest_service.RAW_DIR", data / "raw")
    monkeypatch.setattr("net_flow_analyzer.services.parse_service.RAW_DIR", data / "raw")
    monkeypatch.setattr("net_flow_analyzer.services.parse_service.FLOWS_DIR", data / "flows")
    monkeypatch.setattr("net_flow_analyzer.services.parse_service.SAMPLES_DIR", data / "samples")
    monkeypatch.setattr("net_flow_analyzer.meta.db.DB_PATH", meta / "app.db")
    yield data


def test_assess_source_size_tiers():
    ok = assess_source_size(n_bytes=1_000_000)  # ~1 MB
    assert ok["level"] == "ok"
    assert ok["est_flows"] > 0

    large = assess_source_size(n_bytes=int(60 * 1024 * 1024))
    assert large["level"] == "large"

    very = assess_source_size(n_bytes=int(220 * 1024 * 1024))
    assert very["level"] == "very_large"
    assert very["require_confirm"] is True

    too = assess_source_size(n_bytes=int(300 * 1024 * 1024))
    assert too["level"] == "too_large"


def test_store_and_parse_portscan():
    src = SAMPLES / "zeek_conn_portscan.log"
    assert src.is_file()
    info = store_upload(src, tz_name="UTC")
    assert info.format in ("zeek_conn_tsv", "zeek_conn_json")
    assert Path(info.raw_path).is_file()
    assert (Path(info.raw_path).parent / "source.json").is_file()
    assert list_sources()

    report = parse_source(info.source_id)
    assert report.n_flows >= 30
    assert report.n_unparsed == 0
    assert report.flows_sha256
    assert len(report.flows_sha256) == 64
    assert Path(report.flows_path).is_file()
    assert Path(report.unparsed_path).is_file()
    assert load_parse_report(info.source_id) is not None

    meta = Path(report.flows_path).parent / "flows_meta.json"
    assert meta.is_file()
    meta_data = json.loads(meta.read_text(encoding="utf-8"))
    assert meta_data["flows_sha256"] == report.flows_sha256
    assert meta_data["n_flows"] == report.n_flows

    df = load_flows(info.source_id)
    assert len(df) == report.n_flows
    assert "raw" not in df.columns
    for col in ("flow_id", "timestamp", "src_ip", "dst_ip", "direction"):
        assert col in df.columns

    jobs = list_parse_jobs(source_id=info.source_id)
    assert len(jobs) == 1
    assert jobs[0]["flows_sha256"] == report.flows_sha256
    assert jobs[0]["n_flows"] == report.n_flows


def test_reparse_marks_analyses_stale():
    src = SAMPLES / "zeek_conn_unparsed_noise.log"
    info = store_upload(src)
    r1 = parse_source(info.source_id)
    log_analysis(
        analysis_id="analysis_old",
        source_id=info.source_id,
        parse_job_id=r1.parse_job_id,
        flows_sha256=r1.flows_sha256,
        status="ok",
        n_findings=1,
    )
    r2 = parse_source(info.source_id)
    # same content → same hash; matching pin stays ok
    assert r2.flows_sha256 == r1.flows_sha256
    log_analysis(
        analysis_id="analysis_diff",
        source_id=info.source_id,
        parse_job_id="parse_x",
        flows_sha256="deadbeef",
        status="ok",
        n_findings=0,
    )
    # re-parse triggers stale for deadbeef pin; matching pin remains ok
    parse_source(info.source_id)
    assert get_analysis("analysis_diff")["status"] == "stale"
    assert get_analysis("analysis_old")["status"] == "ok"
    assert r2.n_flows >= 1
    assert r2.n_unparsed >= 1
    assert r2.unparsed_rate > 0
    assert r2.unparsed_samples


def test_raw_immutable_across_parse():
    """store_upload copies; parse must not rewrite raw or the project sample."""
    src = SAMPLES / "zeek_conn_portscan.log"
    sample_before = src.read_bytes()
    sample_mtime = src.stat().st_mtime_ns
    info = store_upload(src)
    raw_before = Path(info.raw_path).read_bytes()
    assert raw_before == sample_before
    parse_source(info.source_id)
    assert Path(info.raw_path).read_bytes() == raw_before
    assert src.read_bytes() == sample_before
    assert src.stat().st_mtime_ns == sample_mtime


def test_samples_exist_and_parse_counts():
    present = {p.name for p in SAMPLES.iterdir() if p.is_file()}
    for name in EXPECTED_SAMPLES:
        assert name in present, f"missing sample {name}"

    # Each sample must parse with expected count shape (no detector asserts)
    expectations = {
        "zeek_conn_portscan.log": {"min_flows": 30, "max_unparsed": 0},
        "zeek_conn_hostscan.log": {"min_flows": 40, "max_unparsed": 0},
        "zeek_conn_volume_spike.log": {"min_flows": 50, "max_unparsed": 0},
        "zeek_conn_rare_dst.log": {"min_flows": 100, "max_unparsed": 0},
        "zeek_conn_long_lived.log": {"min_flows": 20, "max_unparsed": 0},
        "zeek_conn_mixed.json": {"min_flows": 1, "max_unparsed": 0},
        "zeek_conn_unparsed_noise.log": {"min_flows": 1, "min_unparsed": 1},
    }
    for name, exp in expectations.items():
        info = store_upload(SAMPLES / name)
        report = parse_source(info.source_id)
        assert report.n_flows >= exp["min_flows"], f"{name} n_flows={report.n_flows}"
        if "max_unparsed" in exp:
            assert report.n_unparsed <= exp["max_unparsed"], name
        if "min_unparsed" in exp:
            assert report.n_unparsed >= exp["min_unparsed"], name
        assert report.flows_sha256
        assert 0.0 <= report.unparsed_rate <= 1.0


def test_volume_spike_has_enough_10m_buckets():
    """Structural readiness for default volume_spike (bucket_minutes=10).

    Requires ≥8 observed buckets, non-zero baseline leave-one-out σ (varied
    baseline totals), and a spike window ≫ baseline mean. No detector_id asserts.
    """
    import numpy as np
    import pandas as pd

    info = store_upload(SAMPLES / "zeek_conn_volume_spike.log")
    report = parse_source(info.source_id)
    assert report.n_flows >= 50
    df = load_flows(info.source_id, columns=["timestamp", "bytes_total"])
    ts = pd.to_datetime(df["timestamp"], utc=True)
    bucket = ts.dt.floor("10min")
    totals = df.groupby(bucket, sort=True)["bytes_total"].sum().astype(float)
    n_buckets = len(totals)
    assert n_buckets >= 8, f"observed_10m_buckets={n_buckets}"

    # Spike = last (highest) bucket; baseline = the rest with lower totals
    # Use rank: largest bucket is the spike; remainder is baseline.
    order = totals.sort_values()
    spike_total = float(order.iloc[-1])
    baseline = order.iloc[:-1].to_numpy(dtype=float)
    base_std = float(np.std(baseline, ddof=1)) if len(baseline) > 1 else 0.0
    assert base_std > 0.0, "baseline 10m bucket totals must vary (LOO sigma > 0)"
    assert len(np.unique(baseline)) >= 2
    mean_base = float(baseline.mean())
    assert mean_base > 0
    assert spike_total >= 20.0 * mean_base, (
        f"spike/mean_base={spike_total / mean_base:.2f} expected ≥20"
    )
    # LOO z on spike vs baseline would be scorable under design skip rule
    assert base_std >= 1e-9
    z = (spike_total - mean_base) / base_std
    assert z >= 3.0, f"structural LOO z={z:.2f}"


def test_load_sample_parses_by_default():
    result = load_sample("zeek_conn_portscan.log")
    assert isinstance(result, tuple)
    info, report = result
    assert info.source_id
    assert report.n_flows >= 30
    assert Path(report.flows_path).is_file()

    # parse=False returns SourceInfo only
    info_only = load_sample("zeek_conn_mixed.json", parse=False)
    assert not isinstance(info_only, tuple)
    assert info_only.format in ("zeek_conn_json", "zeek_conn_tsv")

    # alias bare stem / conn_* name
    info2, report2 = load_sample("conn_hostscan")
    assert report2.n_flows >= 40


def test_get_source_info_roundtrip():
    info = store_upload(SAMPLES / "zeek_conn_mixed.json", tz_name="UTC")
    back = get_source_info(info.source_id)
    assert back.source_id == info.source_id
    assert back.original_name == info.original_name
    assert back.format == info.format


def test_list_sample_logs_includes_committed():
    # list_sample_logs falls back to PROJECT_ROOT/data/samples when SAMPLES_DIR empty
    found = {p.name for p in list_sample_logs()}
    for name in EXPECTED_SAMPLES:
        assert name in found


def test_detect_columns_omit_raw():
    assert "raw" not in DETECT_COLUMNS
    assert "flow_id" in DETECT_COLUMNS
    assert "bytes_total" in DETECT_COLUMNS


def test_store_upload_rejects_too_large(tmp_path, monkeypatch):
    monkeypatch.setattr("net_flow_analyzer.services.ingest_service.MAX_UPLOAD_MB", 1.0)
    big = tmp_path / "big.log"
    big.write_bytes(b"x" * int(2 * 1024 * 1024))
    with pytest.raises(ValueError, match="max upload"):
        store_upload(big)
