"""SQLite meta layer tests."""

from pathlib import Path

from net_flow_analyzer.meta.db import (
    get_analysis,
    get_source,
    init_db,
    list_analyses,
    list_parse_jobs,
    list_sources,
    log_analysis,
    log_parse_job,
    log_source,
    mark_analyses_stale,
)


def test_source_parse_analysis_lifecycle(tmp_path: Path):
    db = tmp_path / "app.db"
    init_db(db)

    log_source(
        source_id="conn_ab12cd34",
        original_name="conn.log",
        raw_path="data/raw/conn_ab12cd34/x/original.log",
        format="zeek_conn_tsv",
        n_bytes=1000,
        db_path=db,
    )
    assert get_source("conn_ab12cd34", db_path=db)["original_name"] == "conn.log"
    assert len(list_sources(db_path=db)) == 1

    log_parse_job(
        parse_job_id="parse_1",
        source_id="conn_ab12cd34",
        parser_id="zeek_conn_tsv_v1",
        n_lines=10,
        n_flows=9,
        n_unparsed=1,
        flows_path="data/flows/conn_ab12cd34/flows.parquet",
        flows_sha256="sha_old",
        report={"n_flows": 9},
        db_path=db,
    )
    jobs = list_parse_jobs(source_id="conn_ab12cd34", db_path=db)
    assert jobs[0]["flows_sha256"] == "sha_old"
    assert jobs[0]["n_flows"] == 9
    assert jobs[0]["report"]["n_flows"] == 9

    log_analysis(
        analysis_id="analysis_1",
        source_id="conn_ab12cd34",
        parse_job_id="parse_1",
        flows_sha256="sha_old",
        status="ok",
        n_findings=3,
        config={"only_outbound": False},
        summary={"n_findings": 3},
        findings_path="data/findings/analysis_1",
        db_path=db,
    )
    a = get_analysis("analysis_1", db_path=db)
    assert a is not None
    assert a["status"] == "ok"
    assert a["flows_sha256"] == "sha_old"
    assert a["config"]["only_outbound"] is False
    assert a["summary"]["n_findings"] == 3


def test_mark_analyses_stale(tmp_path: Path):
    db = tmp_path / "app.db"
    init_db(db)
    log_source(
        source_id="s1",
        original_name="a.log",
        raw_path="/tmp/a.log",
        db_path=db,
    )
    log_analysis(
        analysis_id="a_old",
        source_id="s1",
        parse_job_id="p1",
        flows_sha256="sha_old",
        status="ok",
        n_findings=1,
        db_path=db,
    )
    log_analysis(
        analysis_id="a_match",
        source_id="s1",
        parse_job_id="p2",
        flows_sha256="sha_new",
        status="ok",
        n_findings=0,
        db_path=db,
    )
    log_analysis(
        analysis_id="a_error",
        source_id="s1",
        flows_sha256="sha_old",
        status="error",
        n_findings=0,
        db_path=db,
    )
    log_analysis(
        analysis_id="a_null_pin",
        source_id="s1",
        flows_sha256=None,
        status="ok",
        n_findings=0,
        db_path=db,
    )

    n = mark_analyses_stale("s1", current_flows_sha256="sha_new", db_path=db)
    assert n == 2  # a_old + a_null_pin (NULL-safe)
    assert get_analysis("a_old", db_path=db)["status"] == "stale"
    assert get_analysis("a_match", db_path=db)["status"] == "ok"
    assert get_analysis("a_error", db_path=db)["status"] == "error"
    assert get_analysis("a_null_pin", db_path=db)["status"] == "stale"

    n2 = mark_analyses_stale("s1", db_path=db)
    assert n2 == 1  # a_match still ok/warn
    assert get_analysis("a_match", db_path=db)["status"] == "stale"
    assert list_analyses(source_id="s1", status="stale", db_path=db)
