"""SQLite persistence for sources, parse jobs, and analyses."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from net_flow_analyzer.config import DB_PATH

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (
    source_id     TEXT PRIMARY KEY,
    original_name TEXT NOT NULL,
    format        TEXT,
    raw_path      TEXT NOT NULL,
    n_bytes       INTEGER,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS parse_jobs (
    parse_job_id  TEXT PRIMARY KEY,
    source_id     TEXT NOT NULL,
    parser_id     TEXT,
    n_lines       INTEGER,
    n_flows       INTEGER,
    n_unparsed    INTEGER,
    flows_path    TEXT,
    flows_sha256  TEXT,
    report_json   TEXT,
    created_at    TEXT NOT NULL,
    FOREIGN KEY (source_id) REFERENCES sources(source_id)
);

CREATE TABLE IF NOT EXISTS analyses (
    analysis_id   TEXT PRIMARY KEY,
    source_id     TEXT NOT NULL,
    parse_job_id  TEXT,
    flows_sha256  TEXT,
    status        TEXT,
    n_findings    INTEGER,
    config_json   TEXT,
    summary_json  TEXT,
    findings_path TEXT,
    created_at    TEXT NOT NULL,
    FOREIGN KEY (source_id) REFERENCES sources(source_id)
);

CREATE INDEX IF NOT EXISTS idx_analyses_source ON analyses(source_id);
CREATE INDEX IF NOT EXISTS idx_parse_source ON parse_jobs(source_id);
CREATE INDEX IF NOT EXISTS idx_analyses_created ON analyses(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_parse_created ON parse_jobs(created_at DESC);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _dumps(obj: Any) -> str:
    return json.dumps(obj if obj is not None else {}, default=str)


def _loads(raw: str | None, default: Any = None) -> Any:
    if not raw:
        return {} if default is None else default
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return {} if default is None else default


@contextmanager
def connect(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    # Do not call ensure_runtime_dirs() here — it may call init_db() → connect().
    path = db_path or DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        conn.executescript(_SCHEMA)
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db(db_path: Path | None = None) -> None:
    with connect(db_path):
        pass


def log_source(
    *,
    source_id: str,
    original_name: str,
    raw_path: str,
    format: str = "zeek_conn_tsv",
    n_bytes: int | None = None,
    created_at: str | None = None,
    db_path: Path | None = None,
) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO sources
            (source_id, original_name, format, raw_path, n_bytes, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                source_id,
                original_name,
                format,
                raw_path,
                n_bytes,
                created_at or _utc_now(),
            ),
        )


def get_source(source_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    with connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT source_id, original_name, format, raw_path, n_bytes, created_at
            FROM sources WHERE source_id = ?
            """,
            (source_id,),
        ).fetchone()
    return dict(row) if row else None


def list_sources(*, limit: int = 100, db_path: Path | None = None) -> list[dict[str, Any]]:
    with connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT source_id, original_name, format, raw_path, n_bytes, created_at
            FROM sources
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def log_parse_job(
    *,
    parse_job_id: str,
    source_id: str,
    parser_id: str | None = None,
    n_lines: int | None = None,
    n_flows: int | None = None,
    n_unparsed: int | None = None,
    flows_path: str | None = None,
    flows_sha256: str | None = None,
    report: dict[str, Any] | None = None,
    created_at: str | None = None,
    db_path: Path | None = None,
) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO parse_jobs
            (parse_job_id, source_id, parser_id, n_lines, n_flows, n_unparsed,
             flows_path, flows_sha256, report_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                parse_job_id,
                source_id,
                parser_id,
                n_lines,
                n_flows,
                n_unparsed,
                flows_path,
                flows_sha256,
                _dumps(report or {}),
                created_at or _utc_now(),
            ),
        )


def list_parse_jobs(
    *,
    source_id: str | None = None,
    limit: int = 100,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if source_id:
        clauses.append("source_id = ?")
        params.append(source_id)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with connect(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT parse_job_id, source_id, parser_id, n_lines, n_flows, n_unparsed,
                   flows_path, flows_sha256, report_json, created_at
            FROM parse_jobs
            {where}
            ORDER BY created_at DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        d["report"] = _loads(d.pop("report_json", None))
        out.append(d)
    return out


def log_analysis(
    *,
    analysis_id: str,
    source_id: str,
    parse_job_id: str | None = None,
    flows_sha256: str | None = None,
    status: str = "ok",
    n_findings: int | None = None,
    config: dict[str, Any] | None = None,
    summary: dict[str, Any] | None = None,
    findings_path: str | None = None,
    created_at: str | None = None,
    db_path: Path | None = None,
) -> None:
    with connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO analyses
            (analysis_id, source_id, parse_job_id, flows_sha256, status, n_findings,
             config_json, summary_json, findings_path, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                analysis_id,
                source_id,
                parse_job_id,
                flows_sha256,
                status,
                n_findings,
                _dumps(config or {}),
                _dumps(summary or {}),
                findings_path,
                created_at or _utc_now(),
            ),
        )


def get_analysis(analysis_id: str, db_path: Path | None = None) -> dict[str, Any] | None:
    with connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT analysis_id, source_id, parse_job_id, flows_sha256, status, n_findings,
                   config_json, summary_json, findings_path, created_at
            FROM analyses WHERE analysis_id = ?
            """,
            (analysis_id,),
        ).fetchone()
    if not row:
        return None
    d = dict(row)
    d["config"] = _loads(d.pop("config_json", None))
    d["summary"] = _loads(d.pop("summary_json", None))
    return d


def list_analyses(
    *,
    source_id: str | None = None,
    status: str | None = None,
    limit: int = 100,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    clauses: list[str] = []
    params: list[Any] = []
    if source_id:
        clauses.append("source_id = ?")
        params.append(source_id)
    if status:
        clauses.append("status = ?")
        params.append(status)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit)
    with connect(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT analysis_id, source_id, parse_job_id, flows_sha256, status, n_findings,
                   config_json, summary_json, findings_path, created_at
            FROM analyses
            {where}
            ORDER BY created_at DESC
            LIMIT ?
            """,
            params,
        ).fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        d["config"] = _loads(d.pop("config_json", None))
        d["summary"] = _loads(d.pop("summary_json", None))
        out.append(d)
    return out


def mark_analyses_stale(
    source_id: str,
    *,
    current_flows_sha256: str | None = None,
    db_path: Path | None = None,
) -> int:
    """Mark prior ok/warn analyses for a source as stale after re-parse.

    If ``current_flows_sha256`` is set, only rows whose pin differs are marked.
    Returns number of rows updated.
    """
    with connect(db_path) as conn:
        if current_flows_sha256 is None:
            cur = conn.execute(
                """
                UPDATE analyses
                SET status = 'stale'
                WHERE source_id = ?
                  AND status IN ('ok', 'warn')
                """,
                (source_id,),
            )
        else:
            cur = conn.execute(
                """
                UPDATE analyses
                SET status = 'stale'
                WHERE source_id = ?
                  AND status IN ('ok', 'warn')
                  AND (flows_sha256 IS NULL OR flows_sha256 != ?)
                """,
                (source_id, current_flows_sha256),
            )
        return int(cur.rowcount or 0)
