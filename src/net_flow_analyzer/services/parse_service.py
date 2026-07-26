"""Parse sources into flows.parquet + ParseReport."""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from net_flow_analyzer.config import FLOWS_DIR, PROJECT_ROOT, RAW_DIR, SAMPLES_DIR, ensure_runtime_dirs
from net_flow_analyzer.core.codecs import flows_to_frame
from net_flow_analyzer.core.ids import make_parse_job_id
from net_flow_analyzer.core.models import ParseReport, SourceInfo, utc_now_iso
from net_flow_analyzer.meta.db import log_parse_job, mark_analyses_stale
from net_flow_analyzer.parsers import parse_file
from net_flow_analyzer.services.ingest_service import store_upload

# Default column projection for detect/explore (exclude raw / heavy fields)
DETECT_COLUMNS: list[str] = [
    "flow_id",
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "proto",
    "service",
    "duration",
    "bytes_total",
    "bytes_orig",
    "bytes_resp",
    "pkts_total",
    "conn_state",
    "direction",
    "is_private_src",
    "is_private_dst",
    "line_no",
    "tags_json",
]


def _flows_dir(source_id: str) -> Path:
    return FLOWS_DIR / source_id


def _find_latest_source_json(source_id: str) -> Path | None:
    base = RAW_DIR / source_id
    if not base.is_dir():
        return None
    candidates = sorted(base.glob("*/source.json"), reverse=True)
    return candidates[0] if candidates else None


def get_source_info(source_id: str) -> SourceInfo:
    """Load SourceInfo from the latest ingest's source.json."""
    path = _find_latest_source_json(source_id)
    if path is None:
        raise FileNotFoundError(f"No source.json for source_id={source_id}")
    data = json.loads(path.read_text(encoding="utf-8"))
    return SourceInfo.from_dict(data)


def load_parse_report(source_id: str) -> ParseReport | None:
    path = _flows_dir(source_id) / "parse_report.json"
    if not path.is_file():
        return None
    return ParseReport.from_dict(json.loads(path.read_text(encoding="utf-8")))


def load_flows(
    source_id: str,
    *,
    columns: list[str] | None = None,
) -> "pd.DataFrame":  # noqa: F821 — annotated for callers; import locally
    """Load flows parquet.

    ``columns=None`` means ``DETECT_COLUMNS`` (no ``raw`` / history / zeek_uid).
    Pass an explicit column list (or full schema names) for drill-down including
    ``raw``.
    """
    import pandas as pd

    path = _flows_dir(source_id) / "flows.parquet"
    if not path.is_file():
        raise FileNotFoundError(f"No flows.parquet for source_id={source_id}")
    cols = columns if columns is not None else DETECT_COLUMNS
    # Only request columns that exist
    import pyarrow.parquet as pq

    schema_names = set(pq.read_schema(path).names)
    use_cols = [c for c in cols if c in schema_names]
    if not use_cols:
        return pd.read_parquet(path)
    return pd.read_parquet(path, columns=use_cols)


def parse_source(
    source_id: str,
    *,
    parser_id: str | None = None,
    column_map: dict[str, str] | None = None,  # reserved for CSV (PR5)
    tz_name: str | None = None,
) -> ParseReport:
    """Parse raw log for ``source_id`` into flows artifacts + SQLite parse_jobs row.

    Overwrites latest flows under ``data/flows/{source_id}/`` and marks prior
    analyses stale when the flows hash changes.
    """
    ensure_runtime_dirs()
    info = get_source_info(source_id)
    raw_path = Path(info.raw_path)
    if not raw_path.is_file():
        raise FileNotFoundError(f"Raw log missing: {raw_path}")

    tz = tz_name if tz_name is not None else (info.tz_name or "UTC")
    # Prefer explicit column_map; fall back to SourceInfo map from ingest (CSV).
    resolved_map = column_map if column_map is not None else info.column_map

    t0 = time.perf_counter()
    batch = parse_file(
        raw_path,
        source_id=source_id,
        parser_id=parser_id,
        tz_name=tz,
        column_map=resolved_map,
    )
    duration_ms = int((time.perf_counter() - t0) * 1000)

    out_dir = _flows_dir(source_id)
    out_dir.mkdir(parents=True, exist_ok=True)

    flows_path = out_dir / "flows.parquet"
    unparsed_path = out_dir / "unparsed.jsonl"
    report_path = out_dir / "parse_report.json"
    meta_path = out_dir / "flows_meta.json"

    df = flows_to_frame(batch.flows)
    df.to_parquet(flows_path, index=False)

    # SHA-256 of parquet bytes after flush
    flows_sha256 = hashlib.sha256(flows_path.read_bytes()).hexdigest()

    with unparsed_path.open("w", encoding="utf-8") as fh:
        for u in batch.unparsed:
            fh.write(
                json.dumps(
                    {"line_no": u.line_no, "raw": u.raw, "reason": u.reason},
                    ensure_ascii=False,
                )
                + "\n"
            )

    n_lines = batch.n_lines
    n_flows = len(batch.flows)
    n_unparsed = len(batch.unparsed)
    unparsed_rate = n_unparsed / max(n_lines, 1)

    warnings = list(batch.warnings)
    if unparsed_rate > 0.2 and n_lines >= 10:
        warnings.append(f"high_unparsed_rate:{unparsed_rate:.2%}")
    if n_flows == 0:
        warnings.append("zero_flows")

    resolved_parser = parser_id or batch.parser_id or ""
    if not resolved_parser and batch.flows:
        resolved_parser = batch.flows[0].parser_id
    if not resolved_parser:
        from net_flow_analyzer.parsers.zeek_conn import detect_zeek_format

        fmt = detect_zeek_format(
            raw_path.read_text(encoding="utf-8", errors="replace").splitlines()
        )
        if fmt == "zeek_conn_json":
            resolved_parser = "zeek_conn_json_v1"
        elif fmt == "zeek_conn_tsv":
            resolved_parser = "zeek_conn_tsv_v1"
        else:
            resolved_parser = "unknown"

    parse_job_id = make_parse_job_id()
    samples = [
        {"line_no": u.line_no, "raw": u.raw[:500], "reason": u.reason}
        for u in batch.unparsed[:20]
    ]

    report = ParseReport(
        source_id=source_id,
        parse_job_id=parse_job_id,
        parser_id=resolved_parser,
        n_lines=n_lines,
        n_flows=n_flows,
        n_unparsed=n_unparsed,
        unparsed_rate=unparsed_rate,
        duration_ms=duration_ms,
        flows_path=str(flows_path.resolve()),
        unparsed_path=str(unparsed_path.resolve()),
        flows_sha256=flows_sha256,
        warnings=warnings,
        unparsed_samples=samples,
        created_at=utc_now_iso(),
    )

    report_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    meta_path.write_text(
        json.dumps(
            {
                "parse_job_id": parse_job_id,
                "flows_sha256": flows_sha256,
                "n_flows": n_flows,
                "n_unparsed": n_unparsed,
                "parser_id": resolved_parser,
                "created_at": report.created_at,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    log_parse_job(
        parse_job_id=parse_job_id,
        source_id=source_id,
        parser_id=resolved_parser,
        n_lines=n_lines,
        n_flows=n_flows,
        n_unparsed=n_unparsed,
        flows_path=str(flows_path.resolve()),
        flows_sha256=flows_sha256,
        report=report.to_dict(),
        created_at=report.created_at,
    )
    mark_analyses_stale(source_id, current_flows_sha256=flows_sha256)

    return report


def _resolve_sample_path(sample_name: str) -> Path:
    """Resolve a sample by basename (with or without extension) under samples dirs."""
    name = sample_name.strip()
    if not name:
        raise FileNotFoundError("sample_name is empty")

    search_dirs: list[Path] = []
    if SAMPLES_DIR.is_dir():
        search_dirs.append(SAMPLES_DIR)
    project_samples = PROJECT_ROOT / "data" / "samples"
    if project_samples.is_dir() and project_samples.resolve() not in {
        d.resolve() for d in search_dirs
    }:
        search_dirs.append(project_samples)

    candidates: list[Path] = []
    for d in search_dirs:
        direct = d / name
        if direct.is_file():
            candidates.append(direct)
            continue
        # bare stem → try common extensions
        stem = Path(name).name
        for ext in (".log", ".json", ".jsonl", ".csv"):
            p = d / f"{stem}{ext}" if not stem.endswith(ext) else d / stem
            # also try zeek_conn_ prefix aliases
            for trial in (p, d / f"zeek_{stem}{ext}" if not stem.startswith("zeek_") else p):
                if trial.is_file():
                    candidates.append(trial)
        # conn_portscan → zeek_conn_portscan.log; rare_dest → rare_dst
        if stem.startswith("conn_") and not stem.startswith("zeek_"):
            variants = [stem, stem.replace("rare_dest", "rare_dst")]
            for base in variants:
                for ext in (".log", ".json", ".jsonl"):
                    alt = d / f"zeek_{base}{ext}"
                    if alt.is_file():
                        candidates.append(alt)

    if not candidates:
        # Final pass: substring match on stems
        for d in search_dirs:
            for p in d.iterdir():
                if not p.is_file():
                    continue
                if p.stem == Path(name).stem or p.name == name:
                    candidates.append(p)

    if not candidates:
        raise FileNotFoundError(f"Sample not found: {sample_name}")
    # de-dupe, prefer first search dir order
    seen: set[Path] = set()
    ordered: list[Path] = []
    for c in candidates:
        r = c.resolve()
        if r not in seen:
            seen.add(r)
            ordered.append(c)
    return ordered[0]


def load_sample(
    sample_name: str,
    *,
    parse: bool = True,
) -> SourceInfo | tuple[SourceInfo, ParseReport]:
    """Copy sample → ingest; parse by default (K21 first-visit CTA).

    parse=True (default): return ``(SourceInfo, ParseReport)`` after parse_source.
    parse=False: return ``SourceInfo`` only (tests/debug).
    """
    ensure_runtime_dirs()
    path = _resolve_sample_path(sample_name)
    info = store_upload(path, original_name=path.name)
    if not parse:
        return info
    report = parse_source(info.source_id)
    return info, report
