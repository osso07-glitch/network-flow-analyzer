"""Ingest: immutable raw copy + SourceInfo + size guidance."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from net_flow_analyzer.config import (
    COMFORT_FLOWS,
    LARGE_FILE_MB,
    MAX_UPLOAD_MB,
    RAW_DIR,
    VERY_LARGE_FILE_MB,
    ensure_runtime_dirs,
)
from net_flow_analyzer.core.ids import make_ingest_id, make_source_id
from net_flow_analyzer.core.models import SourceInfo, utc_now_iso
from net_flow_analyzer.meta.db import log_source

# Typical Zeek conn TSV line length for flow-count estimate (~500k flows ≈ 100 MB)
_BYTES_PER_FLOW_LINE = 200


def assess_source_size(path: str | Path | None = None, *, n_bytes: int | None = None) -> dict:
    """Return size tier guidance for Import UI.

    Levels: ``ok`` | ``large`` | ``very_large`` | ``too_large``.

    Tiers use ``NET_FLOW_LARGE_FILE_MB`` / ``NET_FLOW_VERY_LARGE_FILE_MB`` /
    ``NET_FLOW_MAX_UPLOAD_MB`` and ``NET_FLOW_COMFORT_FLOWS``.
    """
    if n_bytes is None:
        if path is None:
            return {
                "mb": 0.0,
                "n_bytes": 0,
                "est_flows": 0,
                "level": "ok",
                "require_confirm": False,
                "message": "",
            }
        p = Path(path)
        if not p.is_file():
            return {
                "mb": 0.0,
                "n_bytes": 0,
                "est_flows": 0,
                "level": "ok",
                "require_confirm": False,
                "message": "",
            }
        n_bytes = p.stat().st_size

    mb = n_bytes / (1024 * 1024)
    est_flows = max(0, int(n_bytes / _BYTES_PER_FLOW_LINE))

    if mb > MAX_UPLOAD_MB:
        level = "too_large"
        require_confirm = True
        message = (
            f"File is ~{mb:.0f} MB, above max upload ({MAX_UPLOAD_MB:.0f} MB). "
            "Trim the log or raise NET_FLOW_MAX_UPLOAD_MB."
        )
    elif mb >= VERY_LARGE_FILE_MB or est_flows > max(COMFORT_FLOWS * 2, 1_000_000):
        level = "very_large"
        require_confirm = True
        message = (
            f"File is ~{mb:.0f} MB (~{est_flows:,} est. flows). "
            "UI may be slow; prefer CLI detect or sample head. Confirm to continue."
        )
    elif mb >= LARGE_FILE_MB or est_flows >= COMFORT_FLOWS:
        level = "large"
        require_confirm = False
        message = (
            f"File is ~{mb:.0f} MB (~{est_flows:,} est. flows). "
            "Expect longer parse/detect; Explore will sample previews."
        )
    else:
        level = "ok"
        require_confirm = False
        message = f"File size ~{mb:.1f} MB (~{est_flows:,} est. flows)."

    return {
        "mb": mb,
        "n_bytes": n_bytes,
        "est_flows": est_flows,
        "level": level,
        "require_confirm": require_confirm,
        "message": message,
    }


def _detect_format_from_path(path: Path) -> str:
    """Best-effort format id for SourceInfo (zeek_conn_tsv | zeek_conn_json | csv | unknown)."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "unknown"

    # Prefer Zeek detector from PR3 parsers
    try:
        from net_flow_analyzer.parsers.zeek_conn import detect_zeek_format

        fmt = detect_zeek_format(text.splitlines())
        if fmt:
            return fmt
    except Exception:  # noqa: BLE001 — format is advisory at ingest
        pass

    suffix = path.suffix.lower()
    if suffix == ".csv":
        return "csv"
    if suffix in (".json", ".jsonl"):
        return "zeek_conn_json"
    return "unknown"


def store_upload(
    path: Path | str,
    original_name: str | None = None,
    *,
    format: str | None = None,
    column_map: dict[str, str] | None = None,
    tz_name: str = "UTC",
    source_id: str | None = None,
) -> SourceInfo:
    """Copy log into immutable raw storage and register the source.

    Raises ``ValueError`` if the file exceeds ``MAX_UPLOAD_MB``.
    """
    ensure_runtime_dirs()
    source_path = Path(path)
    if not source_path.is_file():
        raise FileNotFoundError(f"Upload not found: {source_path}")

    original_name = original_name or source_path.name
    n_bytes = source_path.stat().st_size
    size = assess_source_size(n_bytes=n_bytes)
    if size["level"] == "too_large":
        raise ValueError(size["message"])

    sid = source_id or make_source_id(original_name)
    ingest_id = make_ingest_id()
    raw_dir = RAW_DIR / sid / ingest_id
    raw_dir.mkdir(parents=True, exist_ok=True)

    # Keep a stable on-disk name for the immutable copy
    suffix = source_path.suffix if source_path.suffix else ".log"
    raw_file = raw_dir / f"original{suffix}"
    shutil.copy2(source_path, raw_file)

    resolved_format = format or _detect_format_from_path(raw_file)

    info = SourceInfo(
        source_id=sid,
        ingest_id=ingest_id,
        original_name=original_name,
        format=resolved_format,
        raw_path=str(raw_file.resolve()),
        n_bytes=n_bytes,
        created_at=utc_now_iso(),
        column_map=column_map,
        tz_name=tz_name or "UTC",
    )

    meta_path = raw_dir / "source.json"
    meta_path.write_text(json.dumps(info.to_dict(), indent=2), encoding="utf-8")

    log_source(
        source_id=info.source_id,
        original_name=info.original_name,
        raw_path=info.raw_path,
        format=info.format,
        n_bytes=info.n_bytes,
        created_at=info.created_at,
    )
    return info


def list_sample_logs() -> list[Path]:
    """Return sample log/JSON paths under data/samples (if present)."""
    from net_flow_analyzer.config import PROJECT_ROOT, SAMPLES_DIR

    patterns = ("*.log", "*.json", "*.jsonl")
    candidates: list[Path] = []
    if SAMPLES_DIR.is_dir():
        for pat in patterns:
            candidates.extend(SAMPLES_DIR.glob(pat))
    # Also check project samples even if NET_FLOW_DATA_DIR is overridden
    project_samples = PROJECT_ROOT / "data" / "samples"
    if project_samples.is_dir() and project_samples.resolve() != SAMPLES_DIR.resolve():
        for pat in patterns:
            candidates.extend(project_samples.glob(pat))
    # de-dupe by name, prefer first
    by_name: dict[str, Path] = {}
    for p in candidates:
        by_name.setdefault(p.name, p)
    return sorted(by_name.values(), key=lambda p: p.name)
