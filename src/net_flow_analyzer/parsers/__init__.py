"""Flow log parsers (Zeek conn.log + generic CSV mapped)."""

from __future__ import annotations

from pathlib import Path
from typing import Mapping

from net_flow_analyzer.parsers.base import (
    FlowParseBatch,
    FlowParser,
    ParseResult,
    UnparsedRecord,
    cap_line,
)
from net_flow_analyzer.parsers.csv_mapped import (
    DEFAULT_ALIASES,
    PARSER_ID as CSV_MAPPED_PARSER_ID,
    CsvMappedParser,
    build_default_column_map,
    looks_like_csv_mapped,
    parse_csv_mapped,
    parse_csv_mapped_text,
    resolve_column_map,
    sniff_delimiter,
)
from net_flow_analyzer.parsers.zeek_conn import (
    ZeekConnJsonParser,
    ZeekConnTsvParser,
    detect_zeek_format,
    flatten_zeek_row,
    parse_zeek_conn,
    parse_zeek_conn_text,
)

__all__ = [
    "CSV_MAPPED_PARSER_ID",
    "DEFAULT_ALIASES",
    "CsvMappedParser",
    "FlowParseBatch",
    "FlowParser",
    "ParseResult",
    "UnparsedRecord",
    "ZeekConnJsonParser",
    "ZeekConnTsvParser",
    "build_default_column_map",
    "cap_line",
    "detect_format",
    "detect_zeek_format",
    "flatten_zeek_row",
    "looks_like_csv_mapped",
    "parse_csv_mapped",
    "parse_csv_mapped_text",
    "parse_file",
    "parse_zeek_conn",
    "parse_zeek_conn_text",
    "resolve_column_map",
    "sniff_delimiter",
]


def detect_format(
    lines: list[str] | tuple[str, ...],
    *,
    sample: int = 50,
    column_map: Mapping[str, str] | None = None,
) -> str | None:
    """Auto-detect parser family from sample lines (Zeek first, then CSV mapped).

    Order matches design.md: Zeek TSV/JSON before CSV so ``#fields`` and conn
    JSON never fall through to the CSV header heuristic.
    """
    zeek = detect_zeek_format(lines, sample=sample)
    if zeek is not None:
        return zeek
    if looks_like_csv_mapped(lines, column_map=column_map, sample=sample):
        return "csv_mapped"
    return None


def parse_file(
    path: Path | str,
    *,
    source_id: str,
    parser_id: str | None = None,
    tz_name: str = "UTC",
    column_map: Mapping[str, str] | None = None,
) -> FlowParseBatch:
    """Parse a flow log file (Zeek conn.log or CSV mapped).

    When ``parser_id`` is omitted, detect format (Zeek preferred over CSV).
    Unknown formats still attempt Zeek TSV so existing callers keep working.
    """
    p = Path(path)
    pid = (parser_id or "").strip()

    if pid in (CSV_MAPPED_PARSER_ID, "csv_mapped", "csv"):
        return parse_csv_mapped(
            p,
            source_id=source_id,
            column_map=column_map,
            tz_name=tz_name,
        )

    if pid in (
        "zeek_conn_tsv_v1",
        "zeek_conn_json_v1",
        "zeek_conn_tsv",
        "zeek_conn_json",
        "zeek",
    ):
        return parse_zeek_conn(
            p,
            source_id=source_id,
            parser_id=parser_id,
            tz_name=tz_name,
        )

    # Auto-detect when no / unknown override
    raw = p.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    fmt = detect_format(lines, column_map=column_map)

    if fmt == "csv_mapped":
        return parse_csv_mapped_text(
            text,
            source_id=source_id,
            column_map=column_map,
            tz_name=tz_name,
        )

    return parse_zeek_conn_text(
        text,
        source_id=source_id,
        parser_id=parser_id,
        tz_name=tz_name,
    )
