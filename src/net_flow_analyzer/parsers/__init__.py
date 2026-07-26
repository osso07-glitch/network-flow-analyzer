"""Flow log parsers (Zeek conn.log; CSV deferred)."""

from __future__ import annotations

from pathlib import Path

from net_flow_analyzer.parsers.base import (
    FlowParseBatch,
    FlowParser,
    ParseResult,
    UnparsedRecord,
    cap_line,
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
    "FlowParseBatch",
    "FlowParser",
    "ParseResult",
    "UnparsedRecord",
    "ZeekConnJsonParser",
    "ZeekConnTsvParser",
    "cap_line",
    "detect_zeek_format",
    "flatten_zeek_row",
    "parse_file",
    "parse_zeek_conn",
    "parse_zeek_conn_text",
]


def parse_file(
    path: Path | str,
    *,
    source_id: str,
    parser_id: str | None = None,
    tz_name: str = "UTC",
) -> FlowParseBatch:
    """Parse a Zeek conn.log file (TSV or JSON/JSONL). CSV not supported in this module."""
    return parse_zeek_conn(
        Path(path),
        source_id=source_id,
        parser_id=parser_id,
        tz_name=tz_name,
    )
