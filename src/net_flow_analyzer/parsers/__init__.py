"""Flow log parsers (Zeek conn.log; CSV deferred)."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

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
    parse_zeek_conn,
)

__all__ = [
    "FlowParseBatch",
    "FlowParser",
    "ParseResult",
    "UnparsedRecord",
    "ZeekConnJsonParser",
    "ZeekConnTsvParser",
    "cap_line",
    "parse_zeek_conn",
    "parse_file",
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
