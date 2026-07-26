"""Parser protocol, shared constants, and result types."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

from net_flow_analyzer.core.models import FlowRecord

# Design: cap line length 64 KiB (truncate + tag line_truncated)
MAX_LINE_BYTES = 64 * 1024


@dataclass(frozen=True)
class ParseResult:
    """Result of parsing a single row/line."""

    flow: FlowRecord | None
    error: str | None = None


@dataclass
class UnparsedRecord:
    line_no: int
    raw: str
    reason: str


@dataclass
class FlowParseBatch:
    flows: list[FlowRecord] = field(default_factory=list)
    unparsed: list[UnparsedRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    n_lines: int = 0
    parser_id: str = ""


class FlowParser(Protocol):
    parser_id: str

    def try_parse_row(
        self,
        row: dict[str, Any] | str,
        *,
        line_no: int,
        source_id: str,
    ) -> ParseResult: ...


def cap_line(line: str) -> tuple[str, bool]:
    """Truncate oversize lines; return (line, truncated)."""
    raw = line.encode("utf-8", errors="replace")
    if len(raw) <= MAX_LINE_BYTES:
        return line.rstrip("\n\r"), False
    truncated = raw[:MAX_LINE_BYTES].decode("utf-8", errors="replace")
    return truncated.rstrip("\n\r"), True
