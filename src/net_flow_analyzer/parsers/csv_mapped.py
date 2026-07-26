"""Generic CSV flow parser with default column-mapping aliases (`csv_mapped_v1`)."""

from __future__ import annotations

import csv
import io
import math
from dataclasses import replace
from pathlib import Path
from typing import Any, Iterable, Mapping

from net_flow_analyzer.normalize.flows import flow_from_mapped_fields
from net_flow_analyzer.normalize.timeutil import TimestampParseError, parse_timestamp
from net_flow_analyzer.parsers.base import (
    FlowParseBatch,
    ParseResult,
    UnparsedRecord,
    cap_line,
)

PARSER_ID = "csv_mapped_v1"

# Canonical field → accepted header names (match is case-insensitive).
# InBytes/OutBytes stay separate (nfdump-style): OutBytes=orig, InBytes=resp.
DEFAULT_ALIASES: dict[str, tuple[str, ...]] = {
    "timestamp": ("ts", "timestamp", "start", "StartTime", "date_first_seen"),
    "src_ip": ("src_ip", "src", "source", "sa", "id.orig_h", "SrcIP"),
    "dst_ip": ("dst_ip", "dst", "destination", "da", "id.resp_h", "DstIP"),
    "src_port": ("src_port", "sp", "id.orig_p", "SrcPort"),
    "dst_port": ("dst_port", "dp", "id.resp_p", "DstPort"),
    "proto": ("proto", "protocol", "pr"),
    "bytes_orig": ("bytes_orig", "orig_bytes", "OutBytes", "obytes", "obyte", "sa_bytes"),
    "bytes_resp": ("bytes_resp", "resp_bytes", "InBytes", "ibytes", "ibyte", "da_bytes"),
    "bytes_total": ("bytes", "bytes_total", "octets", "bytes_in_out"),
    "pkts_orig": ("pkts_orig", "orig_pkts", "OutPkts", "opkts"),
    "pkts_resp": ("pkts_resp", "resp_pkts", "InPkts", "ipkts"),
    "duration": ("duration", "dur", "Duration"),
    "conn_state": ("conn_state", "flags", "state"),
}

_REQUIRED = ("timestamp", "src_ip", "dst_ip")
_DETECT_KEYS = ("timestamp", "src_ip", "dst_ip")


def _is_unset(value: object) -> bool:
    if value is None:
        return True
    if isinstance(value, str) and value.strip() in ("", "-", "(empty)"):
        return True
    return False


def _finite_number(value: float) -> float | None:
    if math.isnan(value) or math.isinf(value):
        return None
    return value


def _optional_int(value: object) -> int | None:
    if _is_unset(value):
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        finite = _finite_number(value)
        return None if finite is None else int(finite)
    try:
        s = str(value).strip()
        if not s or s in ("-", "(empty)"):
            return None
        finite = _finite_number(float(s))
        return None if finite is None else int(finite)
    except (TypeError, ValueError, OverflowError):
        return None


def _normalize_headers(headers: Iterable[str]) -> list[str]:
    return [str(h).strip() for h in headers if str(h).strip() != ""]


def build_default_column_map(headers: Iterable[str]) -> dict[str, str]:
    """Auto-fill canonical → actual header using default aliases (case-insensitive)."""
    header_by_lower: dict[str, str] = {}
    for h in _normalize_headers(headers):
        header_by_lower.setdefault(h.lower(), h)

    result: dict[str, str] = {}
    for canonical, aliases in DEFAULT_ALIASES.items():
        for alias in aliases:
            actual = header_by_lower.get(alias.lower())
            if actual is not None:
                result[canonical] = actual
                break
    return result


def resolve_column_map(
    headers: Iterable[str],
    column_map: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Merge user ``column_map`` (canonical → header) over alias auto-fill."""
    headers_list = _normalize_headers(headers)
    merged = build_default_column_map(headers_list)
    if not column_map:
        return merged

    header_by_lower = {h.lower(): h for h in headers_list}
    for canonical, header in column_map.items():
        if header is None or str(header).strip() == "":
            merged.pop(str(canonical), None)
            continue
        key = str(canonical).strip()
        want = str(header).strip()
        actual = header_by_lower.get(want.lower(), want)
        merged[key] = actual
    return merged


def sniff_delimiter(sample: str, *, default: str = ",") -> str:
    """Detect ``,`` / ``;`` / ``\\t`` via csv.Sniffer; fall back to ``default``."""
    text = sample.strip("\n\r")
    if not text:
        return default
    try:
        dialect = csv.Sniffer().sniff(text, delimiters=",;\t")
        if dialect.delimiter in (",", ";", "\t"):
            return dialect.delimiter
    except csv.Error:
        pass
    # Cheap heuristic when sniffer fails (single header line, etc.)
    comma = text.count(",")
    semi = text.count(";")
    tab = text.count("\t")
    best = max(comma, semi, tab)
    if best == 0:
        return default
    if tab == best:
        return "\t"
    if semi == best and semi > comma:
        return ";"
    return ","


def header_matches_csv_aliases(
    headers: Iterable[str],
    *,
    column_map: Mapping[str, str] | None = None,
    min_required: int = 3,
) -> bool:
    """True when ≥ ``min_required`` of timestamp/src_ip/dst_ip resolve from header."""
    cmap = resolve_column_map(headers, column_map)
    hits = sum(1 for k in _DETECT_KEYS if k in cmap)
    return hits >= min_required


def apply_column_map(
    row: Mapping[str, Any],
    column_map: Mapping[str, str],
) -> dict[str, Any]:
    """Project a raw header→value row into canonical field names."""
    # Case-insensitive row key lookup
    lower_to_key = {str(k).strip().lower(): k for k in row.keys()}
    out: dict[str, Any] = {}
    for canonical, header in column_map.items():
        if header in row:
            out[canonical] = row[header]
            continue
        src_key = lower_to_key.get(str(header).strip().lower())
        if src_key is not None:
            out[canonical] = row[src_key]
    return out


def _field_present(mapped: Mapping[str, Any], key: str) -> bool:
    if key not in mapped:
        return False
    return not _is_unset(mapped.get(key))


def _validate_required(mapped: Mapping[str, Any]) -> str | None:
    missing = [k for k in _REQUIRED if not _field_present(mapped, k)]
    if missing:
        return "missing_required"
    return None


def _row_for_flow(mapped: Mapping[str, Any]) -> dict[str, Any]:
    """Canonical CSV fields → keys understood by ``flow_from_mapped_fields``."""
    return {
        "src_ip": mapped.get("src_ip"),
        "dst_ip": mapped.get("dst_ip"),
        "src_port": mapped.get("src_port"),
        "dst_port": mapped.get("dst_port"),
        "proto": mapped.get("proto"),
        "duration": mapped.get("duration"),
        "bytes_orig": mapped.get("bytes_orig"),
        "bytes_resp": mapped.get("bytes_resp"),
        "pkts_orig": mapped.get("pkts_orig"),
        "pkts_resp": mapped.get("pkts_resp"),
        "conn_state": mapped.get("conn_state"),
    }


class CsvMappedParser:
    """Parse generic CSV flow exports via default aliases or user column_map."""

    parser_id = PARSER_ID

    def __init__(
        self,
        *,
        column_map: Mapping[str, str] | None = None,
        tz_name: str = "UTC",
        delimiter: str | None = None,
    ) -> None:
        self.user_column_map = dict(column_map) if column_map else None
        self.tz_name = tz_name
        self.delimiter = delimiter
        self.column_map: dict[str, str] = {}
        self.headers: list[str] = []

    def bind_headers(self, headers: Iterable[str]) -> dict[str, str]:
        """Resolve and store the effective column map from a header row."""
        self.headers = _normalize_headers(headers)
        self.column_map = resolve_column_map(self.headers, self.user_column_map)
        return self.column_map

    def try_parse_row(
        self,
        row: dict[str, Any] | str,
        *,
        line_no: int,
        source_id: str,
    ) -> ParseResult:
        tags: list[str] = []
        raw = ""

        if isinstance(row, str):
            line, truncated = cap_line(row)
            raw = line
            if truncated:
                tags.append("line_truncated")
            if not line.strip():
                return ParseResult(flow=None, error="skip")
            if not self.column_map:
                return ParseResult(flow=None, error="no_header")
            delim = self.delimiter or ","
            try:
                reader = csv.DictReader(io.StringIO(line), fieldnames=self.headers, delimiter=delim)
                raw_row = next(reader)
            except (csv.Error, StopIteration):
                return ParseResult(flow=None, error="bad_csv")
            if raw_row is None:
                return ParseResult(flow=None, error="bad_csv")
        else:
            raw_row = dict(row)
            raw = str(raw_row.pop("_raw", "") or "")
            if not raw:
                # Stable audit text from values in header order when available
                if self.headers:
                    raw = ",".join(str(raw_row.get(h, "")) for h in self.headers)
                else:
                    raw = ",".join(str(v) for v in raw_row.values())

            if not self.column_map and self.headers:
                self.bind_headers(self.headers)
            if not self.column_map:
                # Dict already canonical? Try treating keys as headers.
                self.bind_headers(list(raw_row.keys()))

        mapped = apply_column_map(raw_row, self.column_map)
        err = _validate_required(mapped)
        if err:
            return ParseResult(flow=None, error=err)

        try:
            ts = parse_timestamp(mapped.get("timestamp"), tz_name=self.tz_name)
        except TimestampParseError:
            return ParseResult(flow=None, error="bad_timestamp")
        if ts is None:
            return ParseResult(flow=None, error="bad_timestamp")

        has_split = _field_present(mapped, "bytes_orig") or _field_present(mapped, "bytes_resp")
        has_total = _field_present(mapped, "bytes_total")

        try:
            flow = flow_from_mapped_fields(
                _row_for_flow(mapped),
                source_id=source_id,
                line_no=line_no,
                parser_id=self.parser_id,
                timestamp=ts,
                tags=tags or None,
                raw=raw,
            )
            # Only total column: keep sides null; set bytes_total from column (0 if empty).
            if has_total and not has_split:
                total = _optional_int(mapped.get("bytes_total"))
                flow = replace(flow, bytes_total=0 if total is None else total)
        except Exception as exc:  # noqa: BLE001 — quarantine path
            return ParseResult(flow=None, error=f"normalize_error:{type(exc).__name__}")

        return ParseResult(flow=flow, error=None)


def _first_nonempty_lines(lines: Iterable[str], *, limit: int = 50) -> list[str]:
    taken: list[str] = []
    for line in lines:
        s = line.strip("\n\r")
        if not s.strip():
            continue
        taken.append(s)
        if len(taken) >= limit:
            break
    return taken


def looks_like_csv_mapped(
    lines: Iterable[str],
    *,
    column_map: Mapping[str, str] | None = None,
    sample: int = 50,
) -> bool:
    """Header-row heuristic: ≥3 of timestamp/src_ip/dst_ip aliases match."""
    taken = _first_nonempty_lines(lines, limit=sample)
    if not taken:
        return False
    sample_text = "\n".join(taken[:10])
    delim = sniff_delimiter(sample_text)
    header_line = taken[0]
    try:
        headers = next(csv.reader([header_line], delimiter=delim))
    except csv.Error:
        return False
    return header_matches_csv_aliases(headers, column_map=column_map)


def parse_csv_mapped_text(
    text: str,
    *,
    source_id: str,
    column_map: Mapping[str, str] | None = None,
    tz_name: str = "UTC",
    delimiter: str | None = None,
) -> FlowParseBatch:
    """Parse CSV flow content from a full text string (header required)."""
    lines = text.splitlines()
    batch = FlowParseBatch(parser_id=PARSER_ID)

    nonempty = _first_nonempty_lines(lines, limit=50)
    if not nonempty:
        batch.warnings.append("no_header")
        return batch

    sample_text = "\n".join(nonempty[:10])
    delim = delimiter or sniff_delimiter(sample_text)
    parser = CsvMappedParser(column_map=column_map, tz_name=tz_name, delimiter=delim)

    # Locate header line number (1-based) among original lines
    header_line_no = 0
    header_raw = ""
    for idx, raw_line in enumerate(lines, start=1):
        if raw_line.strip():
            header_line_no = idx
            header_raw = raw_line
            break

    header_line, _ = cap_line(header_raw)
    try:
        headers = next(csv.reader([header_line], delimiter=delim))
    except (csv.Error, StopIteration):
        batch.warnings.append("no_header")
        batch.unparsed.append(
            UnparsedRecord(line_no=header_line_no, raw=header_line, reason="no_header")
        )
        return batch

    headers = _normalize_headers(headers)
    if not headers:
        batch.warnings.append("no_header")
        batch.unparsed.append(
            UnparsedRecord(line_no=header_line_no, raw=header_line, reason="no_header")
        )
        return batch

    cmap = parser.bind_headers(headers)
    missing_map = [k for k in _REQUIRED if k not in cmap]
    if missing_map:
        batch.warnings.append("incomplete_column_map:" + ",".join(missing_map))

    # Parse data rows after the header line
    for idx, raw_line in enumerate(lines, start=1):
        if idx <= header_line_no:
            continue
        line, truncated = cap_line(raw_line)
        if not line.strip():
            continue

        batch.n_lines += 1
        try:
            values = next(csv.reader([line], delimiter=delim))
        except (csv.Error, StopIteration):
            batch.unparsed.append(UnparsedRecord(line_no=idx, raw=line, reason="bad_csv"))
            continue

        raw_row = {
            headers[i]: values[i] if i < len(values) else ""
            for i in range(len(headers))
        }
        raw_row["_raw"] = line
        result = parser.try_parse_row(raw_row, line_no=idx, source_id=source_id)
        if result.flow is None:
            if result.error == "skip":
                continue
            batch.unparsed.append(
                UnparsedRecord(line_no=idx, raw=line, reason=result.error or "no_match")
            )
            continue
        if truncated and "line_truncated" not in result.flow.tags:
            result.flow.tags.append("line_truncated")
        batch.flows.append(result.flow)

    return batch


def parse_csv_mapped(
    path: Path | str,
    *,
    source_id: str,
    column_map: Mapping[str, str] | None = None,
    tz_name: str = "UTC",
    delimiter: str | None = None,
) -> FlowParseBatch:
    """Read and parse a CSV flow export (utf-8, errors=replace)."""
    p = Path(path)
    text = p.read_bytes().decode("utf-8", errors="replace")
    return parse_csv_mapped_text(
        text,
        source_id=source_id,
        column_map=column_map,
        tz_name=tz_name,
        delimiter=delimiter,
    )
