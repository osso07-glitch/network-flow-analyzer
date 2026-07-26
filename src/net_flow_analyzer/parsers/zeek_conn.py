"""Zeek conn.log TSV (#fields) and JSON/JSONL parsers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from net_flow_analyzer.normalize.flows import flow_from_mapped_fields
from net_flow_analyzer.normalize.timeutil import TimestampParseError, parse_timestamp
from net_flow_analyzer.parsers.base import (
    FlowParseBatch,
    ParseResult,
    UnparsedRecord,
    cap_line,
)

PARSER_ID_TSV = "zeek_conn_tsv_v1"
PARSER_ID_JSON = "zeek_conn_json_v1"

# Default #fields order when header absent (locked — design.md Parsers)
# Positions 0-based; map available prefix if fewer columns.
DEFAULT_ZEEK_CONN_FIELDS: tuple[str, ...] = (
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "service",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "conn_state",
    "local_orig",
    "local_resp",
    "missed_bytes",
    "history",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
)

_REQUIRED = ("ts", "id.orig_h", "id.resp_h", "proto")


def _is_unset(value: object) -> bool:
    if value is None:
        return True
    if isinstance(value, str) and value.strip() in ("", "-", "(empty)"):
        return True
    return False


def flatten_zeek_row(obj: dict[str, Any]) -> dict[str, Any]:
    """Flatten nested Zeek JSON ``id`` object to dotted keys.

    ``{"id": {"orig_h": "10.0.0.1", ...}}`` → ``{"id.orig_h": "10.0.0.1", ...}``.
    Already-dotted keys are preserved. Nested values win over missing dotted keys;
    pre-existing dotted keys are not overwritten by nested expansion.
    """
    out: dict[str, Any] = dict(obj)
    nested = out.pop("id", None)
    if isinstance(nested, dict):
        for k, v in nested.items():
            dotted = f"id.{k}"
            if dotted not in out:
                out[dotted] = v
    return out


def _field_present(row: dict[str, Any], key: str) -> bool:
    if key not in row:
        return False
    return not _is_unset(row.get(key))


def _validate_required(row: dict[str, Any]) -> str | None:
    missing = [k for k in _REQUIRED if not _field_present(row, k)]
    if missing:
        return "missing_required"
    return None


class ZeekConnTsvParser:
    """Parse Zeek conn.log TSV with optional #fields header."""

    parser_id = PARSER_ID_TSV

    def __init__(self, *, tz_name: str = "UTC") -> None:
        self.tz_name = tz_name
        self.fields: list[str] = list(DEFAULT_ZEEK_CONN_FIELDS)
        self.separator = "\t"
        self._fields_from_header = False

    def feed_directive(self, line: str) -> bool:
        """Handle a #directive line. Returns True if consumed as directive."""
        s = line.rstrip("\n\r")
        if not s.startswith("#"):
            return False
        if s.startswith("#separator"):
            # e.g. #separator \x09
            rest = s[len("#separator") :].strip()
            if rest.startswith("\\x") and len(rest) >= 4:
                try:
                    self.separator = chr(int(rest[2:], 16))
                except ValueError:
                    self.separator = "\t"
            elif rest:
                self.separator = rest.encode("utf-8").decode("unicode_escape")
            return True
        if s.startswith("#fields"):
            # #fields\tts\tuid\t...
            parts = s.split(self.separator)
            # first token is "#fields"
            names = [p for p in parts[1:] if p != ""]
            if names:
                self.fields = names
                self._fields_from_header = True
            return True
        # other #types / #set_separator / etc. — ignore
        return True

    def line_to_row(self, line: str) -> dict[str, Any]:
        cols = line.split(self.separator)
        row: dict[str, Any] = {}
        for i, name in enumerate(self.fields):
            if i < len(cols):
                row[name] = cols[i]
        return row

    def try_parse_row(
        self,
        row: dict[str, Any] | str,
        *,
        line_no: int,
        source_id: str,
    ) -> ParseResult:
        raw = ""
        tags: list[str] = []
        if isinstance(row, str):
            raw = row
            line, truncated = cap_line(row)
            if truncated:
                tags.append("line_truncated")
            if line.startswith("#") or not line.strip():
                return ParseResult(flow=None, error="skip")
            mapped = self.line_to_row(line)
            raw = line
        else:
            mapped = dict(row)
            raw = str(row.get("_raw", ""))

        err = _validate_required(mapped)
        if err:
            return ParseResult(flow=None, error=err)

        try:
            ts = parse_timestamp(mapped.get("ts"), tz_name=self.tz_name)
        except TimestampParseError:
            return ParseResult(flow=None, error="bad_timestamp")
        if ts is None:
            return ParseResult(flow=None, error="bad_timestamp")

        try:
            flow = flow_from_mapped_fields(
                mapped,
                source_id=source_id,
                line_no=line_no,
                parser_id=self.parser_id,
                timestamp=ts,
                tags=tags or None,
                raw=raw,
            )
        except Exception as exc:  # noqa: BLE001 — quarantine path
            return ParseResult(flow=None, error=f"normalize_error:{type(exc).__name__}")
        return ParseResult(flow=flow, error=None)


class ZeekConnJsonParser:
    """Parse Zeek conn.log JSON (array) or JSONL (one object per line)."""

    parser_id = PARSER_ID_JSON

    def __init__(self, *, tz_name: str = "UTC") -> None:
        self.tz_name = tz_name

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
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                return ParseResult(flow=None, error="bad_json")
            if not isinstance(obj, dict):
                return ParseResult(flow=None, error="bad_json")
            mapped = flatten_zeek_row(obj)
        else:
            mapped = flatten_zeek_row(row)
            raw = str(mapped.pop("_raw", None) or row.get("_raw") or "")
            if not raw:
                # Preserve audit text for dict/array call paths
                raw = json.dumps(
                    {k: v for k, v in mapped.items()},
                    default=str,
                )

        err = _validate_required(mapped)
        if err:
            return ParseResult(flow=None, error=err)

        try:
            ts = parse_timestamp(mapped.get("ts"), tz_name=self.tz_name)
        except TimestampParseError:
            return ParseResult(flow=None, error="bad_timestamp")
        if ts is None:
            return ParseResult(flow=None, error="bad_timestamp")

        try:
            flow = flow_from_mapped_fields(
                mapped,
                source_id=source_id,
                line_no=line_no,
                parser_id=self.parser_id,
                timestamp=ts,
                tags=tags or None,
                raw=raw,
            )
        except Exception as exc:  # noqa: BLE001
            return ParseResult(flow=None, error=f"normalize_error:{type(exc).__name__}")
        return ParseResult(flow=flow, error=None)


def detect_zeek_format(lines: Iterable[str], *, sample: int = 50) -> str | None:
    """Return ``zeek_conn_tsv`` / ``zeek_conn_json`` or None if not Zeek-like."""
    line_list = list(lines)
    taken: list[str] = []
    for line in line_list:
        s = line.strip()
        if not s:
            continue
        taken.append(s)
        if len(taken) >= sample:
            break
    if not taken:
        return None

    for s in taken:
        if s.startswith("#fields") or s.startswith("#separator"):
            return "zeek_conn_tsv"

    # Pretty-printed JSON array/object (first non-empty may be "[" or "{")
    joined = "\n".join(line_list).strip()
    if joined.startswith("[") or (joined.startswith("{") and "\n" in joined):
        try:
            obj = json.loads(joined)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, list) and obj and isinstance(obj[0], dict):
            flat = flatten_zeek_row(obj[0])
            if "id.orig_h" in flat or "id.resp_h" in flat or "ts" in flat:
                return "zeek_conn_json"
        if isinstance(obj, dict):
            flat = flatten_zeek_row(obj)
            if "id.orig_h" in flat or "id.resp_h" in flat or "ts" in flat:
                return "zeek_conn_json"

    first = taken[0]
    try:
        obj = json.loads(first)
    except json.JSONDecodeError:
        obj = None

    if isinstance(obj, dict):
        flat = flatten_zeek_row(obj)
        if "id.orig_h" in flat or "id.resp_h" in flat or "ts" in flat:
            return "zeek_conn_json"
    if isinstance(obj, list) and obj and isinstance(obj[0], dict):
        flat = flatten_zeek_row(obj[0])
        if "id.orig_h" in flat or "ts" in flat:
            return "zeek_conn_json"

    # JSONL: try a few more lines
    json_hits = 0
    for s in taken[:20]:
        try:
            o = json.loads(s)
        except json.JSONDecodeError:
            continue
        if isinstance(o, dict):
            flat = flatten_zeek_row(o)
            if "id.orig_h" in flat or "ts" in flat:
                json_hits += 1
    if json_hits >= 1:
        return "zeek_conn_json"

    return None


def parse_zeek_conn_text(
    text: str,
    *,
    source_id: str,
    parser_id: str | None = None,
    tz_name: str = "UTC",
) -> FlowParseBatch:
    """Parse Zeek conn.log content from a full text string."""
    lines = text.splitlines()
    fmt = None
    if parser_id == PARSER_ID_TSV or parser_id == "zeek_conn_tsv":
        fmt = "zeek_conn_tsv"
    elif parser_id == PARSER_ID_JSON or parser_id == "zeek_conn_json":
        fmt = "zeek_conn_json"
    else:
        fmt = detect_zeek_format(lines)

    if fmt == "zeek_conn_json":
        return _parse_json_text(lines, source_id=source_id, tz_name=tz_name)
    # default TSV (including unknown → attempt TSV so #fields still works)
    return _parse_tsv_text(lines, source_id=source_id, tz_name=tz_name)


def parse_zeek_conn(
    path: Path | str,
    *,
    source_id: str,
    parser_id: str | None = None,
    tz_name: str = "UTC",
) -> FlowParseBatch:
    """Read and parse a Zeek conn.log path (utf-8, errors=replace)."""
    p = Path(path)
    raw = p.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    return parse_zeek_conn_text(
        text,
        source_id=source_id,
        parser_id=parser_id,
        tz_name=tz_name,
    )


def _parse_tsv_text(
    lines: list[str],
    *,
    source_id: str,
    tz_name: str,
) -> FlowParseBatch:
    parser = ZeekConnTsvParser(tz_name=tz_name)
    batch = FlowParseBatch(parser_id=parser.parser_id)

    for idx, raw_line in enumerate(lines, start=1):
        line, truncated = cap_line(raw_line)
        if not line.strip():
            continue
        if line.startswith("#"):
            parser.feed_directive(line)
            continue

        batch.n_lines += 1
        result = parser.try_parse_row(line, line_no=idx, source_id=source_id)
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

    if not parser._fields_from_header:
        batch.warnings.append("default_fields_order")
    return batch


def _append_json_obj_result(
    batch: FlowParseBatch,
    parser: ZeekConnJsonParser,
    obj: dict[str, Any],
    *,
    line_no: int,
    source_id: str,
) -> None:
    """Parse one JSON object and append flow or unparsed to batch."""
    payload = dict(obj)
    payload["_raw"] = json.dumps(obj, default=str)
    result = parser.try_parse_row(payload, line_no=line_no, source_id=source_id)
    if result.flow is None:
        batch.unparsed.append(
            UnparsedRecord(
                line_no=line_no,
                raw=payload["_raw"][:500],
                reason=result.error or "no_match",
            )
        )
    else:
        batch.flows.append(result.flow)


def _parse_json_text(
    lines: list[str],
    *,
    source_id: str,
    tz_name: str,
) -> FlowParseBatch:
    parser = ZeekConnJsonParser(tz_name=tz_name)
    batch = FlowParseBatch(parser_id=parser.parser_id)

    # Whole-file JSON array or pretty-printed single object?
    joined = "\n".join(lines).strip()
    if joined.startswith("["):
        try:
            arr = json.loads(joined)
        except json.JSONDecodeError:
            arr = None
        if isinstance(arr, list):
            for i, obj in enumerate(arr, start=1):
                batch.n_lines += 1
                if not isinstance(obj, dict):
                    batch.unparsed.append(
                        UnparsedRecord(line_no=i, raw=str(obj)[:200], reason="bad_json")
                    )
                    continue
                _append_json_obj_result(
                    batch, parser, obj, line_no=i, source_id=source_id
                )
            return batch

    if joined.startswith("{"):
        try:
            obj = json.loads(joined)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            batch.n_lines += 1
            _append_json_obj_result(
                batch, parser, obj, line_no=1, source_id=source_id
            )
            return batch

    # JSONL
    for idx, raw_line in enumerate(lines, start=1):
        line, truncated = cap_line(raw_line)
        if not line.strip():
            continue
        batch.n_lines += 1
        result = parser.try_parse_row(line, line_no=idx, source_id=source_id)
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
