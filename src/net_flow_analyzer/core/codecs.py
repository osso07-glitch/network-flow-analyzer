"""Parquet codecs: nested logical models ↔ flat DataFrames (K14)."""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from typing import Any

import pandas as pd

from net_flow_analyzer.core.models import FlowRecord, Finding

# Physical findings columns (locked design K14)
FINDING_PARQUET_COLUMNS: list[str] = [
    "finding_id",
    "analysis_id",
    "source_id",
    "detector_id",
    "title",
    "description",
    "severity",
    "confidence",
    "t_start",
    "t_end",
    "entity_type",
    "entity_id",
    "metrics_json",
    "evidence_json",
    "flow_ids_json",
    "flow_count",
    "tags_json",
    "created_at",
]

# Flows: tags stored as tags_json for symmetry with findings
FLOW_PARQUET_COLUMNS: list[str] = [
    "flow_id",
    "timestamp",
    "timestamp_end",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "proto",
    "service",
    "duration",
    "bytes_orig",
    "bytes_resp",
    "bytes_total",
    "pkts_orig",
    "pkts_resp",
    "pkts_total",
    "conn_state",
    "history",
    "direction",
    "is_private_src",
    "is_private_dst",
    "zeek_uid",
    "line_no",
    "parser_id",
    "tags_json",
    "raw",
]


def _dumps(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str)


def _loads_obj(raw: Any, default: Any) -> Any:
    if raw is None or (isinstance(raw, float) and pd.isna(raw)):
        return default
    if isinstance(raw, (dict, list)):
        return raw
    s = str(raw).strip()
    if not s:
        return default
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        return default


def _to_utc_ts(value: Any) -> pd.Timestamp:
    ts = pd.Timestamp(value)
    if ts.tzinfo is None:
        return ts.tz_localize("UTC")
    return ts.tz_convert("UTC")


def _to_utc_ts_optional(value: Any) -> pd.Timestamp | pd.NaT:
    if value is None:
        return pd.NaT
    if isinstance(value, float) and math.isnan(value):
        return pd.NaT
    try:
        if pd.isna(value):
            return pd.NaT
    except (TypeError, ValueError):
        pass
    return _to_utc_ts(value)


def _nullable_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    return int(value)


def _optional_float(value: Any) -> float | None:
    if value is None:
        return None
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    f = float(value)
    if math.isnan(f):
        return None
    return f


def findings_to_frame(findings: list[Finding]) -> pd.DataFrame:
    """Logical findings → Parquet-ready DataFrame (scalars + *_json)."""
    if not findings:
        return pd.DataFrame(columns=FINDING_PARQUET_COLUMNS)

    rows: list[dict[str, Any]] = []
    for f in findings:
        rows.append(
            {
                "finding_id": f.finding_id,
                "analysis_id": f.analysis_id,
                "source_id": f.source_id,
                "detector_id": f.detector_id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity if isinstance(f.severity, str) else f.severity.value,
                "confidence": float(f.confidence),
                "t_start": _to_utc_ts(f.t_start),
                "t_end": _to_utc_ts(f.t_end),
                "entity_type": (
                    f.entity_type if isinstance(f.entity_type, str) else f.entity_type.value
                ),
                "entity_id": f.entity_id,
                "metrics_json": _dumps(f.metrics or {}),
                "evidence_json": _dumps(f.evidence or {}),
                "flow_ids_json": _dumps(list(f.flow_ids or [])),
                "flow_count": int(f.flow_count),
                "tags_json": _dumps(list(f.tags or [])),
                "created_at": _to_utc_ts(f.created_at),
            }
        )
    df = pd.DataFrame(rows, columns=FINDING_PARQUET_COLUMNS)
    df["t_start"] = pd.to_datetime(df["t_start"], utc=True)
    df["t_end"] = pd.to_datetime(df["t_end"], utc=True)
    df["created_at"] = pd.to_datetime(df["created_at"], utc=True)
    df["confidence"] = df["confidence"].astype("float64")
    df["flow_count"] = df["flow_count"].astype("int64")
    return df


def frame_to_findings(df: pd.DataFrame) -> list[Finding]:
    """Parquet-style DataFrame → logical findings."""
    if df is None or df.empty:
        return []

    out: list[Finding] = []
    for _, row in df.iterrows():
        if "metrics_json" in df.columns:
            metrics = _loads_obj(row.get("metrics_json"), {})
            evidence = _loads_obj(row.get("evidence_json"), {})
            flow_ids = _loads_obj(row.get("flow_ids_json"), [])
            tags = _loads_obj(row.get("tags_json"), [])
        else:
            metrics = row.get("metrics") if isinstance(row.get("metrics"), dict) else {}
            evidence = row.get("evidence") if isinstance(row.get("evidence"), dict) else {}
            flow_ids = list(row.get("flow_ids") or [])
            tags = list(row.get("tags") or [])

        out.append(
            Finding(
                finding_id=str(row["finding_id"]),
                analysis_id=str(row["analysis_id"]),
                source_id=str(row["source_id"]),
                detector_id=str(row["detector_id"]),
                title=str(row["title"]),
                description=str(row.get("description") or ""),
                severity=str(row["severity"]),
                confidence=float(row["confidence"]),
                t_start=_to_utc_ts(row["t_start"]).to_pydatetime(),
                t_end=_to_utc_ts(row["t_end"]).to_pydatetime(),
                entity_type=str(row["entity_type"]),
                entity_id=str(row["entity_id"]),
                metrics=metrics if isinstance(metrics, dict) else {},
                evidence=evidence if isinstance(evidence, dict) else {},
                flow_ids=list(flow_ids) if isinstance(flow_ids, list) else [],
                flow_count=int(row["flow_count"]),
                tags=list(tags) if isinstance(tags, list) else [],
                created_at=_to_utc_ts(row["created_at"]).to_pydatetime(),
            )
        )
    return out


def flows_to_frame(records: list[FlowRecord]) -> pd.DataFrame:
    """Logical FlowRecord list → Parquet-ready frame with tags_json."""
    if not records:
        return pd.DataFrame(columns=FLOW_PARQUET_COLUMNS)

    rows: list[dict[str, Any]] = []
    for r in records:
        rows.append(
            {
                "flow_id": r.flow_id,
                "timestamp": _to_utc_ts(r.timestamp),
                "timestamp_end": _to_utc_ts_optional(r.timestamp_end),
                "src_ip": r.src_ip if r.src_ip is not None else "",
                "dst_ip": r.dst_ip if r.dst_ip is not None else "",
                "src_port": r.src_port,
                "dst_port": r.dst_port,
                "proto": r.proto if isinstance(r.proto, str) else str(r.proto),
                "service": r.service or "",
                "duration": r.duration if r.duration is not None else float("nan"),
                "bytes_orig": r.bytes_orig,
                "bytes_resp": r.bytes_resp,
                "bytes_total": int(r.bytes_total),
                "pkts_orig": r.pkts_orig,
                "pkts_resp": r.pkts_resp,
                "pkts_total": int(r.pkts_total),
                "conn_state": r.conn_state or "",
                "history": r.history or "",
                "direction": (
                    r.direction
                    if isinstance(r.direction, str)
                    else getattr(r.direction, "value", "unknown")
                ),
                "is_private_src": bool(r.is_private_src),
                "is_private_dst": bool(r.is_private_dst),
                "zeek_uid": r.zeek_uid or "",
                "line_no": int(r.line_no),
                "parser_id": r.parser_id,
                "tags_json": _dumps(list(r.tags or [])),
                "raw": r.raw or "",
            }
        )
    df = pd.DataFrame(rows, columns=FLOW_PARQUET_COLUMNS)
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    df["timestamp_end"] = pd.to_datetime(df["timestamp_end"], utc=True)
    df["duration"] = df["duration"].astype("float64")
    df["bytes_total"] = df["bytes_total"].astype("int64")
    df["pkts_total"] = df["pkts_total"].astype("int64")
    df["line_no"] = df["line_no"].astype("int64")
    # nullable ints for optional ports / byte-packet sides
    for col in ("src_port", "dst_port", "bytes_orig", "bytes_resp", "pkts_orig", "pkts_resp"):
        df[col] = df[col].astype("Int64")
    return df


def frame_to_flows(df: pd.DataFrame) -> list[FlowRecord]:
    """Parquet-style flows frame → logical FlowRecord list."""
    if df is None or df.empty:
        return []

    out: list[FlowRecord] = []
    for _, row in df.iterrows():
        if "tags_json" in df.columns:
            tags = _loads_obj(row.get("tags_json"), [])
        else:
            tags = list(row.get("tags") or [])

        te_raw = row.get("timestamp_end")
        timestamp_end: datetime | None
        if te_raw is None or (isinstance(te_raw, float) and math.isnan(te_raw)):
            timestamp_end = None
        else:
            try:
                if pd.isna(te_raw):
                    timestamp_end = None
                else:
                    timestamp_end = _to_utc_ts(te_raw).to_pydatetime()
            except (TypeError, ValueError):
                timestamp_end = None

        out.append(
            FlowRecord(
                flow_id=str(row["flow_id"]),
                timestamp=_to_utc_ts(row["timestamp"]).to_pydatetime(),
                timestamp_end=timestamp_end,
                src_ip=str(row.get("src_ip") or ""),
                dst_ip=str(row.get("dst_ip") or ""),
                src_port=_nullable_int(row.get("src_port")),
                dst_port=_nullable_int(row.get("dst_port")),
                proto=str(row.get("proto") or "unknown"),
                service=str(row.get("service") or ""),
                duration=_optional_float(row.get("duration")),
                bytes_orig=_nullable_int(row.get("bytes_orig")),
                bytes_resp=_nullable_int(row.get("bytes_resp")),
                bytes_total=int(row["bytes_total"]),
                pkts_orig=_nullable_int(row.get("pkts_orig")),
                pkts_resp=_nullable_int(row.get("pkts_resp")),
                pkts_total=int(row["pkts_total"]),
                conn_state=str(row.get("conn_state") or ""),
                history=str(row.get("history") or ""),
                direction=str(row["direction"]),
                is_private_src=bool(row.get("is_private_src", False)),
                is_private_dst=bool(row.get("is_private_dst", False)),
                zeek_uid=str(row.get("zeek_uid") or ""),
                line_no=int(row["line_no"]),
                parser_id=str(row["parser_id"]),
                tags=list(tags) if isinstance(tags, list) else [],
                raw=str(row.get("raw") or ""),
            )
        )
    return out


def findings_to_jsonable(findings: list[Finding]) -> list[dict[str, Any]]:
    """Nested form for findings.json / report rendering."""
    return [f.to_dict() for f in findings]


def findings_from_jsonable(rows: list[dict[str, Any]]) -> list[Finding]:
    return [Finding.from_dict(r) for r in rows]


def flows_to_jsonable(records: list[FlowRecord]) -> list[dict[str, Any]]:
    return [r.to_dict() for r in records]


def flows_from_jsonable(rows: list[dict[str, Any]]) -> list[FlowRecord]:
    return [FlowRecord.from_dict(r) for r in rows]


def ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)
