"""Explore helpers: flow summaries, filters, top talkers/listeners, bandwidth."""

from __future__ import annotations

from typing import Any, Iterable, Sequence

import pandas as pd

from net_flow_analyzer.config import PREVIEW_ROWS
from net_flow_analyzer.services.parse_service import DETECT_COLUMNS, load_flows

# Glossary (design): talker = src_ip (Zeek originator); listener = dst_ip (responder).
TALKER_FIELD = "src_ip"
LISTENER_FIELD = "dst_ip"

__all__ = [
    "LISTENER_FIELD",
    "TALKER_FIELD",
    "bandwidth_over_time",
    "direction_mix",
    "filter_flows",
    "flow_summary",
    "load_explore_frame",
    "port_protocol_mix",
    "preview_flows",
    "top_conversations",
    "top_listeners",
    "top_n_field",
    "top_talkers",
]


def load_explore_frame(source_id: str, *, include_raw: bool = False) -> pd.DataFrame:
    """Load flows for Explore; omit ``raw`` unless requested."""
    if include_raw:
        return load_flows(source_id, columns=list(DETECT_COLUMNS) + ["raw"])
    return load_flows(source_id, columns=DETECT_COLUMNS)


def _empty_summary() -> dict[str, Any]:
    return {
        "n_flows": 0,
        "n_unique_src": 0,
        "n_unique_dst": 0,
        "sum_bytes": 0,
        "sum_pkts": 0,
        "t_min": None,
        "t_max": None,
    }


def flow_summary(df: pd.DataFrame | None) -> dict[str, Any]:
    """Time-range KPIs: n_flows, unique endpoints, byte totals, min/max ts."""
    if df is None or df.empty:
        return _empty_summary()

    ts = pd.to_datetime(df["timestamp"], utc=True) if "timestamp" in df.columns else None
    bytes_total = (
        pd.to_numeric(df["bytes_total"], errors="coerce").fillna(0).astype("int64")
        if "bytes_total" in df.columns
        else pd.Series(0, index=df.index, dtype="int64")
    )
    pkts_total = (
        pd.to_numeric(df["pkts_total"], errors="coerce").fillna(0).astype("int64")
        if "pkts_total" in df.columns
        else pd.Series(0, index=df.index, dtype="int64")
    )

    def _nunique(col: str) -> int:
        if col not in df.columns:
            return 0
        s = df[col].astype(str).replace("", pd.NA).dropna()
        return int(s.nunique())

    return {
        "n_flows": int(len(df)),
        "n_unique_src": _nunique("src_ip"),
        "n_unique_dst": _nunique("dst_ip"),
        "sum_bytes": int(bytes_total.sum()),
        "sum_pkts": int(pkts_total.sum()),
        "t_min": ts.min().isoformat() if ts is not None and len(ts) else None,
        "t_max": ts.max().isoformat() if ts is not None and len(ts) else None,
    }


def _match_ip(series: pd.Series, pattern: str) -> pd.Series:
    """Exact match by default; trailing ``*`` → startswith prefix match."""
    s = series.astype(str)
    pat = pattern.strip()
    if not pat:
        return pd.Series(True, index=series.index)
    if pat.endswith("*"):
        prefix = pat[:-1]
        return s.str.startswith(prefix, na=False)
    return s == pat


def filter_flows(
    df: pd.DataFrame | None,
    *,
    time_start: Any | None = None,
    time_end: Any | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    proto: str | Sequence[str] | None = None,
    dst_port: int | Sequence[int] | None = None,
    direction: str | Sequence[str] | None = None,
    min_bytes: int | float | None = None,
    exclude_private_src: bool = False,
    exclude_private_dst: bool = False,
) -> pd.DataFrame:
    """Apply Explore filters (inclusive UTC bounds; IP exact or prefix*)."""
    if df is None or df.empty:
        return df if df is not None else pd.DataFrame()

    out = df

    if "timestamp" in out.columns and (time_start is not None or time_end is not None):
        ts = pd.to_datetime(out["timestamp"], utc=True)
        if time_start is not None:
            start = pd.Timestamp(time_start)
            if start.tzinfo is None:
                start = start.tz_localize("UTC")
            out = out.loc[ts >= start]
            ts = pd.to_datetime(out["timestamp"], utc=True)
        if time_end is not None:
            end = pd.Timestamp(time_end)
            if end.tzinfo is None:
                end = end.tz_localize("UTC")
            out = out.loc[ts <= end]

    if src_ip and "src_ip" in out.columns:
        out = out.loc[_match_ip(out["src_ip"], src_ip)]
    if dst_ip and "dst_ip" in out.columns:
        out = out.loc[_match_ip(out["dst_ip"], dst_ip)]

    if proto is not None and "proto" in out.columns:
        protos = _as_str_list(proto)
        if protos:
            out = out.loc[out["proto"].astype(str).str.lower().isin({p.lower() for p in protos})]

    if dst_port is not None and "dst_port" in out.columns:
        ports = _as_int_list(dst_port)
        if ports:
            port_vals = pd.to_numeric(out["dst_port"], errors="coerce")
            out = out.loc[port_vals.isin(ports)]

    if direction is not None and "direction" in out.columns:
        dirs = _as_str_list(direction)
        if dirs:
            out = out.loc[out["direction"].astype(str).isin(dirs)]

    if min_bytes is not None and "bytes_total" in out.columns:
        bt = pd.to_numeric(out["bytes_total"], errors="coerce").fillna(0)
        out = out.loc[bt >= float(min_bytes)]

    if exclude_private_src and "is_private_src" in out.columns:
        out = out.loc[~out["is_private_src"].fillna(False).astype(bool)]
    if exclude_private_dst and "is_private_dst" in out.columns:
        out = out.loc[~out["is_private_dst"].fillna(False).astype(bool)]

    return out


def _as_str_list(value: str | Sequence[str]) -> list[str]:
    if isinstance(value, str):
        return [value] if value and value != "(all)" else []
    return [str(v) for v in value if v is not None and str(v) != "(all)"]


def _as_int_list(value: int | Sequence[int]) -> list[int]:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return [int(value)]
    out: list[int] = []
    for v in value:  # type: ignore[union-attr]
        try:
            out.append(int(v))
        except (TypeError, ValueError):
            continue
    return out


def _bytes_and_count(df: pd.DataFrame, group_cols: list[str], n: int) -> pd.DataFrame:
    if df is None or df.empty:
        return pd.DataFrame(columns=[*group_cols, "bytes_total", "flows"])
    for col in group_cols:
        if col not in df.columns:
            return pd.DataFrame(columns=[*group_cols, "bytes_total", "flows"])

    work = df.copy()
    work["_bytes"] = (
        pd.to_numeric(work["bytes_total"], errors="coerce").fillna(0)
        if "bytes_total" in work.columns
        else 0
    )
    for col in group_cols:
        work[col] = work[col].astype(str).replace("", pd.NA)
    work = work.dropna(subset=group_cols)
    if work.empty:
        return pd.DataFrame(columns=[*group_cols, "bytes_total", "flows"])

    agg = (
        work.groupby(group_cols, dropna=True)
        .agg(bytes_total=("_bytes", "sum"), flows=("_bytes", "count"))
        .reset_index()
    )
    agg["bytes_total"] = agg["bytes_total"].astype("int64")
    agg["flows"] = agg["flows"].astype("int64")
    return agg.nlargest(n, "bytes_total").reset_index(drop=True)


def top_talkers(
    df: pd.DataFrame | None,
    *,
    n: int = 20,
    by: str = TALKER_FIELD,
) -> pd.DataFrame:
    """Top originators by sum(bytes_total). Default ``by=src_ip`` (talker glossary)."""
    return _bytes_and_count(df if df is not None else pd.DataFrame(), [by], n)


def top_listeners(df: pd.DataFrame | None, *, n: int = 20) -> pd.DataFrame:
    """Top responders by sum(bytes_total) on ``dst_ip``."""
    return top_talkers(df, n=n, by=LISTENER_FIELD)


def top_conversations(df: pd.DataFrame | None, *, n: int = 20) -> pd.DataFrame:
    """Top src_ip↔dst_ip pairs by sum(bytes_total) + flow count."""
    return _bytes_and_count(
        df if df is not None else pd.DataFrame(),
        ["src_ip", "dst_ip"],
        n,
    )


def top_n_field(
    df: pd.DataFrame | None,
    field: str,
    n: int = 20,
    *,
    weight: str | None = None,
) -> pd.DataFrame:
    """Value counts (or weighted sum) for a single field."""
    if df is None or df.empty or field not in df.columns:
        cols = [field, "count"] if weight is None else [field, weight, "flows"]
        return pd.DataFrame(columns=cols)

    work = df.copy()
    work[field] = work[field].astype(str).replace("", pd.NA)
    work = work.dropna(subset=[field])
    if work.empty:
        cols = [field, "count"] if weight is None else [field, weight, "flows"]
        return pd.DataFrame(columns=cols)

    if weight and weight in work.columns:
        work["_w"] = pd.to_numeric(work[weight], errors="coerce").fillna(0)
        agg = (
            work.groupby(field, dropna=True)
            .agg(**{weight: ("_w", "sum"), "flows": ("_w", "count")})
            .reset_index()
        )
        agg[weight] = agg[weight].astype("int64")
        return agg.nlargest(n, weight).reset_index(drop=True)

    counts = work[field].value_counts().head(n).rename_axis(field).reset_index(name="count")
    return counts


def port_protocol_mix(
    df: pd.DataFrame | None,
    *,
    n_ports: int = 20,
) -> dict[str, pd.DataFrame]:
    """Port (dst_port) and protocol value counts."""
    return {
        "ports": top_n_field(df, "dst_port", n=n_ports),
        "protocols": top_n_field(df, "proto", n=50),
        "conn_states": top_n_field(df, "conn_state", n=50)
        if df is not None and "conn_state" in df.columns
        else pd.DataFrame(columns=["conn_state", "count"]),
    }


def direction_mix(df: pd.DataFrame | None) -> pd.DataFrame:
    return top_n_field(df, "direction", n=20)


def bandwidth_over_time(
    df: pd.DataFrame | None,
    *,
    bucket_minutes: int = 10,
) -> pd.DataFrame:
    """Sum ``bytes_total`` into UTC epoch-aligned buckets.

    Bucket start = timestamp floored to a multiple of ``bucket_minutes`` minutes
    via ``pd.Grouper(..., origin=\"epoch\")``.
    """
    empty = pd.DataFrame(columns=["bucket", "bytes_total", "flows"])
    if df is None or df.empty or "timestamp" not in df.columns:
        return empty

    minutes = max(1, int(bucket_minutes))
    work = df.copy()
    work["timestamp"] = pd.to_datetime(work["timestamp"], utc=True)
    work["_bytes"] = (
        pd.to_numeric(work["bytes_total"], errors="coerce").fillna(0)
        if "bytes_total" in work.columns
        else 0
    )

    grouped = (
        work.set_index("timestamp")
        .groupby(pd.Grouper(freq=f"{minutes}min", origin="epoch"))
        .agg(bytes_total=("_bytes", "sum"), flows=("_bytes", "count"))
        .reset_index()
        .rename(columns={"timestamp": "bucket"})
    )
    # Drop empty trailing/leading buckets with zero flows
    grouped = grouped.loc[grouped["flows"] > 0].reset_index(drop=True)
    grouped["bytes_total"] = grouped["bytes_total"].astype("int64")
    grouped["flows"] = grouped["flows"].astype("int64")
    return grouped


def preview_flows(df: pd.DataFrame | None, *, limit: int | None = None) -> pd.DataFrame:
    lim = limit if limit is not None else PREVIEW_ROWS
    if df is None or df.empty:
        return df if df is not None else pd.DataFrame()
    return df.head(lim)
