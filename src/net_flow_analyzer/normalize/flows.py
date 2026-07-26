"""Map intermediate field dicts to canonical FlowRecord (K17 / K18)."""

from __future__ import annotations

import ipaddress
import math
from datetime import datetime, timedelta, timezone
from typing import Any

from net_flow_analyzer.core.ids import make_flow_id
from net_flow_analyzer.core.models import Direction, FlowRecord, coalesce_total
from net_flow_analyzer.normalize.iputil import is_private_ip


def derive_direction(
    src_ip: str | None,
    dst_ip: str | None,
) -> tuple[str, bool, bool]:
    """K17 direction from private/public classification of endpoints.

    Returns ``(direction, is_private_src, is_private_dst)``.

    Empty or malformed endpoints yield ``direction=unknown`` (K22: malformed is
    not private, but direction stays unknown when either side is empty/malformed).
    """
    src = (src_ip or "").strip()
    dst = (dst_ip or "").strip()
    src_priv = is_private_ip(src) if src else False
    dst_priv = is_private_ip(dst) if dst else False

    if not src or not dst or not _looks_like_ip(src) or not _looks_like_ip(dst):
        return Direction.UNKNOWN.value, src_priv, dst_priv

    if src_priv and dst_priv:
        direction = Direction.INTERNAL.value
    elif src_priv and not dst_priv:
        direction = Direction.OUTBOUND.value
    elif not src_priv and dst_priv:
        direction = Direction.INBOUND.value
    else:
        direction = Direction.EXTERNAL.value
    return direction, src_priv, dst_priv


def _looks_like_ip(ip: str) -> bool:
    """True if ``is_private_ip`` would accept the string as a valid address.

    ``is_private_ip`` returns False for both public and invalid; we need a
    separate validity check for direction=unknown on malformed endpoints.
    """
    text = ip.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def pick_side_int(
    row: dict[str, Any],
    primary: str,
    fallback: str | None = None,
) -> int | None:
    """Prefer primary key; if unset/missing/non-int, try fallback (K18 per-side)."""
    v = _optional_int(row.get(primary))
    if v is not None:
        return v
    # Explicit 0 already returned above; non-int / unset primary → fallback.
    if fallback is not None:
        return _optional_int(row.get(fallback))
    return None


def _is_unset(value: object) -> bool:
    if value is None:
        return True
    if isinstance(value, str) and value.strip() in ("", "-", "(empty)"):
        return True
    return False


def _finite_number(value: float) -> float | None:
    """Return value only if finite; NaN/Inf → None (treat as unset)."""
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


def _optional_float(value: object) -> float | None:
    if _is_unset(value):
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return _finite_number(float(value))
    try:
        s = str(value).strip()
        if not s or s in ("-", "(empty)"):
            return None
        return _finite_number(float(s))
    except (TypeError, ValueError, OverflowError):
        return None


def _optional_str(value: object) -> str:
    if _is_unset(value):
        return ""
    return str(value).strip()


def build_flow_record(
    *,
    source_id: str,
    line_no: int,
    parser_id: str,
    timestamp: datetime,
    src_ip: str,
    dst_ip: str,
    proto: str,
    src_port: int | None = None,
    dst_port: int | None = None,
    service: str = "",
    duration: float | None = None,
    bytes_orig: int | None = None,
    bytes_resp: int | None = None,
    pkts_orig: int | None = None,
    pkts_resp: int | None = None,
    conn_state: str = "",
    history: str = "",
    zeek_uid: str = "",
    tags: list[str] | None = None,
    raw: str = "",
    timestamp_end: datetime | None = None,
) -> FlowRecord:
    """Construct a FlowRecord with K17 direction and K18 coalesced totals."""
    direction, is_priv_src, is_priv_dst = derive_direction(src_ip, dst_ip)
    bytes_total = coalesce_total(bytes_orig, bytes_resp)
    pkts_total = coalesce_total(pkts_orig, pkts_resp)

    ts = timestamp
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    else:
        ts = ts.astimezone(timezone.utc)

    te = timestamp_end
    if te is None and duration is not None:
        try:
            te = ts + timedelta(seconds=float(duration))
        except (TypeError, ValueError, OverflowError):
            te = None
    if te is not None:
        if te.tzinfo is None:
            te = te.replace(tzinfo=timezone.utc)
        else:
            te = te.astimezone(timezone.utc)

    return FlowRecord(
        flow_id=make_flow_id(source_id, line_no),
        timestamp=ts,
        timestamp_end=te,
        src_ip=src_ip or "",
        dst_ip=dst_ip or "",
        src_port=src_port,
        dst_port=dst_port,
        proto=(proto or "unknown").lower(),
        service=service or "",
        duration=duration,
        bytes_orig=bytes_orig,
        bytes_resp=bytes_resp,
        bytes_total=bytes_total,
        pkts_orig=pkts_orig,
        pkts_resp=pkts_resp,
        pkts_total=pkts_total,
        conn_state=conn_state or "",
        history=history or "",
        direction=direction,
        is_private_src=is_priv_src,
        is_private_dst=is_priv_dst,
        zeek_uid=zeek_uid or "",
        line_no=line_no,
        parser_id=parser_id,
        tags=list(tags or []),
        raw=raw or "",
    )


def flow_from_mapped_fields(
    row: dict[str, Any],
    *,
    source_id: str,
    line_no: int,
    parser_id: str,
    timestamp: datetime,
    tags: list[str] | None = None,
    raw: str = "",
) -> FlowRecord:
    """Build FlowRecord from a flat mapped dict of Zeek/CSV-style fields."""
    bytes_orig = pick_side_int(row, "orig_bytes", "orig_ip_bytes")
    # Also accept already-canonical keys
    if bytes_orig is None and "bytes_orig" in row:
        bytes_orig = _optional_int(row.get("bytes_orig"))
    bytes_resp = pick_side_int(row, "resp_bytes", "resp_ip_bytes")
    if bytes_resp is None and "bytes_resp" in row:
        bytes_resp = _optional_int(row.get("bytes_resp"))

    pkts_orig = _optional_int(row.get("orig_pkts"))
    if pkts_orig is None:
        pkts_orig = _optional_int(row.get("pkts_orig"))
    pkts_resp = _optional_int(row.get("resp_pkts"))
    if pkts_resp is None:
        pkts_resp = _optional_int(row.get("pkts_resp"))

    return build_flow_record(
        source_id=source_id,
        line_no=line_no,
        parser_id=parser_id,
        timestamp=timestamp,
        src_ip=_optional_str(row.get("id.orig_h") or row.get("src_ip")),
        dst_ip=_optional_str(row.get("id.resp_h") or row.get("dst_ip")),
        proto=_optional_str(row.get("proto")) or "unknown",
        src_port=_optional_int(row.get("id.orig_p") if "id.orig_p" in row else row.get("src_port")),
        dst_port=_optional_int(row.get("id.resp_p") if "id.resp_p" in row else row.get("dst_port")),
        service=_optional_str(row.get("service")),
        duration=_optional_float(row.get("duration")),
        bytes_orig=bytes_orig,
        bytes_resp=bytes_resp,
        pkts_orig=pkts_orig,
        pkts_resp=pkts_resp,
        conn_state=_optional_str(row.get("conn_state")),
        history=_optional_str(row.get("history")),
        zeek_uid=_optional_str(row.get("uid") or row.get("zeek_uid")),
        tags=tags,
        raw=raw,
    )
