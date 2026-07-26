"""Domain models and service DTOs for v0.1."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Direction(str, Enum):
    INTERNAL = "internal"
    OUTBOUND = "outbound"
    INBOUND = "inbound"
    EXTERNAL = "external"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EntityType(str, Enum):
    IP = "ip"
    SRC_IP = "src_ip"
    DST_IP = "dst_ip"
    CONVERSATION = "conversation"
    PORT = "port"
    GLOBAL = "global"


class AnalysisStatus(str, Enum):
    OK = "ok"
    WARN = "warn"
    ERROR = "error"
    STALE = "stale"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def coalesce_total(a: int | None, b: int | None) -> int:
    """Always return int ≥ 0. Never leave total as pandas <NA> (K18)."""
    return (0 if a is None else int(a)) + (0 if b is None else int(b))


def _enum_value(v: Any) -> Any:
    return v.value if isinstance(v, Enum) else v


def _parse_dt(value: Any) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if value is None:
        raise ValueError("datetime is required")
    s = str(value).replace("Z", "+00:00")
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_dt_optional(value: Any) -> datetime | None:
    if value is None or value == "":
        return None
    # pandas NaT / NaN
    try:
        import math

        if isinstance(value, float) and math.isnan(value):
            return None
    except (TypeError, ValueError):
        pass
    s = str(value)
    if s in ("NaT", "nan", "None"):
        return None
    return _parse_dt(value)


def _filter_fields(cls: type, data: dict[str, Any]) -> dict[str, Any]:
    allowed = {f.name for f in fields(cls)}
    return {k: v for k, v in data.items() if k in allowed}


@dataclass
class SourceInfo:
    source_id: str
    ingest_id: str
    original_name: str
    format: str  # zeek_conn_tsv | zeek_conn_json | csv
    raw_path: str
    n_bytes: int
    created_at: str
    column_map: dict[str, str] | None = None
    tz_name: str = "UTC"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SourceInfo:
        return cls(**_filter_fields(cls, data))


@dataclass
class ParseReport:
    source_id: str
    parse_job_id: str
    parser_id: str
    n_lines: int
    n_flows: int
    n_unparsed: int
    unparsed_rate: float
    duration_ms: int
    flows_path: str
    unparsed_path: str
    flows_sha256: str
    warnings: list[str]
    unparsed_samples: list[dict[str, Any]]
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ParseReport:
        payload = _filter_fields(cls, data)
        payload.setdefault("warnings", [])
        payload.setdefault("unparsed_samples", [])
        return cls(**payload)


@dataclass
class AnalysisSummary:
    analysis_id: str
    source_id: str
    parse_job_id: str
    flows_sha256: str
    status: str  # ok | warn | error | stale
    n_findings: int
    by_detector: dict[str, int]
    by_severity: dict[str, int]
    duration_ms: int
    warnings: list[str]
    findings_path: str
    config_path: str
    analyzer_version: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AnalysisSummary:
        payload = _filter_fields(cls, data)
        payload.setdefault("by_detector", {})
        payload.setdefault("by_severity", {})
        payload.setdefault("warnings", [])
        return cls(**payload)


@dataclass
class AnalysisConfig:
    source_id: str
    detector_ids: list[str] = field(default_factory=list)
    params: dict[str, dict[str, Any]] = field(default_factory=dict)
    min_flows_for_stats: int = 50
    exclude_private_src: bool = False
    exclude_private_dst: bool = False
    only_outbound: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AnalysisConfig:
        payload = _filter_fields(cls, data)
        payload.setdefault("detector_ids", [])
        payload.setdefault("params", {})
        return cls(**payload)


@dataclass
class AnalysisContext:
    """Globals passed into every detector apply() (mirrors config + ids)."""

    source_id: str
    analysis_id: str
    min_flows_for_stats: int = 50
    exclude_private_src: bool = False  # informational; already applied in service
    exclude_private_dst: bool = False
    only_outbound: bool = False
    # Detectors may append strings (e.g. "long_lived truncated: N→200");
    # detect_service folds these into AnalysisSummary.warnings.
    warnings: list[str] = field(default_factory=list)

    @classmethod
    def from_config(cls, config: AnalysisConfig, *, analysis_id: str) -> AnalysisContext:
        return cls(
            source_id=config.source_id,
            analysis_id=analysis_id,
            min_flows_for_stats=config.min_flows_for_stats,
            exclude_private_src=config.exclude_private_src,
            exclude_private_dst=config.exclude_private_dst,
            only_outbound=config.only_outbound,
        )


@dataclass
class FlowRecord:
    flow_id: str
    timestamp: datetime
    src_ip: str
    dst_ip: str
    proto: str
    direction: str
    is_private_src: bool
    is_private_dst: bool
    line_no: int
    parser_id: str
    bytes_total: int
    pkts_total: int
    timestamp_end: datetime | None = None
    src_port: int | None = None
    dst_port: int | None = None
    service: str = ""
    duration: float | None = None
    bytes_orig: int | None = None
    bytes_resp: int | None = None
    pkts_orig: int | None = None
    pkts_resp: int | None = None
    conn_state: str = ""
    history: str = ""
    zeek_uid: str = ""
    tags: list[str] = field(default_factory=list)
    raw: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["timestamp"] = self.timestamp.astimezone(timezone.utc).isoformat()
        d["timestamp_end"] = (
            self.timestamp_end.astimezone(timezone.utc).isoformat()
            if self.timestamp_end is not None
            else None
        )
        d["direction"] = _enum_value(self.direction)
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FlowRecord:
        payload = _filter_fields(cls, data)
        payload["timestamp"] = _parse_dt(payload["timestamp"])
        payload["timestamp_end"] = _parse_dt_optional(payload.get("timestamp_end"))
        payload["direction"] = _enum_value(payload.get("direction") or Direction.UNKNOWN)
        payload.setdefault("tags", [])
        payload.setdefault("src_ip", payload.get("src_ip") or "")
        payload.setdefault("dst_ip", payload.get("dst_ip") or "")
        payload.setdefault("proto", payload.get("proto") or "unknown")
        payload.setdefault("service", payload.get("service") or "")
        payload.setdefault("conn_state", payload.get("conn_state") or "")
        payload.setdefault("history", payload.get("history") or "")
        payload.setdefault("zeek_uid", payload.get("zeek_uid") or "")
        payload.setdefault("raw", payload.get("raw") or "")
        # Ensure totals are non-null ints (K18)
        bo = payload.get("bytes_orig")
        br = payload.get("bytes_resp")
        po = payload.get("pkts_orig")
        pr = payload.get("pkts_resp")
        if payload.get("bytes_total") is None:
            payload["bytes_total"] = coalesce_total(
                int(bo) if bo is not None else None,
                int(br) if br is not None else None,
            )
        else:
            payload["bytes_total"] = int(payload["bytes_total"])
        if payload.get("pkts_total") is None:
            payload["pkts_total"] = coalesce_total(
                int(po) if po is not None else None,
                int(pr) if pr is not None else None,
            )
        else:
            payload["pkts_total"] = int(payload["pkts_total"])
        return cls(**payload)


@dataclass
class Finding:
    finding_id: str
    analysis_id: str
    source_id: str
    detector_id: str
    title: str
    description: str
    severity: str
    confidence: float
    t_start: datetime
    t_end: datetime
    entity_type: str
    entity_id: str
    metrics: dict[str, Any]
    evidence: dict[str, Any]
    flow_ids: list[str]
    flow_count: int
    created_at: datetime
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = _enum_value(self.severity)
        d["entity_type"] = _enum_value(self.entity_type)
        d["t_start"] = self.t_start.astimezone(timezone.utc).isoformat()
        d["t_end"] = self.t_end.astimezone(timezone.utc).isoformat()
        d["created_at"] = self.created_at.astimezone(timezone.utc).isoformat()
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        payload = _filter_fields(cls, data)
        payload["t_start"] = _parse_dt(payload["t_start"])
        payload["t_end"] = _parse_dt(payload["t_end"])
        payload["created_at"] = _parse_dt(payload["created_at"])
        payload["severity"] = _enum_value(payload.get("severity") or Severity.LOW)
        payload["entity_type"] = _enum_value(payload.get("entity_type") or EntityType.GLOBAL)
        payload.setdefault("metrics", {})
        payload.setdefault("evidence", {})
        payload.setdefault("flow_ids", [])
        payload.setdefault("tags", [])
        return cls(**payload)
