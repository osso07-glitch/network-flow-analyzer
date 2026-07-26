"""Core domain helpers (models, ids, codecs)."""

from net_flow_analyzer.core.ids import (
    make_analysis_id,
    make_finding_id,
    make_flow_id,
    make_ingest_id,
    make_parse_job_id,
    make_source_id,
)
from net_flow_analyzer.core.models import (
    AnalysisConfig,
    AnalysisContext,
    AnalysisStatus,
    AnalysisSummary,
    Direction,
    EntityType,
    Finding,
    FlowRecord,
    ParseReport,
    Severity,
    SourceInfo,
    coalesce_total,
)

__all__ = [
    "AnalysisConfig",
    "AnalysisContext",
    "AnalysisStatus",
    "AnalysisSummary",
    "Direction",
    "EntityType",
    "Finding",
    "FlowRecord",
    "ParseReport",
    "Severity",
    "SourceInfo",
    "coalesce_total",
    "make_analysis_id",
    "make_finding_id",
    "make_flow_id",
    "make_ingest_id",
    "make_parse_job_id",
    "make_source_id",
]
