"""Anomaly detectors and registry."""

from net_flow_analyzer.core.models import AnalysisContext
from net_flow_analyzer.detectors.registry import (
    DetectorFn,
    DetectorSpec,
    ParamKind,
    ParamSpec,
    clear_registry_for_tests,
    detectors_by_category,
    ensure_catalog_loaded,
    get_detector,
    list_detector_ids,
    list_detectors,
    register,
)

__all__ = [
    "AnalysisContext",
    "DetectorFn",
    "DetectorSpec",
    "ParamKind",
    "ParamSpec",
    "clear_registry_for_tests",
    "detectors_by_category",
    "ensure_catalog_loaded",
    "get_detector",
    "list_detector_ids",
    "list_detectors",
    "register",
]
