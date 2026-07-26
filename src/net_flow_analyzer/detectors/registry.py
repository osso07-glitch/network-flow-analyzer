"""Detector catalog: ParamSpec + DetectorSpec registry (sec-log shape)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Literal

import pandas as pd

from net_flow_analyzer.core.models import AnalysisContext, Finding

# Re-export for detectors package consumers (design: registry owns the surface).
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

ParamKind = Literal["int", "float", "bool", "str", "enum"]

DetectorFn = Callable[[pd.DataFrame, dict[str, Any], AnalysisContext], list[Finding]]

# Stable UI/CLI order (design summary table).
DETECTOR_ORDER = (
    "port_scan",
    "host_scan",
    "volume_spike",
    "rare_destination",
    "long_lived",
)

# Modules that register via side-effect at import (PR7/PR8).
_DETECTOR_MODULES = (
    "net_flow_analyzer.detectors.port_scan",
    "net_flow_analyzer.detectors.host_scan",
    "net_flow_analyzer.detectors.volume_spike",
    "net_flow_analyzer.detectors.rare_destination",
    "net_flow_analyzer.detectors.long_lived",
)


@dataclass(frozen=True)
class ParamSpec:
    name: str
    kind: ParamKind
    label: str
    required: bool = True
    default: Any = None
    options: list[str] | None = None
    min: float | int | None = None
    max: float | int | None = None
    help: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "label": self.label,
            "required": self.required,
            "default": self.default,
            "options": self.options,
            "min": self.min,
            "max": self.max,
            "help": self.help,
        }


@dataclass(frozen=True)
class DetectorSpec:
    id: str
    name: str
    description: str
    category: str  # rule | statistical
    params: tuple[ParamSpec, ...] = ()
    default_enabled: bool = True
    requires_min_flows: int | None = None
    apply: DetectorFn | None = field(default=None, compare=False, hash=False, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "category": self.category,
            "default_enabled": self.default_enabled,
            "requires_min_flows": self.requires_min_flows,
            "params": [p.to_dict() for p in self.params],
            "has_apply": self.apply is not None,
        }

    def default_params(self) -> dict[str, Any]:
        return {p.name: p.default for p in self.params}

    def resolve_params(self, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
        merged = self.default_params()
        if overrides:
            merged.update(overrides)
        return merged


_REGISTRY: dict[str, DetectorSpec] = {}
_LOADED = False


def register(spec: DetectorSpec) -> DetectorSpec:
    _REGISTRY[spec.id] = spec
    return spec


def get_detector(detector_id: str) -> DetectorSpec:
    ensure_catalog_loaded()
    if detector_id not in _REGISTRY:
        raise KeyError(f"Unknown detector_id: {detector_id}")
    return _REGISTRY[detector_id]


def list_detectors() -> list[DetectorSpec]:
    ensure_catalog_loaded()
    by_id = dict(_REGISTRY)
    ordered = [by_id[i] for i in DETECTOR_ORDER if i in by_id]
    rest = [d for i, d in by_id.items() if i not in DETECTOR_ORDER]
    return ordered + rest


def list_detector_ids() -> list[str]:
    return [d.id for d in list_detectors()]


def detectors_by_category(category: str) -> list[DetectorSpec]:
    return [d for d in list_detectors() if d.category == category]


def _is_missing_detector_module(err: ModuleNotFoundError, module_name: str) -> bool:
    """True only when the missing module is the detector itself (not a dep)."""
    missing = err.name
    if missing is None:
        # Fallback: match message when name is unset
        msg = str(err)
        return module_name in msg or module_name.rsplit(".", 1)[-1] in msg
    if missing == module_name:
        return True
    # e.g. missing="port_scan" while importing net_flow_analyzer.detectors.port_scan
    if module_name == missing or module_name.endswith("." + missing):
        return True
    return False


def ensure_catalog_loaded() -> None:
    """Import (or reload) detector modules so registration side-effects run.

    Missing detector modules (not yet implemented) are skipped so the
    registry shell works with an empty catalog until PR7/PR8 land.
    Transitive ModuleNotFoundError inside an existing detector module is
    re-raised so typos/missing deps surface instead of a silent empty catalog.
    """
    global _LOADED
    if _REGISTRY:
        return
    import importlib
    import sys

    for name in _DETECTOR_MODULES:
        try:
            if name in sys.modules:
                # Reload re-runs register() after clear_registry_for_tests()
                importlib.reload(sys.modules[name])
            else:
                importlib.import_module(name)
        except ModuleNotFoundError as e:
            if _is_missing_detector_module(e, name):
                # Detector modules arrive in PR7/PR8
                continue
            raise
    _LOADED = True


def clear_registry_for_tests() -> None:
    """Test helper — clears registry so ensure_catalog_loaded reloads modules."""
    global _LOADED
    _REGISTRY.clear()
    _LOADED = False
