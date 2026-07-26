"""Detector registry: ParamSpec completeness, list order, shell behavior."""

from __future__ import annotations

import pandas as pd
import pytest

from net_flow_analyzer.core.models import AnalysisConfig, AnalysisContext, Finding
from net_flow_analyzer.detectors import (
    DetectorSpec,
    ParamSpec,
    clear_registry_for_tests,
    get_detector,
    list_detector_ids,
    list_detectors,
    register,
)
from net_flow_analyzer.detectors.registry import (
    DETECTOR_ORDER,
    detectors_by_category,
    ensure_catalog_loaded,
)


def _noop_apply(
    df: pd.DataFrame, params: dict, ctx: AnalysisContext
) -> list[Finding]:
    return []


def _sample_params() -> tuple[ParamSpec, ...]:
    return (
        ParamSpec(
            name="window_minutes",
            kind="int",
            label="Window (minutes)",
            default=5,
            min=1,
            max=120,
            help="Sliding window width",
        ),
        ParamSpec(
            name="baseline_mode",
            kind="enum",
            label="Baseline",
            default="leave_one_out",
            options=["leave_one_out", "mad"],
            help="Baseline method",
        ),
        ParamSpec(
            name="z_threshold",
            kind="float",
            label="Z threshold",
            default=3.0,
            min=1,
            max=10,
        ),
    )


def _register_placeholder_catalog() -> None:
    """Register five shell detectors matching design order (apply optional)."""
    clear_registry_for_tests()
    specs = [
        DetectorSpec(
            id="port_scan",
            name="Port scan",
            description="Vertical port scan by source IP",
            category="rule",
            params=(
                ParamSpec("window_minutes", "int", "Window", default=5, min=1, max=120),
                ParamSpec("min_ports", "int", "Min ports", default=20, min=5, max=10000),
                ParamSpec("max_hosts", "int", "Max hosts", default=5, min=1, max=1000),
            ),
            apply=_noop_apply,
        ),
        DetectorSpec(
            id="host_scan",
            name="Host scan",
            description="Horizontal host sweep by source IP",
            category="rule",
            params=(
                ParamSpec("window_minutes", "int", "Window", default=10, min=1, max=240),
                ParamSpec("min_hosts", "int", "Min hosts", default=30, min=5, max=100000),
                ParamSpec("max_ports", "int", "Max ports", default=3, min=1, max=100),
            ),
            apply=_noop_apply,
        ),
        DetectorSpec(
            id="volume_spike",
            name="Volume spike",
            description="Bucket rate spike vs leave-one-out / MAD baseline",
            category="statistical",
            params=(
                ParamSpec("bucket_minutes", "int", "Bucket", default=10, min=1, max=1440),
                ParamSpec("z_threshold", "float", "Z", default=3.0, min=1, max=10),
                ParamSpec(
                    "metric",
                    "enum",
                    "Metric",
                    default="bytes",
                    options=["bytes", "flows"],
                ),
                ParamSpec(
                    "group_by",
                    "enum",
                    "Group by",
                    default="global",
                    options=["global", "src_ip"],
                ),
                ParamSpec(
                    "min_bucket_bytes",
                    "int",
                    "Min bucket bytes",
                    default=10000,
                    min=0,
                    max=10**12,
                ),
                ParamSpec(
                    "min_bucket_flows",
                    "int",
                    "Min bucket flows",
                    default=5,
                    min=1,
                    max=1000000,
                ),
                ParamSpec(
                    "baseline_mode",
                    "enum",
                    "Baseline",
                    default="leave_one_out",
                    options=["leave_one_out", "mad"],
                ),
            ),
            requires_min_flows=None,
            apply=_noop_apply,
        ),
        DetectorSpec(
            id="rare_destination",
            name="Rare destination",
            description="Low-prevalence destination IPs with non-trivial volume",
            category="statistical",
            params=(
                ParamSpec(
                    "max_prevalence",
                    "float",
                    "Max prevalence",
                    default=0.05,
                    min=0.001,
                    max=0.5,
                ),
                ParamSpec("min_flows", "int", "Min flows", default=5, min=1, max=10000),
                ParamSpec(
                    "min_total_flows",
                    "int",
                    "Min total flows",
                    default=100,
                    min=10,
                    max=10000000,
                ),
                ParamSpec("min_bytes", "int", "Min bytes", default=0, min=0, max=10**15),
            ),
            requires_min_flows=100,
            apply=_noop_apply,
        ),
        DetectorSpec(
            id="long_lived",
            name="Long-lived flow",
            description="Flows exceeding duration thresholds",
            category="rule",
            params=(
                ParamSpec(
                    "min_duration_seconds",
                    "float",
                    "Min duration (s)",
                    default=3600.0,
                    min=1,
                    max=10**7,
                ),
            ),
            apply=_noop_apply,
        ),
    ]
    # Register out of order to prove list_detectors reorders
    for spec in reversed(specs):
        register(spec)


def test_paramspec_to_dict_complete():
    p = ParamSpec(
        name="z_threshold",
        kind="float",
        label="Z threshold",
        required=True,
        default=3.0,
        options=None,
        min=1,
        max=10,
        help="Flag threshold",
    )
    d = p.to_dict()
    for key in ("name", "kind", "label", "required", "default", "options", "min", "max", "help"):
        assert key in d
    assert d["name"] == "z_threshold"
    assert d["kind"] == "float"
    assert d["default"] == 3.0


def test_detectorspec_requires_min_flows_not_events():
    spec = DetectorSpec(
        id="rare_destination",
        name="Rare destination",
        description="x",
        category="statistical",
        requires_min_flows=100,
        params=_sample_params(),
    )
    d = spec.to_dict()
    assert "requires_min_flows" in d
    assert d["requires_min_flows"] == 100
    assert "requires_min_events" not in d


def test_list_order_matches_design():
    _register_placeholder_catalog()
    ids = list_detector_ids()
    assert ids == list(DETECTOR_ORDER)
    assert ids == [
        "port_scan",
        "host_scan",
        "volume_spike",
        "rare_destination",
        "long_lived",
    ]


def test_paramspecs_complete_for_catalog():
    _register_placeholder_catalog()
    for did in DETECTOR_ORDER:
        spec = get_detector(did)
        assert spec.name
        assert spec.description
        assert spec.category in ("rule", "statistical")
        assert isinstance(spec.default_enabled, bool)
        d = spec.to_dict()
        assert d["id"] == did
        assert "params" in d
        assert "requires_min_flows" in d
        for p in spec.params:
            assert p.name
            assert p.kind in ("int", "float", "bool", "str", "enum")
            assert p.label
            if p.kind == "enum":
                assert p.options
                assert p.default in p.options


def test_rare_destination_defaults_invariant():
    _register_placeholder_catalog()
    spec = get_detector("rare_destination")
    params = spec.default_params()
    assert params["min_flows"] / params["max_prevalence"] <= params["min_total_flows"]
    assert params["min_total_flows"] == 100
    assert spec.requires_min_flows == 100


def test_volume_spike_defaults():
    _register_placeholder_catalog()
    spec = get_detector("volume_spike")
    p = spec.default_params()
    assert p["baseline_mode"] == "leave_one_out"
    assert p["z_threshold"] == 3.0
    assert p["metric"] == "bytes"
    mode = next(x for x in spec.params if x.name == "baseline_mode")
    assert "mad" in (mode.options or [])
    assert spec.requires_min_flows is None


def test_categories():
    _register_placeholder_catalog()
    rules = detectors_by_category("rule")
    stats = detectors_by_category("statistical")
    assert {d.id for d in rules} == {"port_scan", "host_scan", "long_lived"}
    assert {d.id for d in stats} == {"volume_spike", "rare_destination"}


def test_resolve_params_override():
    _register_placeholder_catalog()
    spec = get_detector("port_scan")
    merged = spec.resolve_params({"min_ports": 50})
    assert merged["min_ports"] == 50
    assert merged["window_minutes"] == 5


def test_analysis_context_from_config():
    cfg = AnalysisConfig(source_id="s1", only_outbound=True, min_flows_for_stats=100)
    ctx = AnalysisContext.from_config(cfg, analysis_id="a1")
    assert ctx.source_id == "s1"
    assert ctx.analysis_id == "a1"
    assert ctx.only_outbound is True
    assert ctx.min_flows_for_stats == 100


def test_clear_registry_and_catalog_loads_stat_detectors():
    from net_flow_analyzer.detectors.registry import _REGISTRY

    clear_registry_for_tests()
    ensure_catalog_loaded()
    # PR8 statistical detectors register on import; PR7 rule modules still optional.
    ids = list_detector_ids()
    assert "volume_spike" in ids
    assert "rare_destination" in ids
    for did in ("volume_spike", "rare_destination"):
        spec = get_detector(did)
        assert spec.apply is not None
        assert spec.category == "statistical"
    assert get_detector("rare_destination").requires_min_flows == 100
    assert get_detector("volume_spike").requires_min_flows is None
    clear_registry_for_tests()
    # Raw registry empty; list_detectors()/ensure_catalog_loaded re-import modules.
    assert _REGISTRY == {}
    ensure_catalog_loaded()
    assert "volume_spike" in list_detector_ids()
    assert "rare_destination" in list_detector_ids()


def test_unknown_detector_raises():
    clear_registry_for_tests()
    try:
        get_detector("does_not_exist")
        raise AssertionError("expected KeyError")
    except KeyError as e:
        assert "does_not_exist" in str(e)


def test_detectors_package_reexports():
    import net_flow_analyzer.detectors as detectors

    for name in (
        "AnalysisContext",
        "DetectorFn",
        "DetectorSpec",
        "ParamKind",
        "ParamSpec",
        "register",
        "list_detectors",
        "ensure_catalog_loaded",
        "clear_registry_for_tests",
    ):
        assert name in detectors.__all__
        assert hasattr(detectors, name)


def test_missing_detector_module_only_is_swallowed():
    """Missing detector package itself is OK; transitive missing deps are not."""
    from net_flow_analyzer.detectors.registry import _is_missing_detector_module

    mod = "net_flow_analyzer.detectors.port_scan"
    assert _is_missing_detector_module(ModuleNotFoundError(mod), mod)
    assert _is_missing_detector_module(
        ModuleNotFoundError("port_scan"),
        mod,
    )
    # Transitive dependency must NOT be treated as "missing detector"
    assert not _is_missing_detector_module(
        ModuleNotFoundError("totally_missing_dep_xyz"),
        mod,
    )


def test_ensure_catalog_reraises_transitive_module_not_found(monkeypatch):
    """If a detector module exists but imports a missing dep, raise."""
    import importlib
    import sys

    from net_flow_analyzer.detectors import registry as reg

    clear_registry_for_tests()
    fake_name = "net_flow_analyzer.detectors.port_scan"

    def boom(name, *args, **kwargs):
        if name == fake_name or (
            hasattr(name, "__name__") and getattr(name, "__name__", None) == fake_name
        ):
            raise ModuleNotFoundError("totally_missing_dep_xyz")
        if isinstance(name, str) and name == fake_name:
            raise ModuleNotFoundError("totally_missing_dep_xyz")
        # fall through for other modules
        raise ModuleNotFoundError(name if isinstance(name, str) else str(name))

    # Only the first detector path matters; patch import_module to fail with dep name
    original_import = importlib.import_module

    def fake_import(name, package=None):
        if name == fake_name:
            err = ModuleNotFoundError("No module named 'totally_missing_dep_xyz'")
            err.name = "totally_missing_dep_xyz"
            raise err
        # Other detector modules: report as missing detector (shell OK)
        if name in reg._DETECTOR_MODULES:
            err = ModuleNotFoundError(f"No module named '{name}'")
            err.name = name
            raise err
        return original_import(name, package=package)

    monkeypatch.setattr(importlib, "import_module", fake_import)
    # Ensure not already loaded
    sys.modules.pop(fake_name, None)

    with pytest.raises(ModuleNotFoundError) as ei:
        ensure_catalog_loaded()
    assert ei.value.name == "totally_missing_dep_xyz"
