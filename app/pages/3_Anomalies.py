"""Anomalies — ParamSpec-driven detector forms + run_analysis."""

from __future__ import annotations

from typing import Any

import pandas as pd
import streamlit as st

from ui_common import init_app, page_header, require_parsed_source

from net_flow_analyzer.core.models import AnalysisConfig
from net_flow_analyzer.detectors import list_detectors
from net_flow_analyzer.detectors.registry import ParamSpec
from net_flow_analyzer.services.detect_service import load_findings, run_analysis


def _render_param(detector_id: str, p: ParamSpec) -> Any:
    key = f"param_{detector_id}_{p.name}"
    label = p.label or p.name
    help_ = p.help or None
    if p.kind == "bool":
        return st.checkbox(label, value=bool(p.default), key=key, help=help_)
    if p.kind == "enum":
        options = p.options or [str(p.default)]
        default = str(p.default) if p.default is not None else options[0]
        idx = options.index(default) if default in options else 0
        return st.selectbox(label, options=options, index=idx, key=key, help=help_)
    if p.kind == "int":
        min_v = int(p.min) if p.min is not None else 0
        max_v = int(p.max) if p.max is not None else 1_000_000
        default = int(p.default) if p.default is not None else min_v
        return st.number_input(
            label, min_value=min_v, max_value=max_v, value=default, step=1, key=key, help=help_
        )
    if p.kind == "float":
        min_v = float(p.min) if p.min is not None else 0.0
        max_v = float(p.max) if p.max is not None else 1_000_000.0
        default = float(p.default) if p.default is not None else min_v
        return st.number_input(
            label,
            min_value=min_v,
            max_value=max_v,
            value=default,
            key=key,
            help=help_,
        )
    return st.text_input(label, value=str(p.default or ""), key=key, help=help_)


init_app()
page_header("Anomalies", "Enable detectors, tune parameters, run analysis")

if not require_parsed_source():
    st.stop()

source_id = st.session_state["source_id"]
meta = st.session_state.get("source_meta") or {}
parse = st.session_state.get("parse_report") or {}

st.caption(
    f"Source `{source_id}` · flows={parse.get('n_flows', '—')} · "
    f"file={meta.get('original_name', '—')}"
)

# ── Global analysis settings ──────────────────────────────────────────────
st.subheader("Analysis settings")
g1, g2, g3, g4 = st.columns(4)
with g1:
    min_flows_for_stats = st.number_input(
        "Min flows for stats",
        min_value=1,
        max_value=1_000_000,
        value=50,
        help="Service floor for statistical detectors without Spec-level requires_min_flows",
    )
with g2:
    exclude_private_src = st.checkbox("Exclude private src IPs", value=False)
with g3:
    exclude_private_dst = st.checkbox("Exclude private dst IPs", value=False)
with g4:
    only_outbound = st.checkbox("Only outbound/external", value=False)

st.divider()
st.subheader("Detectors")
st.caption("Toggles and params are generated from the detector registry (ParamSpec).")

detectors = list_detectors()
enabled: dict[str, bool] = {}
param_values: dict[str, dict[str, Any]] = {}

for category in ("rule", "statistical"):
    group = [d for d in detectors if d.category == category]
    if not group:
        continue
    st.markdown(f"**{category.title()}**")
    for spec in group:
        with st.expander(
            f"{spec.name} (`{spec.id}`)",
            expanded=spec.default_enabled and category == "rule",
        ):
            st.write(spec.description)
            if spec.requires_min_flows is not None:
                st.caption(f"Requires ≥ {spec.requires_min_flows} flows on filtered frame")
            en_key = f"det_en_{spec.id}"
            if en_key not in st.session_state:
                st.session_state[en_key] = spec.default_enabled
            enabled[spec.id] = st.checkbox(
                "Enabled",
                value=st.session_state[en_key],
                key=en_key,
            )
            pvals: dict[str, Any] = {}
            for p in spec.params:
                pvals[p.name] = _render_param(spec.id, p)
            param_values[spec.id] = pvals

st.divider()
run = st.button("Run analysis", type="primary")
if run:
    detector_ids = [did for did, on in enabled.items() if on]
    if not detector_ids:
        st.error("Enable at least one detector.")
    else:
        config = AnalysisConfig(
            source_id=source_id,
            detector_ids=detector_ids,
            params={did: param_values[did] for did in detector_ids},
            min_flows_for_stats=int(min_flows_for_stats),
            exclude_private_src=bool(exclude_private_src),
            exclude_private_dst=bool(exclude_private_dst),
            only_outbound=bool(only_outbound),
        )
        try:
            with st.spinner("Running detectors…"):
                summary = run_analysis(source_id, config)
            st.session_state.analysis_id = summary.analysis_id
            st.session_state.analysis_summary = summary.to_dict()
            st.session_state.findings_path = summary.findings_path
            st.success(
                f"Analysis **{summary.analysis_id}**: {summary.n_findings} finding(s) "
                f"in {summary.duration_ms} ms · status={summary.status}"
            )
            if summary.warnings:
                st.warning("; ".join(summary.warnings))
        except Exception as exc:  # noqa: BLE001
            st.exception(exc)

summary = st.session_state.get("analysis_summary") or {}
analysis_id = st.session_state.get("analysis_id")
if analysis_id and summary:
    st.divider()
    st.subheader("Findings")
    m1, m2, m3 = st.columns(3)
    m1.metric("Findings", summary.get("n_findings", 0))
    m2.metric("Status", summary.get("status", "—"))
    m3.metric("Duration (ms)", summary.get("duration_ms", "—"))

    by_sev = summary.get("by_severity") or {}
    by_det = summary.get("by_detector") or {}
    if by_sev:
        st.caption("By severity: " + ", ".join(f"**{k}**={v}" for k, v in sorted(by_sev.items())))
    if by_det:
        st.caption("By detector: " + ", ".join(f"`{k}`={v}" for k, v in sorted(by_det.items())))

    try:
        findings = load_findings(analysis_id)
    except Exception as exc:  # noqa: BLE001
        st.error(str(exc))
        findings = []

    if findings:
        rows = [
            {
                "severity": f.severity,
                "detector": f.detector_id,
                "title": f.title,
                "entity": f.entity_id,
                "confidence": f.confidence,
                "t_start": f.t_start.isoformat() if f.t_start else "",
                "t_end": f.t_end.isoformat() if f.t_end else "",
                "flow_count": f.flow_count,
                "finding_id": f.finding_id,
            }
            for f in findings
        ]
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

        st.subheader("Evidence drill-down")
        labels = {f"{f.finding_id}: [{f.severity}] {f.title}": f for f in findings}
        pick = st.selectbox("Finding", list(labels.keys()))
        if pick:
            f = labels[pick]
            st.markdown(f"**{f.title}**")
            st.write(f.description)
            c1, c2 = st.columns(2)
            with c1:
                st.json(f.metrics)
            with c2:
                st.json(f.evidence)
            if f.flow_ids:
                st.caption(f"Sample flow_ids (of {f.flow_count})")
                st.code("\n".join(f.flow_ids[:20]))
    else:
        st.info("No findings for this analysis.")

    st.page_link("pages/4_Report.py", label="Open Report / export", icon="📄")
