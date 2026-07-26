"""Report — export findings JSON/CSV and Markdown/HTML narrative."""

from __future__ import annotations

import streamlit as st

from ui_common import init_app, page_header, require_parsed_source

from net_flow_analyzer.export.findings_export import export_findings
from net_flow_analyzer.services.detect_service import load_analysis_summary, load_findings
from net_flow_analyzer.services.report_service import render_report

init_app()
page_header("Report", "Findings export and narrative report")

if not require_parsed_source():
    st.stop()

analysis_id = st.session_state.get("analysis_id")
summary = st.session_state.get("analysis_summary") or {}

if not analysis_id:
    st.info("No analysis yet. Run detectors on the **Anomalies** page first.")
    st.page_link("pages/3_Anomalies.py", label="Go to Anomalies", icon="⚠️")
    st.stop()

# Refresh summary from disk if needed
disk = load_analysis_summary(analysis_id)
if disk:
    summary = disk.to_dict()
    st.session_state.analysis_summary = summary

st.subheader("Analysis")
c1, c2, c3, c4 = st.columns(4)
c1.metric("Analysis", analysis_id[:20] + ("…" if len(analysis_id) > 20 else ""))
c2.metric("Findings", summary.get("n_findings", 0))
c3.metric("Status", summary.get("status", "—"))
c4.metric("Duration (ms)", summary.get("duration_ms", "—"))

by_sev = summary.get("by_severity") or {}
by_det = summary.get("by_detector") or {}
if by_sev:
    st.caption("By severity: " + ", ".join(f"**{k}**={v}" for k, v in sorted(by_sev.items())))
if by_det:
    st.caption("By detector: " + ", ".join(f"`{k}`={v}" for k, v in sorted(by_det.items())))

st.divider()
st.subheader("Download findings")
b1, b2, b3 = st.columns(3)
with b1:
    if st.button("Prepare JSON"):
        path = export_findings(analysis_id, "json")
        st.session_state["_export_json"] = path.read_bytes()
with b2:
    if st.button("Prepare CSV"):
        path = export_findings(analysis_id, "csv")
        st.session_state["_export_csv"] = path.read_bytes()
with b3:
    if st.button("Prepare Parquet"):
        path = export_findings(analysis_id, "parquet")
        st.session_state["_export_parquet"] = path.read_bytes()

if st.session_state.get("_export_json"):
    st.download_button(
        "Download findings.json",
        data=st.session_state["_export_json"],
        file_name=f"{analysis_id}_findings.json",
        mime="application/json",
    )
if st.session_state.get("_export_csv"):
    st.download_button(
        "Download findings.csv",
        data=st.session_state["_export_csv"],
        file_name=f"{analysis_id}_findings.csv",
        mime="text/csv",
    )
if st.session_state.get("_export_parquet"):
    st.download_button(
        "Download findings.parquet",
        data=st.session_state["_export_parquet"],
        file_name=f"{analysis_id}_findings.parquet",
        mime="application/octet-stream",
    )

st.divider()
st.subheader("Narrative report")
r1, r2 = st.columns(2)
with r1:
    if st.button("Generate Markdown", type="primary"):
        path = render_report(analysis_id, "md", write=True)
        st.session_state["_report_md"] = path.read_text(encoding="utf-8")
        st.success(f"Wrote `{path}`")
with r2:
    if st.button("Generate HTML"):
        path = render_report(analysis_id, "html", write=True)
        st.session_state["_report_html"] = path.read_text(encoding="utf-8")
        st.success(f"Wrote `{path}`")

if st.session_state.get("_report_md"):
    st.download_button(
        "Download report.md",
        data=st.session_state["_report_md"],
        file_name=f"{analysis_id}_report.md",
        mime="text/markdown",
    )
    with st.expander("Markdown preview", expanded=True):
        st.markdown(st.session_state["_report_md"])

if st.session_state.get("_report_html"):
    st.download_button(
        "Download report.html",
        data=st.session_state["_report_html"],
        file_name=f"{analysis_id}_report.html",
        mime="text/html",
    )
    with st.expander("HTML source preview"):
        st.code(st.session_state["_report_html"][:4000], language="html")

# Entity-grouped table
st.divider()
st.subheader("Findings by entity")
try:
    findings = load_findings(analysis_id)
except Exception as exc:  # noqa: BLE001
    st.error(str(exc))
    findings = []

if not findings:
    st.info("No findings to show.")
else:
    from collections import defaultdict

    groups: dict[str, list] = defaultdict(list)
    for f in findings:
        groups[f.entity_id].append(f)
    for entity, flist in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        with st.expander(f"{entity} ({len(flist)})", expanded=False):
            for f in flist:
                st.markdown(f"**[{f.severity}]** {f.title}")
                st.caption(
                    f"`{f.detector_id}` · confidence={f.confidence:.2f} · flows={f.flow_count}"
                )
                st.write(f.description)
