"""Home / workspace landing page."""

import streamlit as st

from ui_common import init_app, page_header

init_app()
page_header(
    "Network Flow Analyzer",
    "Local Zeek/CSV flow analysis with explainable anomaly detection",
)

meta = st.session_state.get("source_meta") or {}
parse = st.session_state.get("parse_report") or {}
summary = st.session_state.get("analysis_summary") or {}

col1, col2, col3, col4 = st.columns(4)
col1.metric("Source", meta.get("original_name") or "—")
col2.metric(
    "Flows",
    f"{parse['n_flows']:,}" if parse.get("n_flows") is not None else "—",
)
col3.metric(
    "Unparsed",
    f"{parse['n_unparsed']:,}" if parse.get("n_unparsed") is not None else "—",
)
col4.metric(
    "Findings",
    f"{summary['n_findings']:,}" if summary.get("n_findings") is not None else "—",
)

st.divider()

if st.session_state.get("source_id"):
    st.success(
        f"Loaded **{meta.get('original_name') or st.session_state['source_id']}** "
        f"(`{st.session_state['source_id']}`)."
    )
    c1, c2, c3, c4 = st.columns(4)
    c1.page_link("pages/2_Explore.py", label="Explore flows", icon="🔎")
    c2.page_link("pages/3_Anomalies.py", label="Run detectors", icon="⚠️")
    c3.page_link("pages/4_Report.py", label="Report", icon="📄")
    c4.page_link("pages/1_Import.py", label="Import another", icon="📁")
else:
    st.info("No source loaded yet.")
    st.page_link("pages/1_Import.py", label="Import a flow file", icon="📁")

st.divider()
st.subheader("Workflow")
st.markdown(
    """
1. **Import** — upload Zeek `conn.log` or CSV → parse → canonical flows (Parquet)  
2. **Explore** — top talkers, ports/protocols, bandwidth over time, conversations  
3. **Anomalies** — rules + stats detectors (scans, volume spikes, rare dests, long-lived)  
4. **Report** — download findings as JSON / CSV / Markdown  
"""
)

st.subheader("v0.1 status")
st.markdown(
    """
| PR | Scope | Status |
|----|--------|--------|
| 1 | Scaffold, Docker, multipage app | Done |
| 2 | Domain models, codecs, SQLite meta | Done |
| 3 | Zeek conn.log parser + iputil | Done |
| 4 | Ingest/parse services + samples | Done |
| 5 | Generic CSV flow parser | Done |
| 6 | Stats helpers + detector registry | Done |
| 7 | Rule detectors (port/host scan, long-lived) | Done |
| 8 | Stat detectors (volume spike, rare dest) | Done |
| 9 | Detect pipeline + headless CLI | Done |
| 10 | Explore aggregations + Import/Explore UI | Done |
| 11 | Anomalies/Report UI + MD export | Done |
| **12** | CLI polish + **v0.1.0** | **Done** |
"""
)

st.caption("Design: `docs/design.md` · Local only · binds **127.0.0.1:8504** · no auth")
