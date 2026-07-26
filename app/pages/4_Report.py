"""Report — findings export (stub; full UI in later PRs)."""

from ui_common import init_app, page_header

init_app()
page_header("Report", "Export findings as JSON, CSV, or Markdown")

import streamlit as st

if not st.session_state.get("analysis_id"):
    st.info("No analysis yet. Run detectors on the **Anomalies** page after importing flows.")
    st.page_link("pages/3_Anomalies.py", label="Go to Anomalies", icon="⚠️")
    st.stop()

st.info("Report is a **stub** in the scaffold. Later PRs add Markdown/JSON/CSV export.")
