"""Anomalies — run detectors (stub; full UI in later PRs)."""

from ui_common import init_app, page_header, require_parsed_source

init_app()
page_header("Anomalies", "Explainable rules + stats detectors on parsed flows")

import streamlit as st

if not require_parsed_source():
    st.stop()

st.info(
    "Anomalies is a **stub** in the scaffold. Later PRs add detector forms and findings."
)
