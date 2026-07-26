"""Import — upload/sample flow exports (stub; full UI in later PRs)."""

from ui_common import init_app, page_header

init_app()
page_header("Import", "Upload or pick a sample flow export, then parse to flows")

import streamlit as st

st.info(
    "Import is a **stub** in the scaffold. Later PRs add Zeek/CSV upload, samples, and parse."
)
