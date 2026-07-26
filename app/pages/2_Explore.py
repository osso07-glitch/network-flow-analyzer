"""Explore — top talkers, ports, bandwidth (stub; full UI in later PRs)."""

from ui_common import init_app, page_header, require_parsed_source

init_app()
page_header("Explore", "Top talkers, port/protocol mix, bandwidth, conversations")

import streamlit as st

if not require_parsed_source():
    st.stop()

st.info("Explore is a **stub** in the scaffold. Later PRs add flow charts and tables.")
