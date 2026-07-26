"""Shared Streamlit chrome. Keep logic thin — services live in the package."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import streamlit as st

__all__ = [
    "init_app",
    "page_header",
    "require_parsed_source",
    "require_source",
    "set_active_source",
]

# Ensure `src/` is importable when running `streamlit run app/Home.py` without install.
_SRC = Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))


def _missing_dep_page(missing: str) -> None:
    st.set_page_config(page_title="Network Flow Analyzer — setup", page_icon="🌐")
    st.error(f"Missing dependency: **{missing}**")
    st.code(sys.executable, language="text")
    st.markdown(
        """
Streamlit is using the Python above, which does not have the package installed
(common when **Anaconda**, system Python, and a project `.venv` get mixed).

### Recommended fix

```bash
cd /path/to/network-flow-analyzer
chmod +x run.sh
./run.sh
```

### Or install into *this* interpreter

```bash
python -m pip install -e ".[dev]"
python -m streamlit run app/Home.py
```

Stop the old Streamlit process (Ctrl+C) before restarting.
"""
    )
    st.stop()


try:
    import pandas as _pandas  # noqa: F401
    from net_flow_analyzer import __version__
    from net_flow_analyzer.config import ensure_runtime_dirs
except ModuleNotFoundError as exc:
    _missing_dep_page(getattr(exc, "name", None) or str(exc))


def init_app() -> None:
    """Page config + runtime dirs + session defaults. Call once per page."""
    st.set_page_config(
        page_title="Network Flow Analyzer",
        page_icon="🌐",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    ensure_runtime_dirs()
    _ensure_session_defaults()
    _render_sidebar()


def _ensure_session_defaults() -> None:
    defaults = {
        "source_id": None,
        "source_meta": None,
        "parse_report": None,
        "flows_path": None,
        "filter_state": {
            "time_start": None,
            "time_end": None,
            "src_ip": "",
            "dst_ip": "",
            "proto": [],
            "direction": [],
        },
        "analysis_id": None,
        "analysis_summary": None,
        "findings_path": None,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def set_active_source(
    source_meta: dict[str, Any],
    parse_report: dict[str, Any] | None = None,
) -> None:
    """Update session after successful ingest/parse."""
    st.session_state.source_id = source_meta.get("source_id")
    st.session_state.source_meta = source_meta
    st.session_state.parse_report = parse_report
    st.session_state.flows_path = (parse_report or {}).get("flows_path")
    # re-parse invalidates prior analysis view
    st.session_state.analysis_id = None
    st.session_state.analysis_summary = None
    st.session_state.findings_path = None


def require_source() -> bool:
    """Return True if a source is loaded; otherwise show info and False."""
    if st.session_state.get("source_id"):
        return True
    st.info("No source loaded. Go to **Import** to upload a flow export.")
    st.page_link("pages/1_Import.py", label="Import a flow file", icon="📁")
    return False


def require_parsed_source() -> bool:
    if not require_source():
        return False
    if not st.session_state.get("parse_report"):
        st.warning("Source loaded but not parsed yet. Run parse on the Import page.")
        st.page_link("pages/1_Import.py", label="Go to Import", icon="📁")
        return False
    return True


def _render_sidebar() -> None:
    source_id = st.session_state.get("source_id") or "(none)"
    meta = st.session_state.get("source_meta") or {}
    summary = st.session_state.get("analysis_summary") or {}
    parse = st.session_state.get("parse_report") or {}

    st.sidebar.markdown(f"**Network Flow Analyzer** `v{__version__}`")
    st.sidebar.caption("Local · flows · rules + stats")
    st.sidebar.divider()
    st.sidebar.markdown("**Workspace**")
    st.sidebar.write(f"Source: `{source_id}`")
    if meta.get("original_name"):
        st.sidebar.write(f"File: **{meta['original_name']}**")
    if parse.get("n_flows") is not None:
        st.sidebar.write(f"Flows: **{parse['n_flows']:,}**")
        unp = parse.get("n_unparsed")
        if unp is not None:
            st.sidebar.write(f"Unparsed: **{unp:,}**")
    if summary.get("n_findings") is not None:
        st.sidebar.write(f"Findings: **{summary['n_findings']:,}**")
    if summary.get("status") == "stale":
        st.sidebar.warning("Analysis may be stale (flows re-parsed)")
    st.sidebar.divider()
    st.sidebar.caption(f"v{__version__} · local · no auth")


def page_header(title: str, subtitle: str | None = None) -> None:
    st.title(title)
    if subtitle:
        st.caption(subtitle)
