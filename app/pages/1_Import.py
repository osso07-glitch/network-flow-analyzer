"""Import — upload/sample flow exports, size guidance, parse, ParseReport."""

from __future__ import annotations

import importlib
from pathlib import Path

import streamlit as st

# Streamlit multipage can keep a stale ui_common in sys.modules after code updates.
import ui_common as _ui_common

importlib.reload(_ui_common)
from ui_common import init_app, page_header, set_active_source  # noqa: E402

from net_flow_analyzer.config import SAMPLES_DIR, UPLOADS_DIR
from net_flow_analyzer.services.ingest_service import (
    assess_source_size,
    list_sample_logs,
    store_upload,
)
from net_flow_analyzer.services.parse_service import load_sample, parse_source

init_app()
page_header("Import", "Upload or pick a sample flow export, then parse to flows")

# --- availability of CSV mapped parser (PR5 soft dependency) ---
_CSV_AVAILABLE = False
try:
    from net_flow_analyzer.parsers import (  # noqa: F401
        CSV_MAPPED_PARSER_ID,
        DEFAULT_ALIASES,
        build_default_column_map,
        sniff_delimiter,
    )

    _CSV_AVAILABLE = True
except ImportError:
    CSV_MAPPED_PARSER_ID = "csv_mapped_v1"  # type: ignore[misc,assignment]
    DEFAULT_ALIASES = {}  # type: ignore[misc,assignment]


PARSER_OPTIONS = [
    "auto",
    "zeek_conn_tsv_v1",
    "zeek_conn_json_v1",
]
if _CSV_AVAILABLE:
    PARSER_OPTIONS.append(CSV_MAPPED_PARSER_ID)

# Canonical fields exposed as CSV map dropdowns (minimal, not a schema wizard).
_CSV_MAP_FIELDS = (
    "timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "proto",
    "bytes_orig",
    "bytes_resp",
    "bytes_total",
    "duration",
    "conn_state",
)

# ---------------------------------------------------------------------------
# 1. Primary CTA: load sample (K21)
# ---------------------------------------------------------------------------
st.subheader("1. Load sample fixture (recommended)")
st.caption("Primary CTA — works offline and in CI. Parses automatically (`parse=True`).")

samples = list_sample_logs()
if not samples:
    samples = sorted(SAMPLES_DIR.glob("*.*")) if SAMPLES_DIR.is_dir() else []
    samples = [p for p in samples if p.suffix.lower() in {".log", ".json", ".jsonl", ".csv"}]

if samples:
    labels = [p.name for p in samples]
    # Prefer a mixed/portscan demo when present
    default_idx = 0
    for preferred in ("zeek_conn_portscan.log", "zeek_conn_mixed.json", "csv_flows_sample.csv"):
        if preferred in labels:
            default_idx = labels.index(preferred)
            break
    sample_choice = st.selectbox("Built-in sample", labels, index=default_idx)
    if st.button("Load sample & parse", type="primary", key="load_sample_btn"):
        try:
            with st.spinner(f"Loading and parsing `{sample_choice}`…"):
                info, report = load_sample(sample_choice, parse=True)  # type: ignore[misc]
            set_active_source(info.to_dict(), report.to_dict())
            st.success(
                f"Parsed **{report.n_flows:,}** flows "
                f"({report.n_unparsed:,} unparsed) · `{info.source_id}`"
            )
            st.rerun()
        except Exception as exc:  # noqa: BLE001
            st.exception(exc)
else:
    st.info("No sample logs found under data/samples/.")

st.divider()

# ---------------------------------------------------------------------------
# 2. Upload / path
# ---------------------------------------------------------------------------
st.subheader("2. Upload or path")
tab_upload, tab_path = st.tabs(["Upload file", "Path on disk"])

work_path: Path | None = None
original_name: str | None = None
upload_bytes: bytes | None = None

with tab_upload:
    uploaded = st.file_uploader(
        "Zeek conn.log / JSON / CSV flow export",
        type=["log", "txt", "json", "jsonl", "csv"],
        help="Zeek TSV/JSON primary; CSV with column mapping secondary.",
    )
    if uploaded is not None:
        UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
        dest = UPLOADS_DIR / uploaded.name
        data = uploaded.getvalue()
        dest.write_bytes(data)
        work_path = dest
        original_name = uploaded.name
        upload_bytes = data
        st.caption(f"Saved to `{dest}`")

with tab_path:
    path_str = st.text_input("Absolute or relative path", placeholder="/path/to/conn.log")
    if path_str:
        p = Path(path_str).expanduser()
        if p.is_file():
            work_path = p
            original_name = p.name
            try:
                upload_bytes = p.read_bytes()[:65536]
            except OSError:
                upload_bytes = None
        else:
            st.error(f"File not found: {p}")

st.divider()
st.subheader("Parse options")

c1, c2 = st.columns(2)
with c1:
    tz_name = st.selectbox(
        "Timezone for naive timestamps",
        options=["UTC", "America/New_York", "America/Los_Angeles", "Europe/London", "Europe/Berlin"],
        index=0,
    )
with c2:
    parser_choice = st.selectbox("Parser", options=PARSER_OPTIONS, index=0)

column_map: dict[str, str] | None = None

if _CSV_AVAILABLE and (
    parser_choice in (CSV_MAPPED_PARSER_ID, "csv", "csv_mapped")
    or (
        work_path is not None
        and work_path.suffix.lower() == ".csv"
        and parser_choice == "auto"
    )
):
    st.markdown("**CSV column map** (optional overrides; aliases auto-fill)")
    st.caption(
        "Minimal dropdowns — not a full schema wizard. Leave blank to use default aliases."
    )
    headers: list[str] = []
    if work_path is not None and work_path.is_file():
        try:
            text = work_path.read_text(encoding="utf-8", errors="replace")
            first = next((ln for ln in text.splitlines() if ln.strip()), "")
            delim = sniff_delimiter(first)
            headers = [h.strip() for h in first.split(delim) if h.strip()]
        except OSError:
            headers = []
    auto_map = build_default_column_map(headers) if headers else {}
    if headers:
        st.caption(f"Detected headers: {', '.join(headers[:16])}{'…' if len(headers) > 16 else ''}")
    header_options = ["(auto / none)"] + headers if headers else ["(auto / none)"]
    map_cols = st.columns(3)
    built: dict[str, str] = {}
    for i, field in enumerate(_CSV_MAP_FIELDS):
        with map_cols[i % 3]:
            default = auto_map.get(field)
            if default and default in header_options:
                idx = header_options.index(default)
            else:
                idx = 0
            choice = st.selectbox(
                field,
                options=header_options,
                index=idx,
                key=f"csv_map_{field}",
            )
            if choice and choice != "(auto / none)":
                built[field] = choice
    # Always pass at least alias auto-fill when CSV is selected
    column_map = built or (auto_map if auto_map else None)

if work_path is not None:
    size = assess_source_size(work_path)
    level = size["level"]
    if level == "too_large":
        st.error(size["message"])
        confirm_big = False
    elif level == "very_large":
        st.warning(size["message"])
        confirm_big = st.checkbox("I understand — parse this large file anyway")
    elif level == "large":
        st.warning(size["message"])
        confirm_big = True
    else:
        st.success(size["message"])
        confirm_big = True

    run = st.button("Ingest & parse", type="primary", disabled=level == "too_large")
    if run:
        if level == "very_large" and not confirm_big:
            st.error("Confirm the large-file checkbox to continue.")
        else:
            try:
                with st.spinner("Ingesting…"):
                    info = store_upload(
                        work_path,
                        original_name=original_name,
                        column_map=column_map,
                        tz_name=tz_name,
                    )
                with st.spinner("Parsing…"):
                    report = parse_source(
                        info.source_id,
                        parser_id=None if parser_choice == "auto" else parser_choice,
                        column_map=column_map,
                        tz_name=tz_name,
                    )
                set_active_source(info.to_dict(), report.to_dict())
                st.success(
                    f"Parsed **{report.n_flows:,}** flows "
                    f"({report.n_unparsed:,} unparsed) · `{info.source_id}`"
                )
                st.rerun()
            except Exception as exc:  # noqa: BLE001
                st.exception(exc)

# ---------------------------------------------------------------------------
# Active source / ParseReport
# ---------------------------------------------------------------------------
st.divider()
st.subheader("Active source")
meta = st.session_state.get("source_meta") or {}
report = st.session_state.get("parse_report") or {}
if not meta:
    st.info("No source active yet. Load a sample above to get started.")
else:
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("File", meta.get("original_name") or "—")
    m2.metric("Flows", f"{report['n_flows']:,}" if report.get("n_flows") is not None else "—")
    m3.metric(
        "Unparsed",
        f"{report['n_unparsed']:,}" if report.get("n_unparsed") is not None else "—",
    )
    rate = report.get("unparsed_rate")
    m4.metric("Unparsed rate", f"{rate:.1%}" if rate is not None else "—")

    if report.get("warnings"):
        st.warning("Warnings: " + "; ".join(str(w) for w in report["warnings"]))

    st.caption(
        f"source_id=`{meta.get('source_id')}` · parser=`{report.get('parser_id')}` · "
        f"sha256=`{(report.get('flows_sha256') or '')[:16]}…` · "
        f"duration={report.get('duration_ms')} ms"
    )

    samples_u = report.get("unparsed_samples") or []
    if samples_u:
        with st.expander(f"Unparsed samples ({len(samples_u)})"):
            st.dataframe(samples_u, use_container_width=True)

    c1, c2 = st.columns(2)
    c1.page_link("pages/2_Explore.py", label="Explore flows", icon="🔎")
    c2.page_link("pages/3_Anomalies.py", label="Run detectors", icon="⚠️")
