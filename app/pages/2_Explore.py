"""Explore — top talkers, ports, bandwidth, conversations."""

from __future__ import annotations

import streamlit as st

from ui_common import init_app, page_header, require_parsed_source

from net_flow_analyzer.config import PREVIEW_ROWS
from net_flow_analyzer.services.explore_service import (
    LISTENER_FIELD,
    TALKER_FIELD,
    bandwidth_over_time,
    direction_mix,
    filter_flows,
    flow_summary,
    load_explore_frame,
    port_protocol_mix,
    preview_flows,
    top_conversations,
    top_listeners,
    top_talkers,
)

init_app()
page_header(
    "Explore",
    "Top talkers (src_ip / originator), listeners, ports, bandwidth, conversations",
)

if not require_parsed_source():
    st.stop()

source_id = st.session_state["source_id"]

try:
    df = load_explore_frame(source_id)
except Exception as exc:  # noqa: BLE001
    st.error(f"Could not load flows: {exc}")
    st.stop()

summary = flow_summary(df)
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Flows", f"{summary['n_flows']:,}")
c2.metric("Unique src", f"{summary['n_unique_src']:,}")
c3.metric("Unique dst", f"{summary['n_unique_dst']:,}")
c4.metric("Total bytes", f"{summary['sum_bytes']:,}")
c5.metric("Total pkts", f"{summary['sum_pkts']:,}")
if summary.get("t_min"):
    st.caption(f"Time range (UTC): {summary['t_min']} → {summary['t_max']}")

st.info(
    f"**Glossary:** talker = `{TALKER_FIELD}` (Zeek originator) · "
    f"listener = `{LISTENER_FIELD}` (responder). Not always client/server."
)

st.divider()
st.subheader("Filters")
f1, f2, f3, f4 = st.columns(4)
with f1:
    src_q = st.text_input("Src IP (exact or prefix*)", "", help="Trailing * = startswith")
with f2:
    dst_q = st.text_input("Dst IP (exact or prefix*)", "")
with f3:
    protos_available = sorted(
        {str(p) for p in df["proto"].dropna().unique()} if "proto" in df.columns else []
    )
    proto_sel = st.multiselect("Protocol", protos_available, default=[])
with f4:
    dirs_available = sorted(
        {str(d) for d in df["direction"].dropna().unique()}
        if "direction" in df.columns
        else []
    )
    dir_sel = st.multiselect("Direction", dirs_available, default=[])

f5, f6, f7 = st.columns(3)
with f5:
    min_bytes = st.number_input("Min bytes_total", min_value=0, value=0, step=100)
with f6:
    excl_psrc = st.checkbox("Exclude private src", value=False)
with f7:
    excl_pdst = st.checkbox("Exclude private dst", value=False)

filtered = filter_flows(
    df,
    src_ip=src_q or None,
    dst_ip=dst_q or None,
    proto=proto_sel or None,
    direction=dir_sel or None,
    min_bytes=min_bytes if min_bytes > 0 else None,
    exclude_private_src=excl_psrc,
    exclude_private_dst=excl_pdst,
)
st.session_state["filter_state"] = {
    "src_ip": src_q,
    "dst_ip": dst_q,
    "proto": proto_sel,
    "direction": dir_sel,
}
st.caption(f"Showing **{len(filtered):,}** / {len(df):,} flows after filters")

st.divider()
left, right = st.columns(2)
with left:
    st.subheader("Top talkers (src_ip)")
    talkers = top_talkers(filtered, n=15)
    if talkers.empty:
        st.info("No talkers in the current filter.")
    else:
        st.dataframe(talkers, use_container_width=True, hide_index=True)
        chart = talkers.set_index("src_ip")[["bytes_total"]]
        st.bar_chart(chart)

with right:
    st.subheader("Top listeners (dst_ip)")
    listeners = top_listeners(filtered, n=15)
    if listeners.empty:
        st.info("No listeners in the current filter.")
    else:
        st.dataframe(listeners, use_container_width=True, hide_index=True)
        chart = listeners.set_index("dst_ip")[["bytes_total"]]
        st.bar_chart(chart)

st.subheader("Top conversations (src ↔ dst)")
convs = top_conversations(filtered, n=20)
if convs.empty:
    st.info("No conversations to show.")
else:
    st.dataframe(convs, use_container_width=True, hide_index=True)

st.divider()
mix_left, mix_right = st.columns(2)
mix = port_protocol_mix(filtered, n_ports=15)
with mix_left:
    st.subheader("Port mix (dst_port)")
    ports = mix["ports"]
    if ports.empty:
        st.info("No ports.")
    else:
        st.dataframe(ports, use_container_width=True, hide_index=True)
        if "dst_port" in ports.columns and "count" in ports.columns:
            st.bar_chart(ports.set_index("dst_port")["count"])
with mix_right:
    st.subheader("Protocol mix")
    protos = mix["protocols"]
    if protos.empty:
        st.info("No protocols.")
    else:
        st.dataframe(protos, use_container_width=True, hide_index=True)
        if "proto" in protos.columns and "count" in protos.columns:
            st.bar_chart(protos.set_index("proto")["count"])

dirs = direction_mix(filtered)
if not dirs.empty:
    st.subheader("Direction mix")
    st.dataframe(dirs, use_container_width=True, hide_index=True)

st.subheader("Bandwidth over time")
bucket_min = st.slider("Bucket minutes", min_value=1, max_value=60, value=10)
series = bandwidth_over_time(filtered, bucket_minutes=bucket_min)
if series.empty:
    st.info("No bandwidth series to chart.")
else:
    chart_df = series.set_index("bucket")[["bytes_total"]]
    st.line_chart(chart_df)
    with st.expander("Bandwidth table"):
        st.dataframe(series, use_container_width=True, hide_index=True)

st.subheader(f"Flow preview (first {PREVIEW_ROWS:,} rows)")
preview = preview_flows(filtered, limit=PREVIEW_ROWS)
cols = [
    c
    for c in [
        "timestamp",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "proto",
        "service",
        "duration",
        "bytes_total",
        "bytes_orig",
        "bytes_resp",
        "pkts_total",
        "conn_state",
        "direction",
        "flow_id",
    ]
    if c in preview.columns
]
other = [c for c in preview.columns if c not in cols]
st.dataframe(preview[cols + other], use_container_width=True, hide_index=True)

st.page_link("pages/3_Anomalies.py", label="Run anomaly detectors", icon="⚠️")
