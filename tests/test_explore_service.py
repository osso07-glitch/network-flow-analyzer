"""Explore service unit tests (synthetic frame; no Streamlit)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pandas as pd

from net_flow_analyzer.services.explore_service import (
    bandwidth_over_time,
    filter_flows,
    flow_summary,
    port_protocol_mix,
    preview_flows,
    top_conversations,
    top_listeners,
    top_talkers,
)


def _synthetic_flows() -> pd.DataFrame:
    """Deterministic flow frame: mixed talkers, ports, protos, buckets."""
    base = datetime(2026, 3, 12, 3, 0, 0, tzinfo=timezone.utc)
    rows = []
    # Heavy talker 10.0.0.1 → two listeners
    for i in range(10):
        rows.append(
            {
                "flow_id": f"f{i}",
                "timestamp": base + timedelta(minutes=i * 3),
                "src_ip": "10.0.0.1",
                "dst_ip": "203.0.113.50" if i < 6 else "198.51.100.2",
                "src_port": 40000 + i,
                "dst_port": 443 if i < 7 else 80,
                "proto": "tcp" if i < 8 else "udp",
                "bytes_total": 1000 * (i + 1),
                "pkts_total": 10 * (i + 1),
                "direction": "outbound",
                "is_private_src": True,
                "is_private_dst": False,
                "conn_state": "SF",
            }
        )
    # Secondary talker
    for i in range(5):
        rows.append(
            {
                "flow_id": f"g{i}",
                "timestamp": base + timedelta(minutes=30 + i * 2),
                "src_ip": "203.0.113.9",
                "dst_ip": "10.0.0.20",
                "src_port": 50000 + i,
                "dst_port": 22,
                "proto": "tcp",
                "bytes_total": 100,
                "pkts_total": 2,
                "direction": "inbound",
                "is_private_src": False,
                "is_private_dst": True,
                "conn_state": "S0",
            }
        )
    return pd.DataFrame(rows)


def test_flow_summary_kpis():
    df = _synthetic_flows()
    s = flow_summary(df)
    assert s["n_flows"] == 15
    assert s["n_unique_src"] == 2
    assert s["n_unique_dst"] == 3
    assert s["sum_bytes"] == sum(1000 * (i + 1) for i in range(10)) + 5 * 100
    assert s["t_min"] is not None
    assert s["t_max"] is not None


def test_flow_summary_empty():
    s = flow_summary(pd.DataFrame())
    assert s["n_flows"] == 0
    assert s["sum_bytes"] == 0
    assert s["t_min"] is None


def test_top_talkers_are_originators():
    df = _synthetic_flows()
    talkers = top_talkers(df, n=5)
    assert not talkers.empty
    assert list(talkers.columns) == ["src_ip", "bytes_total", "flows"]
    # 10.0.0.1 has far more bytes than 203.0.113.9
    assert talkers.iloc[0]["src_ip"] == "10.0.0.1"
    assert int(talkers.iloc[0]["flows"]) == 10
    assert int(talkers.iloc[0]["bytes_total"]) == sum(1000 * (i + 1) for i in range(10))


def test_top_listeners_are_responders():
    df = _synthetic_flows()
    listeners = top_listeners(df, n=5)
    assert "dst_ip" in listeners.columns
    # Ranking is by sum(bytes_total): later flows to 198.51.100.2 are heavier
    # (7k+8k+9k+10k = 34k) than the first six to 203.0.113.50 (21k).
    assert listeners.iloc[0]["dst_ip"] == "198.51.100.2"
    assert set(listeners["dst_ip"]) >= {"203.0.113.50", "198.51.100.2", "10.0.0.20"}


def test_top_conversations():
    df = _synthetic_flows()
    convs = top_conversations(df, n=10)
    assert {"src_ip", "dst_ip", "bytes_total", "flows"}.issubset(convs.columns)
    assert len(convs) >= 2
    top = convs.iloc[0]
    assert top["src_ip"] == "10.0.0.1"
    assert top["dst_ip"] == "198.51.100.2"
    # Heaviest conversation is the second src→dst pair by bytes
    assert int(top["flows"]) == 4


def test_port_protocol_mix():
    df = _synthetic_flows()
    mix = port_protocol_mix(df, n_ports=5)
    assert not mix["ports"].empty
    assert mix["ports"].iloc[0]["dst_port"] in ("443", "80", 443, 80) or str(
        mix["ports"].iloc[0]["dst_port"]
    ) == "443"
    assert not mix["protocols"].empty
    protos = set(mix["protocols"]["proto"].astype(str))
    assert "tcp" in protos


def test_bandwidth_over_time_epoch_aligned():
    df = _synthetic_flows()
    series = bandwidth_over_time(df, bucket_minutes=10)
    assert not series.empty
    assert {"bucket", "bytes_total", "flows"}.issubset(series.columns)
    assert int(series["bytes_total"].sum()) == int(
        pd.to_numeric(df["bytes_total"]).sum()
    )
    assert int(series["flows"].sum()) == len(df)
    # Buckets should be timezone-aware UTC
    assert series["bucket"].dt.tz is not None


def test_bandwidth_known_instant_alignment():
    """03:00–03:09 → bucket 03:00; 03:10 → next bucket (origin=epoch)."""
    base = datetime(2026, 3, 12, 3, 0, 0, tzinfo=timezone.utc)
    rows = [
        {
            "timestamp": base + timedelta(minutes=m),
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "bytes_total": 100,
            "proto": "tcp",
        }
        for m in (0, 5, 9, 10, 15)
    ]
    df = pd.DataFrame(rows)
    series = bandwidth_over_time(df, bucket_minutes=10)
    # Two buckets: 03:00 (3 flows) and 03:10 (2 flows)
    assert len(series) == 2
    assert int(series.iloc[0]["flows"]) == 3
    assert int(series.iloc[1]["flows"]) == 2
    assert int(series.iloc[0]["bytes_total"]) == 300


def test_filter_flows_ip_exact_and_prefix():
    df = _synthetic_flows()
    exact = filter_flows(df, src_ip="10.0.0.1")
    assert len(exact) == 10
    assert (exact["src_ip"] == "10.0.0.1").all()

    prefix = filter_flows(df, src_ip="10.0.*")
    assert len(prefix) == 10

    no_match = filter_flows(df, src_ip="192.0.2.1")
    assert len(no_match) == 0


def test_filter_flows_proto_direction_min_bytes_private():
    df = _synthetic_flows()
    tcp = filter_flows(df, proto="tcp")
    assert len(tcp) == 13  # 8+5 tcp from first block? wait 8 tcp + 5 = 13; 2 udp

    outbound = filter_flows(df, direction=["outbound"])
    assert len(outbound) == 10

    big = filter_flows(df, min_bytes=5000)
    assert (pd.to_numeric(big["bytes_total"]) >= 5000).all()

    no_priv_src = filter_flows(df, exclude_private_src=True)
    assert len(no_priv_src) == 5
    assert (no_priv_src["src_ip"] == "203.0.113.9").all()


def test_filter_flows_time_bounds():
    df = _synthetic_flows()
    start = datetime(2026, 3, 12, 3, 15, 0, tzinfo=timezone.utc)
    end = datetime(2026, 3, 12, 3, 30, 0, tzinfo=timezone.utc)
    window = filter_flows(df, time_start=start, time_end=end)
    ts = pd.to_datetime(window["timestamp"], utc=True)
    assert (ts >= pd.Timestamp(start)).all()
    assert (ts <= pd.Timestamp(end)).all()


def test_preview_flows_limit():
    df = _synthetic_flows()
    prev = preview_flows(df, limit=3)
    assert len(prev) == 3


def test_empty_aggregations_do_not_raise():
    empty = pd.DataFrame()
    assert top_talkers(empty).empty
    assert top_listeners(empty).empty
    assert top_conversations(empty).empty
    assert bandwidth_over_time(empty).empty
    mix = port_protocol_mix(empty)
    assert mix["ports"].empty
