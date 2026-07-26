"""Direction (K17) and coalesce helpers for FlowRecord build."""

import math
from datetime import datetime, timezone

from net_flow_analyzer.core.models import coalesce_total
from net_flow_analyzer.normalize.flows import (
    build_flow_record,
    derive_direction,
    pick_side_int,
)


def test_direction_outbound_inbound_internal_external():
    d, ps, pd = derive_direction("10.0.0.15", "203.0.113.50")
    assert d == "outbound"
    assert ps is True and pd is False

    d, ps, pd = derive_direction("203.0.113.50", "10.0.0.15")
    assert d == "inbound"
    assert ps is False and pd is True

    d, ps, pd = derive_direction("10.0.0.1", "10.0.0.2")
    assert d == "internal"
    assert ps is True and pd is True

    d, ps, pd = derive_direction("203.0.113.1", "198.51.100.1")
    assert d == "external"
    assert ps is False and pd is False


def test_direction_unknown_empty_or_malformed():
    d, _, _ = derive_direction("", "10.0.0.1")
    assert d == "unknown"
    d, _, _ = derive_direction("10.0.0.1", "not-an-ip")
    assert d == "unknown"
    d, _, _ = derive_direction(None, None)
    assert d == "unknown"


def test_coalesce_total_only_resp():
    assert coalesce_total(None, 100) == 100
    assert coalesce_total(None, None) == 0
    assert coalesce_total(10, 20) == 30


def test_build_flow_record_coalesce_and_direction():
    ts = datetime(2026, 3, 12, 3, 14, 8, tzinfo=timezone.utc)
    flow = build_flow_record(
        source_id="src1",
        line_no=7,
        parser_id="zeek_conn_tsv_v1",
        timestamp=ts,
        src_ip="10.0.0.15",
        dst_ip="203.0.113.50",
        proto="TCP",
        bytes_orig=None,
        bytes_resp=100,
        pkts_orig=None,
        pkts_resp=None,
    )
    assert flow.flow_id == "src1:7"
    assert flow.bytes_total == 100
    assert flow.pkts_total == 0
    assert flow.direction == "outbound"
    assert flow.is_private_src is True
    assert flow.is_private_dst is False
    assert flow.proto == "tcp"
    assert flow.timestamp_end is None


def test_build_flow_record_timestamp_end_from_duration():
    ts = datetime(2026, 3, 12, 3, 14, 8, tzinfo=timezone.utc)
    flow = build_flow_record(
        source_id="src1",
        line_no=1,
        parser_id="zeek_conn_tsv_v1",
        timestamp=ts,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        proto="tcp",
        duration=2.5,
        bytes_orig=1,
        bytes_resp=1,
    )
    assert flow.timestamp_end is not None
    assert abs((flow.timestamp_end - ts).total_seconds() - 2.5) < 1e-6


def test_nan_inf_treated_as_unset_for_side_ints():
    """NaN/Inf on primary must not quarantine; fall back / coalesce as unset."""
    row = {"orig_bytes": float("nan"), "orig_ip_bytes": 40, "resp_bytes": float("inf")}
    assert pick_side_int(row, "orig_bytes", "orig_ip_bytes") == 40
    assert pick_side_int(row, "resp_bytes", "resp_ip_bytes") is None
    assert coalesce_total(pick_side_int(row, "orig_bytes", "orig_ip_bytes"), None) == 40
    assert math.isnan(float("nan"))  # sanity for fixture values
