"""Zeek conn.log TSV/JSON parser tests."""

from pathlib import Path

from net_flow_analyzer.parsers.zeek_conn import (
    DEFAULT_ZEEK_CONN_FIELDS,
    PARSER_ID_JSON,
    PARSER_ID_TSV,
    ZeekConnTsvParser,
    flatten_zeek_row,
    parse_zeek_conn,
    parse_zeek_conn_text,
)

FIXTURES = Path(__file__).parent / "fixtures"


def test_tsv_minimal_fixture():
    batch = parse_zeek_conn(
        FIXTURES / "zeek_tsv_minimal.log",
        source_id="conn_tsv",
    )
    assert batch.parser_id == PARSER_ID_TSV
    assert batch.n_lines == 3
    assert len(batch.flows) == 3
    assert batch.unparsed == []

    f0 = batch.flows[0]
    assert f0.src_ip == "10.0.0.15"
    assert f0.dst_ip == "203.0.113.50"
    assert f0.src_port == 51234
    assert f0.dst_port == 443
    assert f0.proto == "tcp"
    assert f0.service == "ssl"
    assert f0.bytes_orig == 1200
    assert f0.bytes_resp == 48000
    assert f0.bytes_total == 49200
    assert f0.pkts_orig == 12
    assert f0.pkts_resp == 30
    assert f0.pkts_total == 42
    assert f0.direction == "outbound"
    assert f0.is_private_src is True
    assert f0.is_private_dst is False
    assert f0.zeek_uid == "CHhAvVGS1DHFjwGM9"
    assert f0.conn_state == "SF"
    assert f0.parser_id == PARSER_ID_TSV
    assert f0.flow_id == f"conn_tsv:{f0.line_no}"
    assert abs(f0.duration - 2.377) < 1e-9
    assert f0.timestamp_end is not None


def test_tsv_only_resp_bytes_coalesce():
    batch = parse_zeek_conn(FIXTURES / "zeek_tsv_minimal.log", source_id="s")
    only_resp = next(f for f in batch.flows if f.zeek_uid == "COnlyRespBytes1")
    assert only_resp.bytes_orig is None
    assert only_resp.bytes_resp == 100
    assert only_resp.bytes_total == 100


def test_tsv_k17_wins_over_local_flags():
    """local_orig/local_resp must not override K17 (both private → internal)."""
    batch = parse_zeek_conn(FIXTURES / "zeek_tsv_minimal.log", source_id="s")
    internal = next(f for f in batch.flows if f.zeek_uid == "CInternal1")
    assert internal.direction == "internal"
    # Fixture has local_orig=T local_resp=T — still K17
    assert internal.is_private_src is True
    assert internal.is_private_dst is True


def test_tsv_unset_dash_to_null():
    batch = parse_zeek_conn(FIXTURES / "zeek_tsv_minimal.log", source_id="s")
    only_resp = next(f for f in batch.flows if f.zeek_uid == "COnlyRespBytes1")
    assert only_resp.bytes_orig is None


def test_tsv_default_field_order_without_header():
    # Same data row as first fixture line, no #fields
    line = (
        "1710213248.123456\tCNoHdr\t10.0.0.15\t51234\t203.0.113.50\t443\t"
        "tcp\tssl\t2.377\t1200\t48000\tSF\tT\tF\t0\tShADadfF\t12\t1500\t30\t50000"
    )
    batch = parse_zeek_conn_text(line + "\n", source_id="s", parser_id=PARSER_ID_TSV)
    assert len(batch.flows) == 1
    assert "default_fields_order" in batch.warnings
    f = batch.flows[0]
    assert f.src_ip == "10.0.0.15"
    assert f.dst_ip == "203.0.113.50"
    assert f.bytes_total == 49200
    assert list(DEFAULT_ZEEK_CONN_FIELDS)[2] == "id.orig_h"


def test_tsv_missing_required_unparsed():
    text = (
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n"
        "1710213248.0\tC1\t-\t80\t10.0.0.1\t443\ttcp\n"  # missing orig_h
        "not-a-ts\tC2\t10.0.0.1\t80\t10.0.0.2\t443\ttcp\n"
    )
    batch = parse_zeek_conn_text(text, source_id="s", parser_id=PARSER_ID_TSV)
    assert len(batch.flows) == 0
    reasons = {u.reason for u in batch.unparsed}
    assert "missing_required" in reasons
    assert "bad_timestamp" in reasons


def test_json_minimal_nested_id():
    batch = parse_zeek_conn(FIXTURES / "zeek_json_minimal.json", source_id="conn_json")
    assert batch.parser_id == PARSER_ID_JSON
    assert len(batch.flows) == 2
    f0 = batch.flows[0]
    assert f0.src_ip == "10.0.0.15"
    assert f0.dst_ip == "203.0.113.50"
    assert f0.direction == "outbound"
    assert f0.bytes_total == 49200
    assert f0.zeek_uid == "CJsonUid1"

    f1 = batch.flows[1]
    assert f1.direction == "inbound"
    assert f1.is_private_src is False
    assert f1.is_private_dst is True


def test_jsonl_flat_and_nested_plus_ip_bytes_fallback():
    batch = parse_zeek_conn(FIXTURES / "zeek_jsonl_lines.jsonl", source_id="jl")
    assert batch.parser_id == PARSER_ID_JSON
    assert len(batch.flows) == 2
    f0 = batch.flows[0]
    assert f0.bytes_orig == 100
    assert f0.bytes_resp == 200
    assert f0.bytes_total == 300

    f1 = batch.flows[1]
    # only orig_ip_bytes / resp_ip_bytes
    assert f1.bytes_orig == 60
    assert f1.bytes_resp == 120
    assert f1.bytes_total == 180
    assert f1.direction == "outbound"
    assert f1.proto == "udp"


def test_flatten_nested_id():
    flat = flatten_zeek_row(
        {
            "ts": 1.0,
            "id": {"orig_h": "1.2.3.4", "orig_p": 1, "resp_h": "5.6.7.8", "resp_p": 2},
            "proto": "tcp",
        }
    )
    assert flat["id.orig_h"] == "1.2.3.4"
    assert flat["id.resp_p"] == 2
    assert "id" not in flat


def test_k17_wins_over_local_orig_public_corporate():
    """Public IPs marked local_* by Zeek still use is_private_ip only."""
    # Both TEST-NET → external, even if local_orig=T local_resp=T
    text = (
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\t"
        "service\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\n"
        "1710213248.0\tCPub\t203.0.113.10\t1000\t198.51.100.20\t443\ttcp\t-\t1.0\t"
        "10\t20\tSF\tT\tT\n"
    )
    batch = parse_zeek_conn_text(text, source_id="s", parser_id=PARSER_ID_TSV)
    assert len(batch.flows) == 1
    assert batch.flows[0].direction == "external"
    assert batch.flows[0].is_private_src is False
    assert batch.flows[0].is_private_dst is False


def test_try_parse_row_dict():
    parser = ZeekConnTsvParser()
    row = {
        "ts": "1710213248.0",
        "uid": "Cx",
        "id.orig_h": "10.0.0.1",
        "id.orig_p": "1234",
        "id.resp_h": "10.0.0.2",
        "id.resp_p": "80",
        "proto": "tcp",
        "orig_bytes": "5",
        "resp_bytes": "6",
    }
    result = parser.try_parse_row(row, line_no=3, source_id="sid")
    assert result.error is None
    assert result.flow is not None
    assert result.flow.bytes_total == 11
    assert result.flow.direction == "internal"


def test_pretty_printed_single_json_object():
    """Detect + parse multi-line single conn object (not only arrays/JSONL)."""
    text = """{
  "ts": 1710213248.123456,
  "uid": "CSingleObj",
  "id": {
    "orig_h": "10.0.0.15",
    "orig_p": 51234,
    "resp_h": "203.0.113.50",
    "resp_p": 443
  },
  "proto": "tcp",
  "service": "ssl",
  "duration": 1.0,
  "orig_bytes": 10,
  "resp_bytes": 20,
  "conn_state": "SF",
  "orig_pkts": 1,
  "resp_pkts": 2
}
"""
    batch = parse_zeek_conn_text(text, source_id="single")
    assert batch.parser_id == PARSER_ID_JSON
    assert len(batch.flows) == 1
    assert batch.unparsed == []
    f = batch.flows[0]
    assert f.zeek_uid == "CSingleObj"
    assert f.src_ip == "10.0.0.15"
    assert f.bytes_total == 30
    assert f.direction == "outbound"
    assert f.raw  # array/object dict path populates raw
    assert "CSingleObj" in f.raw


def test_json_array_populates_raw():
    batch = parse_zeek_conn(FIXTURES / "zeek_json_minimal.json", source_id="conn_json")
    assert batch.flows
    assert batch.flows[0].raw
    assert "CJsonUid1" in batch.flows[0].raw
