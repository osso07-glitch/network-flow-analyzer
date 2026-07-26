"""Generic CSV mapped parser tests (aliases, required fields, timestamps)."""

from datetime import datetime, timezone
from pathlib import Path

from net_flow_analyzer.parsers import detect_format, parse_file
from net_flow_analyzer.parsers.csv_mapped import (
    DEFAULT_ALIASES,
    PARSER_ID,
    CsvMappedParser,
    build_default_column_map,
    header_matches_csv_aliases,
    parse_csv_mapped,
    parse_csv_mapped_text,
    resolve_column_map,
    sniff_delimiter,
)
from net_flow_analyzer.parsers.zeek_conn import PARSER_ID_TSV, parse_zeek_conn_text

SAMPLES = Path(__file__).resolve().parents[1] / "data" / "samples"
FIXTURES = Path(__file__).parent / "fixtures"


def test_default_aliases_inbytes_outbytes_separate():
    """OutBytes → bytes_orig, InBytes → bytes_resp (not swapped / not total)."""
    assert "OutBytes" in DEFAULT_ALIASES["bytes_orig"]
    assert "InBytes" in DEFAULT_ALIASES["bytes_resp"]
    assert "OutBytes" not in DEFAULT_ALIASES["bytes_resp"]
    assert "InBytes" not in DEFAULT_ALIASES["bytes_orig"]
    assert "OutBytes" not in DEFAULT_ALIASES["bytes_total"]
    assert "InBytes" not in DEFAULT_ALIASES["bytes_total"]


def test_build_default_column_map_case_insensitive():
    headers = ["StartTime", "SrcIP", "DstIP", "OutBytes", "InBytes", "proto"]
    cmap = build_default_column_map(headers)
    assert cmap["timestamp"] == "StartTime"
    assert cmap["src_ip"] == "SrcIP"
    assert cmap["dst_ip"] == "DstIP"
    assert cmap["bytes_orig"] == "OutBytes"
    assert cmap["bytes_resp"] == "InBytes"
    assert cmap["proto"] == "proto"


def test_user_column_map_overrides_aliases():
    headers = ["ts", "src", "dst", "sa_bytes", "da_bytes"]
    # Force non-default header names for bytes via user map
    cmap = resolve_column_map(
        headers,
        {"bytes_orig": "sa_bytes", "bytes_resp": "da_bytes", "src_ip": "src"},
    )
    assert cmap["timestamp"] == "ts"  # still auto
    assert cmap["src_ip"] == "src"
    assert cmap["bytes_orig"] == "sa_bytes"
    assert cmap["bytes_resp"] == "da_bytes"


def test_sample_csv_aliases_and_direction():
    path = SAMPLES / "csv_flows_sample.csv"
    batch = parse_csv_mapped(path, source_id="csv_sample")
    assert batch.parser_id == PARSER_ID
    assert batch.n_lines == 4
    assert len(batch.flows) == 4
    assert batch.unparsed == []

    f0 = batch.flows[0]
    assert f0.src_ip == "10.0.0.15"
    assert f0.dst_ip == "203.0.113.50"
    assert f0.src_port == 51234
    assert f0.dst_port == 443
    assert f0.proto == "tcp"
    assert f0.bytes_orig == 1200
    assert f0.bytes_resp == 48000
    assert f0.bytes_total == 49200
    assert f0.pkts_orig == 12
    assert f0.pkts_resp == 30
    assert f0.pkts_total == 42
    assert f0.direction == "outbound"
    assert f0.is_private_src is True
    assert f0.is_private_dst is False
    assert f0.conn_state == "SF"
    assert f0.parser_id == PARSER_ID
    assert f0.timestamp == datetime(2026, 3, 12, 3, 14, 8, tzinfo=timezone.utc)
    assert abs(f0.duration - 2.377) < 1e-9

    # epoch seconds
    f1 = batch.flows[1]
    assert abs(f1.timestamp.timestamp() - 1710213248.5) < 1e-3
    assert f1.direction == "internal"
    assert f1.bytes_total == 300

    # offset → UTC
    f2 = batch.flows[2]
    assert f2.timestamp == datetime(2026, 3, 12, 2, 0, 0, tzinfo=timezone.utc)
    assert f2.direction == "inbound"


def test_required_validation_missing_src():
    text = (
        "timestamp,dst_ip,proto,bytes\n"
        "1710213248.0,10.0.0.2,tcp,100\n"
    )
    batch = parse_csv_mapped_text(text, source_id="s")
    assert len(batch.flows) == 0
    assert len(batch.unparsed) == 1
    assert batch.unparsed[0].reason == "missing_required"
    assert "incomplete_column_map" in "".join(batch.warnings)


def test_required_validation_empty_dst():
    text = (
        "ts,src_ip,dst_ip,proto\n"
        "1710213248.0,10.0.0.1,-,tcp\n"
        "1710213248.0,10.0.0.1,,tcp\n"
    )
    batch = parse_csv_mapped_text(text, source_id="s")
    assert len(batch.flows) == 0
    assert all(u.reason == "missing_required" for u in batch.unparsed)
    assert len(batch.unparsed) == 2


def test_timestamp_quarantine_bad_and_empty():
    text = (
        "timestamp,src_ip,dst_ip,proto\n"
        "not-a-time,10.0.0.1,10.0.0.2,tcp\n"
        "-,10.0.0.1,10.0.0.2,tcp\n"
        ",10.0.0.3,10.0.0.4,tcp\n"
        "1710213248.0,10.0.0.1,10.0.0.2,tcp\n"
    )
    batch = parse_csv_mapped_text(text, source_id="s")
    assert len(batch.flows) == 1
    reasons = {u.reason for u in batch.unparsed}
    # Unparseable → bad_timestamp; unset `-` / empty → missing_required (required field)
    assert "bad_timestamp" in reasons
    assert "missing_required" in reasons
    assert sum(1 for u in batch.unparsed if u.reason == "bad_timestamp") >= 1


def test_naive_timestamp_uses_tz_name():
    text = (
        "timestamp,src_ip,dst_ip\n"
        "2026-06-15T12:00:00,10.0.0.1,10.0.0.2\n"
    )
    batch = parse_csv_mapped_text(text, source_id="s", tz_name="America/New_York")
    assert len(batch.flows) == 1
    # EDT UTC-4
    assert batch.flows[0].timestamp == datetime(2026, 6, 15, 16, 0, 0, tzinfo=timezone.utc)


def test_bytes_total_only_column():
    text = (
        "ts,src,dst,bytes\n"
        "1710213248.0,10.0.0.1,10.0.0.2,500\n"
        "1710213249.0,10.0.0.1,10.0.0.2,\n"
    )
    batch = parse_csv_mapped_text(text, source_id="s")
    assert len(batch.flows) == 2
    assert batch.flows[0].bytes_orig is None
    assert batch.flows[0].bytes_resp is None
    assert batch.flows[0].bytes_total == 500
    assert batch.flows[1].bytes_orig is None
    assert batch.flows[1].bytes_resp is None
    assert batch.flows[1].bytes_total == 0


def test_split_bytes_preferred_over_total():
    text = (
        "ts,src_ip,dst_ip,OutBytes,InBytes,bytes\n"
        "1710213248.0,10.0.0.1,10.0.0.2,10,20,9999\n"
    )
    batch = parse_csv_mapped_text(text, source_id="s")
    assert len(batch.flows) == 1
    f = batch.flows[0]
    assert f.bytes_orig == 10
    assert f.bytes_resp == 20
    assert f.bytes_total == 30  # K18 coalesce, not 9999


def test_semicolon_delimiter_sniff():
    text = (
        "timestamp;src_ip;dst_ip;proto;OutBytes;InBytes\n"
        "1710213248.0;10.0.0.15;203.0.113.50;tcp;100;200\n"
    )
    assert sniff_delimiter(text) == ";"
    batch = parse_csv_mapped_text(text, source_id="s")
    assert len(batch.flows) == 1
    assert batch.flows[0].bytes_total == 300
    assert batch.flows[0].direction == "outbound"


def test_tab_delimiter_sniff():
    text = "ts\tsrc_ip\tdst_ip\n1710213248.0\t10.0.0.1\t10.0.0.2\n"
    assert sniff_delimiter(text) == "\t"
    batch = parse_csv_mapped_text(text, source_id="s")
    assert len(batch.flows) == 1
    assert batch.flows[0].src_ip == "10.0.0.1"


def test_header_matches_requires_three():
    assert header_matches_csv_aliases(["ts", "src_ip", "dst_ip"])
    assert not header_matches_csv_aliases(["ts", "src_ip", "proto"])
    assert not header_matches_csv_aliases(["foo", "bar", "baz"])


def test_try_parse_row_dict_with_bound_headers():
    parser = CsvMappedParser()
    parser.bind_headers(["StartTime", "SrcIP", "DstIP", "OutBytes", "InBytes"])
    result = parser.try_parse_row(
        {
            "StartTime": "1710213248.0",
            "SrcIP": "10.0.0.1",
            "DstIP": "10.0.0.2",
            "OutBytes": "5",
            "InBytes": "6",
        },
        line_no=2,
        source_id="sid",
    )
    assert result.error is None
    assert result.flow is not None
    assert result.flow.bytes_total == 11
    assert result.flow.flow_id == "sid:2"


def test_detect_format_csv_not_zeek():
    text = (
        "StartTime,SrcIP,DstIP,OutBytes,InBytes\n"
        "1710213248.0,10.0.0.1,10.0.0.2,1,2\n"
    )
    assert detect_format(text.splitlines()) == "csv_mapped"


def test_detect_format_zeek_tsv_wins_over_csv():
    text = (
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n"
        "1710213248.0\tC1\t10.0.0.1\t80\t10.0.0.2\t443\ttcp\n"
    )
    assert detect_format(text.splitlines()) == "zeek_conn_tsv"
    # Still parses as Zeek via existing path
    batch = parse_zeek_conn_text(text, source_id="z")
    assert batch.parser_id == PARSER_ID_TSV
    assert len(batch.flows) == 1


def test_parse_file_auto_csv_sample():
    batch = parse_file(SAMPLES / "csv_flows_sample.csv", source_id="auto")
    assert batch.parser_id == PARSER_ID
    assert len(batch.flows) == 4


def test_parse_file_zeek_fixture_unchanged():
    batch = parse_file(FIXTURES / "zeek_tsv_minimal.log", source_id="z")
    assert batch.parser_id == PARSER_ID_TSV
    assert len(batch.flows) == 3
