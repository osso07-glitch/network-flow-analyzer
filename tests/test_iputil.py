"""K22 is_private_ip contract tests."""

from net_flow_analyzer.normalize.iputil import is_private_ip


def test_rfc5737_not_private():
    assert is_private_ip("203.0.113.50") is False
    assert is_private_ip("198.51.100.1") is False
    assert is_private_ip("192.0.2.1") is False


def test_rfc1918_private():
    assert is_private_ip("10.0.0.15") is True
    assert is_private_ip("192.168.1.1") is True
    assert is_private_ip("172.16.5.5") is True


def test_loopback_link_local():
    assert is_private_ip("127.0.0.1") is True
    assert is_private_ip("169.254.1.1") is True
    assert is_private_ip("0.0.0.0") is True


def test_ipv6_ula_loopback_link_local():
    assert is_private_ip("::1") is True
    assert is_private_ip("fe80::1") is True
    assert is_private_ip("fc00::1") is True
    assert is_private_ip("fd12:3456:789a::1") is True


def test_bracket_strip():
    assert is_private_ip("[203.0.113.50]") is False
    assert is_private_ip("[10.0.0.15]") is True
    assert is_private_ip("[::1]") is True


def test_empty_and_malformed():
    assert is_private_ip("") is False
    assert is_private_ip(None) is False
    assert is_private_ip("not-an-ip") is False
    assert is_private_ip("  ") is False
