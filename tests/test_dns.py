"""DNS parsing and heuristic tests."""

import struct

import pytest
from pcap_factory import dns_query, dns_response_for

from pcap_whisper.dns import DnsError, entropy, name_reasons, parent_domain, parse_dns_message

HIGH_ENTROPY_LABEL = "a3f9k2m7x8q1w5e9r4t6y0u2i8o3p5abcd"


def test_parse_query():
    message = parse_dns_message(dns_query("www.example.com", 1, 0xBEEF))
    assert message.txid == 0xBEEF
    assert message.is_response is False
    assert message.questions[0].name == "www.example.com"
    assert message.questions[0].qtype_name == "A"


def test_parse_response_with_compression_pointer():
    message_bytes = dns_response_for(
        "example.com", 1, [(1, bytes([192, 0, 2, 9]), 300)]
    )
    message = parse_dns_message(message_bytes)
    assert message.is_response is True
    assert message.answers[0].name == "example.com"
    assert message.answers[0].rtype_name == "A"
    assert message.answers[0].ttl == 300


def test_truncated_dns_header():
    with pytest.raises(DnsError, match="header"):
        parse_dns_message(b"\x00\x01\x02")


def test_pointer_loop_is_error_not_hang():
    header = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    message = header + b"\xc0\x0c" + struct.pack(">HH", 1, 1)
    with pytest.raises(DnsError):
        parse_dns_message(message)


def test_pointer_out_of_bounds_is_error():
    header = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    message = header + b"\xc0\xff" + struct.pack(">HH", 1, 1)
    with pytest.raises(DnsError, match="out of bounds"):
        parse_dns_message(message)


def test_normal_name_has_no_reasons():
    assert name_reasons("www.example.com") == []
    assert name_reasons("mail-server.internal.example.org") == []
    assert name_reasons("updates.microsoft.com") == []


def test_long_label_reason():
    name = ("a" * 40) + ".example.com"
    reasons = name_reasons(name)
    assert any("40 characters" in reason for reason in reasons)


def test_high_entropy_label_reason():
    name = HIGH_ENTROPY_LABEL + ".example.com"
    reasons = name_reasons(name)
    assert any("high entropy" in reason for reason in reasons)


def test_high_entropy_needs_length():
    # Short mixed labels are everywhere (hostnames) and must not fire.
    assert name_reasons("a3f9.example.com") == []


def test_repeated_letters_are_not_high_entropy():
    reasons = name_reasons("aaaaaaaaaaaaaaaa.example.com")
    assert not any("entropy" in reason for reason in reasons)


def test_entropy_values():
    assert entropy("") == 0.0
    assert entropy("aaaa") == 0.0
    assert entropy("abcd") == pytest.approx(2.0)
    assert entropy(HIGH_ENTROPY_LABEL) > 3.7


def test_parent_domain_last_two_labels():
    assert parent_domain("deep.sub.example.com") == "example.com"
    assert parent_domain("example.com") == "example.com"
    assert parent_domain("localhost") == "localhost"


def test_parent_domain_is_case_insensitive():
    # Query case randomisation must not split one parent domain into
    # several aggregation groups.
    assert parent_domain("WWW.Example.COM") == "example.com"
    assert parent_domain("a.b.EXAMPLE.com") == parent_domain("x.y.example.com")


def test_long_label_threshold_boundary():
    name = ("b" * 32) + ".example.com"
    assert any("32 characters" in reason for reason in name_reasons(name))


def test_txt_qtype_name():
    message = parse_dns_message(dns_query("example.com", 16))
    assert message.questions[0].qtype_name == "TXT"
