"""Frame decoding tests: Ethernet, VLAN, IPv4, IPv6, TCP, UDP, truncation."""

import struct

from pcap_factory import (
    eth_frame,
    ipv4_packet,
    ipv6_packet,
    tcp_frame,
    tcp_segment,
    udp_frame,
    write_pcap,
)

from pcap_whisper.decode import decode_capture, decode_frame
from pcap_whisper.pcap import PacketRecord, read_capture


def _decode_one(frame, linktype=1):
    record = PacketRecord(ts=1.0, data=frame, wire_len=len(frame))
    return decode_frame(record, 0, linktype)


def test_ethernet_ipv4_tcp():
    frame = tcp_frame("192.0.2.10", "198.51.100.20", 49152, 80, b"hello", seq=7, ack=9)
    packet = _decode_one(frame)
    assert packet.decode_error == ""
    assert packet.src_ip == "192.0.2.10"
    assert packet.dst_ip == "198.51.100.20"
    assert packet.transport == "tcp"
    assert packet.src_port == 49152
    assert packet.dst_port == 80
    assert packet.seq == 7
    assert packet.payload == b"hello"
    assert "PSH" in packet.tcp_flags


def test_ethernet_ipv4_udp():
    packet = _decode_one(udp_frame("192.0.2.10", "192.0.2.53", 53000, 53, b"\x12\x34"))
    assert packet.transport == "udp"
    assert packet.payload == b"\x12\x34"


def test_vlan_tag_is_unwrapped():
    inner = ipv4_packet("192.0.2.10", "198.51.100.20", 6, tcp_segment(1234, 80, b"x"))
    packet = _decode_one(eth_frame(inner, vlan_id=42))
    assert packet.vlan_ids == [42]
    assert packet.decode_error == ""
    assert packet.transport == "tcp"


def test_ipv6_tcp():
    frame = tcp_frame("2001:db8::1", "2001:db8::2", 443, 50000, b"hi", ethertype=0x86DD)
    packet = _decode_one(frame)
    assert packet.ip_version == 6
    assert packet.src_ip == "2001:db8::1"
    assert packet.transport == "tcp"
    assert packet.payload == b"hi"


def test_ipv6_extension_header_walk():
    # Hop-by-hop header (next=0) carrying TCP (6).
    segment = tcp_segment(1111, 2222, b"data")
    ext = struct.pack(">BB", 6, 0) + b"\x00" * 6
    frame = eth_frame(
        ipv6_packet("2001:db8::1", "2001:db8::2", 0, ext + segment),
        ethertype=0x86DD,
    )
    packet = _decode_one(frame)
    assert packet.transport == "tcp"
    assert packet.payload == b"data"


def test_raw_ip_linktype():
    frame = ipv4_packet("192.0.2.1", "198.51.100.2", 17, b"\x00\x35\x00\x35\x00\x08\x00\x00")
    packet = _decode_one(frame, linktype=101)
    assert packet.transport == "udp"


def test_linux_sll_linktype():
    inner = ipv4_packet("192.0.2.1", "198.51.100.2", 6, tcp_segment(80, 40000, b"sll"))
    # SLL is 16 bytes: type(2) arphrd(2) lladdlen(2) addr(8) proto(2).
    header = b"\x00\x00\x00\x01\x00\x06" + b"\x02\x00\x00\x00\x00\x01\x00\x00"
    frame = header + struct.pack(">H", 0x0800) + inner
    packet = _decode_one(frame, linktype=113)
    assert packet.payload == b"sll"


def test_linux_sll2_linktype():
    inner = ipv4_packet("192.0.2.1", "198.51.100.2", 6, tcp_segment(80, 40000, b"sll2"))
    # SLL2 is 20 bytes: protocol(2) reserved(2) ifindex(4) arphrd(2)
    # packet type(1) addr len(1) addr(8).
    header = struct.pack(">HHIHBB", 0x0800, 0, 1, 1, 0, 6) + b"\x02\x00\x00\x00\x00\x01\x00\x00"
    packet = _decode_one(header + inner, linktype=276)
    assert packet.decode_error == ""
    assert packet.payload == b"sll2"


def test_linux_sll_vlan_tag_is_unwrapped():
    inner = ipv4_packet("192.0.2.1", "198.51.100.2", 6, tcp_segment(80, 40000, b"sllvlan"))
    header = b"\x00\x00\x00\x01\x00\x06" + b"\x02\x00\x00\x00\x00\x01\x00\x00"
    frame = (
        header
        + struct.pack(">HHH", 0x8100, 42, 0x0800)
        + inner
    )
    packet = _decode_one(frame, linktype=113)
    assert packet.decode_error == ""
    assert packet.vlan_ids == [42]
    assert packet.ethertype == 0x0800
    assert packet.payload == b"sllvlan"


def test_linux_sll2_double_vlan_tags_are_unwrapped():
    inner = ipv4_packet("192.0.2.1", "198.51.100.2", 6, tcp_segment(80, 40000, b"sll2vlan"))
    header = struct.pack(">HHIHBB", 0x88A8, 0, 1, 1, 0, 6) + b"\x02\x00\x00\x00\x00\x01\x00\x00"
    frame = (
        header
        + struct.pack(">HHH", 10, 0x8100, 42)
        + struct.pack(">H", 0x0800)
        + inner
    )
    packet = _decode_one(frame, linktype=276)
    assert packet.decode_error == ""
    assert packet.vlan_ids == [10, 42]
    assert packet.payload == b"sll2vlan"


def test_linux_sll_truncated_vlan_tag_is_decode_error():
    header = b"\x00\x00\x00\x01\x00\x06" + b"\x02\x00\x00\x00\x00\x01\x00\x00"
    frame = header + struct.pack(">H", 0x8100) + b"\x00\x2a"
    packet = _decode_one(frame, linktype=113)
    assert packet.decode_error == "truncated VLAN header"


def test_bsd_loopback_linktype():
    inner = ipv4_packet("127.0.0.1", "127.0.0.1", 17, b"\x00\x35\x00\x35\x00\x08\x00\x00")
    packet = _decode_one(struct.pack("<I", 2) + inner, linktype=0)
    assert packet.decode_error == ""
    assert packet.transport == "udp"
    assert packet.src_ip == "127.0.0.1"


def test_loopback_linktype_108_ipv4():
    # LINKTYPE_LOOPBACK carries the address family in network byte order.
    inner = ipv4_packet("127.0.0.1", "127.0.0.1", 17, b"\x00\x35\x00\x35\x00\x08\x00\x00")
    packet = _decode_one(struct.pack(">I", 2) + inner, linktype=108)
    assert packet.decode_error == ""
    assert packet.transport == "udp"
    assert packet.src_ip == "127.0.0.1"


def test_loopback_linktype_108_ipv6_address_families():
    inner = ipv6_packet(
        "::1", "::1", 17, b"\x00\x35\x00\x35\x00\x08\x00\x00"
    )
    for af in (24, 28, 30):
        packet = _decode_one(struct.pack(">I", af) + inner, linktype=108)
        assert packet.decode_error == ""
        assert packet.ip_version == 6
        assert packet.transport == "udp"


def test_loopback_linktype_108_rejects_unknown_address_family():
    inner = ipv4_packet("127.0.0.1", "127.0.0.1", 17, b"\x00\x35\x00\x35\x00\x08\x00\x00")
    packet = _decode_one(struct.pack(">I", 999) + inner, linktype=108)
    assert "address family" in packet.decode_error
    # The same value in host (little-endian) order is not AF_INET here.
    packet = _decode_one(struct.pack("<I", 2) + inner, linktype=108)
    assert "address family" in packet.decode_error


def test_raw_linktype_12():
    frame = ipv4_packet("192.0.2.1", "198.51.100.2", 17, b"\x00\x35\x00\x35\x00\x08\x00\x00")
    packet = _decode_one(frame, linktype=12)
    assert packet.transport == "udp"


def test_double_vlan_tags_are_unwrapped():
    inner = ipv4_packet("192.0.2.10", "198.51.100.20", 6, tcp_segment(1234, 80, b"x"))
    dst = b"\x02\x00\x00\x00\x00\x02"
    src = b"\x02\x00\x00\x00\x00\x01"
    frame = (
        dst
        + src
        + struct.pack(">HHH", 0x88A8, 10, 0x8100)
        + struct.pack(">HH", 42, 0x0800)
        + inner
    )
    packet = _decode_one(frame)
    assert packet.vlan_ids == [10, 42]
    assert packet.transport == "tcp"


def test_non_ip_ethertype_is_not_a_decode_error():
    packet = _decode_one(eth_frame(b"\x00\x01" + b"\x00" * 26, ethertype=0x0806))
    assert packet.decode_error == ""
    assert packet.src_ip == ""
    assert packet.ethertype == 0x0806


def test_truncated_ethernet_is_one_decode_error():
    packet = _decode_one(b"\x02\x00\x00")
    assert packet.decode_error == "truncated Ethernet header"
    assert packet.transport == ""


def test_truncated_ipv4_is_decode_error_not_crash():
    frame = eth_frame(b"\x45\x00\x00")
    packet = _decode_one(frame)
    assert "IPv4" in packet.decode_error


def test_truncated_tcp_header_is_decode_error():
    frame = eth_frame(ipv4_packet("192.0.2.1", "198.51.100.2", 6, b"\x00\x50\x00"))
    packet = _decode_one(frame)
    assert "TCP" in packet.decode_error


def test_ipv4_fragment_is_not_decoded_as_transport():
    segment = tcp_segment(1234, 80, b"frag")
    frame = eth_frame(
        ipv4_packet("192.0.2.1", "198.51.100.2", 6, segment, flags_frag=0x2000)
    )
    packet = _decode_one(frame)
    assert packet.fragmented is True
    assert packet.transport == "fragment"
    assert packet.payload == b""


def test_unsupported_linktype_is_decode_error():
    packet = _decode_one(b"\x00" * 20, linktype=999)
    assert "unsupported linktype 999" in packet.decode_error


def test_unknown_ip_version_is_decode_error():
    packet = _decode_one(eth_frame(b"\x50" + b"\x00" * 19))
    assert "unknown IP version" in packet.decode_error


def test_ipv6_first_fragment_is_not_decoded_as_transport():
    # Fragment header: next=TCP, offset 0, More Fragments set (word 0x0001).
    segment = tcp_segment(1111, 80, b"GET / HTTP/1.1\r\n\r\n")
    frag_hdr = struct.pack(">BBHI", 6, 0, 0x0001, 0)
    frame = eth_frame(
        ipv6_packet("2001:db8::1", "2001:db8::2", 44, frag_hdr + segment),
        ethertype=0x86DD,
    )
    packet = _decode_one(frame)
    assert packet.fragmented is True
    assert packet.transport == "fragment"
    assert packet.payload == b""


def test_ipv6_atomic_fragment_decodes_as_transport():
    # Offset 0 and More Fragments clear: the fragment carries everything.
    segment = tcp_segment(1111, 80, b"whole")
    frag_hdr = struct.pack(">BBHI", 6, 0, 0x0000, 0)
    frame = eth_frame(
        ipv6_packet("2001:db8::1", "2001:db8::2", 44, frag_hdr + segment),
        ethertype=0x86DD,
    )
    packet = _decode_one(frame)
    assert packet.fragmented is False
    assert packet.transport == "tcp"
    assert packet.payload == b"whole"


def test_ipv6_ah_header_is_walked():
    # AH: next header TCP, payload-length field 2 means (2 + 2) * 4 = 16 bytes.
    segment = tcp_segment(1111, 80, b"ahdata")
    ah = struct.pack(">BBHIII", 6, 2, 0, 0x11223344, 7, 0)
    assert len(ah) == 16
    frame = eth_frame(
        ipv6_packet("2001:db8::1", "2001:db8::2", 51, ah + segment),
        ethertype=0x86DD,
    )
    packet = _decode_one(frame)
    assert packet.decode_error == ""
    assert packet.transport == "tcp"
    assert packet.payload == b"ahdata"


def test_ipv6_mobility_header_is_walked():
    segment = tcp_segment(1111, 80, b"mobility")
    ext = struct.pack(">BB", 6, 0) + b"\x00" * 6
    frame = eth_frame(
        ipv6_packet("2001:db8::1", "2001:db8::2", 135, ext + segment),
        ethertype=0x86DD,
    )
    packet = _decode_one(frame)
    assert packet.decode_error == ""
    assert packet.transport == "tcp"
    assert packet.payload == b"mobility"


def test_ipv6_atomic_fragment_then_destination_options():
    # An atomic fragment (offset 0, More Fragments clear) is a whole
    # packet, so the Destination Options header after it is a real
    # extension header, not fragment payload.
    segment = tcp_segment(1111, 80, b"afterfrag")
    dest = struct.pack(">BB", 6, 0) + b"\x00" * 6
    frag_hdr = struct.pack(">BBHI", 60, 0, 0x0000, 0x11111111)
    frame = eth_frame(
        ipv6_packet("2001:db8::1", "2001:db8::2", 44, frag_hdr + dest + segment),
        ethertype=0x86DD,
    )
    packet = _decode_one(frame)
    assert packet.decode_error == ""
    assert packet.fragmented is False
    assert packet.transport == "tcp"
    assert packet.payload == b"afterfrag"


def test_decode_capture_counts_truncated_capture_length(tmp_path):
    path = tmp_path / "a.pcap"
    frame = tcp_frame("192.0.2.1", "198.51.100.2", 80, 40000, b"0123456789")
    write_pcap(path, [(1.0, frame)])
    capture = read_capture(path)
    packets = decode_capture(capture)
    assert packets[0].truncated is False
    assert packets[0].cap_len == len(frame)
