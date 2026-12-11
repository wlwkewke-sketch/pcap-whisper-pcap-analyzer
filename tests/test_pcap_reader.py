"""Classic pcap and pcapng reader tests on synthetic files."""

import struct

import pytest
from pcap_factory import (
    eth_frame,
    ipv4_packet,
    tcp_frame,
    tcp_segment,
    write_pcap,
    write_pcapng,
    write_pcapng_spb,
)

from pcap_whisper.analyze import analyze_capture
from pcap_whisper.pcap import PcapError, read_capture, read_capture_bytes


def _frame(payload=b"abc"):
    return eth_frame(ipv4_packet("192.0.2.1", "198.51.100.2", 6, tcp_segment(1, 2, payload)))


def test_classic_pcap_little_endian(tmp_path):
    path = tmp_path / "a.pcap"
    write_pcap(path, [(100.25, _frame(b"one")), (101.5, _frame(b"two"))], endian="<")
    capture = read_capture(path)
    assert capture.fmt == "pcap"
    assert capture.linktype == 1
    assert len(capture.packets) == 2
    assert capture.packets[0].ts == pytest.approx(100.25)
    assert capture.packets[0].data.endswith(b"one")
    assert capture.packets[0].wire_len == len(_frame(b"one"))


def test_classic_pcap_big_endian(tmp_path):
    path = tmp_path / "a.pcap"
    write_pcap(path, [(7.125, _frame())], endian=">")
    capture = read_capture(path)
    assert len(capture.packets) == 1
    assert capture.packets[0].ts == pytest.approx(7.125)


def test_classic_pcap_nanosecond_magic(tmp_path):
    path = tmp_path / "a.pcap"
    write_pcap(path, [(7.000000001, _frame())], resolution="ns")
    capture = read_capture(path)
    assert capture.packets[0].ts == pytest.approx(7.000000001)
    assert capture.interfaces[0].ts_resol == pytest.approx(1e-9)


def test_classic_pcap_length_invariants_are_errors(tmp_path):
    path = tmp_path / "snaplen.pcap"
    frame = _frame(b"0123456789abcdef")
    write_pcap(path, [(1.0, frame)], snaplen=10)
    with pytest.raises(PcapError, match="snaplen"):
        read_capture(path)
    data = bytearray(path.read_bytes())
    struct.pack_into("<I", data, 24 + 12, 1)  # orig_len shorter than incl_len
    struct.pack_into("<I", data, 16, 65535)  # restore a large snaplen first
    with pytest.raises(PcapError, match="wire length"):
        read_capture_bytes(bytes(data))


def test_classic_pcap_truncated_packet_is_error(tmp_path):
    path = tmp_path / "a.pcap"
    write_pcap(path, [(1.0, _frame(b"hello"))])
    data = path.read_bytes()[:-2]
    with pytest.raises(PcapError, match="truncated packet data"):
        read_capture_bytes(data)


def test_classic_pcap_truncated_header_is_error():
    with pytest.raises(PcapError, match="too short|truncated"):
        read_capture_bytes(b"\xd4\xc3\xb2\xa1\x02")


def test_bad_magic_is_error():
    with pytest.raises(PcapError, match="unrecognised"):
        read_capture_bytes(b"not a capture at all")


def test_empty_file_is_error():
    with pytest.raises(PcapError, match="too short"):
        read_capture_bytes(b"")


def test_pcapng_little_endian(tmp_path):
    path = tmp_path / "a.pcapng"
    write_pcapng(path, [(10.5, _frame(b"ng1")), (11.25, _frame(b"ng2"))], endian="<")
    capture = read_capture(path)
    assert capture.fmt == "pcapng"
    assert capture.linktype == 1
    assert [packet.ts for packet in capture.packets] == [pytest.approx(10.5), pytest.approx(11.25)]
    assert capture.packets[1].data.endswith(b"ng2")


def test_pcapng_big_endian(tmp_path):
    path = tmp_path / "a.pcapng"
    write_pcapng(path, [(3.75, _frame())], endian=">")
    capture = read_capture(path)
    assert capture.packets[0].ts == pytest.approx(3.75)


def test_pcapng_multiple_interfaces(tmp_path):
    path = tmp_path / "a.pcapng"
    eth = _frame(b"eth")
    raw = ipv4_packet("192.0.2.1", "198.51.100.2", 17, b"\x00\x35\x00\x35\x00\x08\x00\x00x")
    write_pcapng(
        path,
        [(1.0, eth, 0), (2.0, raw, 1)],
        interfaces=[1, 101],
    )
    capture = read_capture(path)
    assert [interface.linktype for interface in capture.interfaces] == [1, 101]
    assert capture.packets[1].interface_id == 1


def test_pcapng_simple_packet_blocks(tmp_path):
    path = tmp_path / "a.pcapng"
    write_pcapng_spb(path, [_frame(b"spb1"), _frame(b"spb2")])
    capture = read_capture(path)
    assert len(capture.packets) == 2
    assert capture.packets[0].data.endswith(b"spb1")


def test_pcapng_bad_block_length_is_error(tmp_path):
    path = tmp_path / "a.pcapng"
    write_pcapng(path, [(1.0, _frame())])
    data = bytearray(path.read_bytes())
    # Corrupt the first interface block total length (after the 28-byte SHB).
    struct.pack_into("<I", data, 28 + 4, 7)
    with pytest.raises(PcapError, match="pcapng block length"):
        read_capture_bytes(bytes(data))


def test_pcapng_truncated_block_is_error(tmp_path):
    path = tmp_path / "a.pcapng"
    write_pcapng(path, [(1.0, _frame(b"longer-payload"))])
    with pytest.raises(PcapError, match="truncated pcapng block"):
        read_capture_bytes(path.read_bytes()[:-10])


def test_pcapng_trailing_length_mismatch_is_error(tmp_path):
    path = tmp_path / "a.pcapng"
    write_pcapng(path, [(1.0, _frame())])
    data = bytearray(path.read_bytes())
    # Last four bytes are the trailing length of the final block.
    struct.pack_into("<I", data, len(data) - 4, 9999)
    with pytest.raises(PcapError, match="length mismatch"):
        read_capture_bytes(bytes(data))


def test_max_packets_stops_and_flags_truncation(tmp_path):
    path = tmp_path / "a.pcap"
    write_pcap(path, [(float(i), _frame()) for i in range(5)])
    capture = read_capture(path, max_packets=2)
    assert len(capture.packets) == 2
    assert capture.truncated_by_limit is True


def test_max_packets_exact_fit_is_not_truncated(tmp_path):
    path = tmp_path / "a.pcap"
    write_pcap(path, [(1.0, _frame()), (2.0, _frame())])
    capture = read_capture(path, max_packets=2)
    assert capture.truncated_by_limit is False


def test_wire_len_preserved_when_capture_truncated(tmp_path):
    path = tmp_path / "a.pcap"
    frame = _frame(b"0123456789")
    write_pcap(path, [(1.0, frame)], snaplen=20)
    data = bytearray(path.read_bytes())
    # Rebuild with incl_len smaller than orig_len by hand.
    rebuilt = bytearray(data[:24])
    rebuilt.extend(struct.pack("<IIII", 1, 0, 10, len(frame)))
    rebuilt.extend(frame[:10])
    capture = read_capture_bytes(bytes(rebuilt))
    assert capture.packets[0].cap_len == 10
    assert capture.packets[0].wire_len == len(frame)


def test_pcapng_section_header_trailing_length_mismatch_is_error(tmp_path):
    path = tmp_path / "a.pcapng"
    write_pcapng(path, [(1.0, _frame())])
    data = bytearray(path.read_bytes())
    # The 28-byte section header block ends with a trailing copy of its
    # total length at offset 24.
    struct.pack_into("<I", data, 24, 9999)
    with pytest.raises(PcapError, match="length mismatch"):
        read_capture_bytes(bytes(data))


def test_pcapng_tiny_section_header_is_error():
    tiny = (
        b"\x0a\x0d\x0d\x0a"
        + struct.pack("<I", 12)
        + struct.pack("<I", 0x1A2B3C4D)
        + b"\x00" * 16
    )
    with pytest.raises(PcapError, match="section header"):
        read_capture_bytes(tiny)


def test_pcapng_truncated_option_is_error():
    def block(block_type, body):
        padded = body + b"\x00" * ((4 - len(body) % 4) % 4)
        total = 12 + len(padded)
        return (
            struct.pack("<II", block_type, total)
            + padded
            + struct.pack("<I", total)
        )

    section_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    section = block(0x0A0D0D0A, section_body)
    # if_tsresol (code 9) declares 100 bytes; only 4 are present.
    idb_body = struct.pack("<HHI", 1, 0, 65535) + struct.pack("<HH", 9, 100)
    idb_body += b"\x06\x00\x00\x00"
    with pytest.raises(PcapError, match="option"):
        read_capture_bytes(section + block(1, idb_body))


def test_pcapng_multiple_sections_keep_all_interfaces(tmp_path):
    first = tmp_path / "first.pcapng"
    second = tmp_path / "second.pcapng"
    eth = tcp_frame("192.0.2.10", "198.51.100.20", 1111, 80, b"eth-payload")
    raw = ipv4_packet(
        "192.0.2.10",
        "198.51.100.20",
        6,
        tcp_segment(2222, 80, b"raw-payload"),
    )
    write_pcapng(first, [(1.0, eth)], interfaces=[1])
    write_pcapng(second, [(2.0, raw)], interfaces=[101])
    combined = tmp_path / "combined.pcapng"
    combined.write_bytes(first.read_bytes() + second.read_bytes())
    capture = read_capture(combined)
    assert [interface.linktype for interface in capture.interfaces] == [1, 101]
    assert [packet.interface_id for packet in capture.packets] == [0, 1]
    report = analyze_capture(capture, "combined.pcapng")
    assert report.protocols["TCP"] == 2
    assert report.capture["undecodable_packets"] == 0


def test_read_capture_streams_instead_of_loading_the_file(tmp_path, monkeypatch):
    path = tmp_path / "a.pcap"
    write_pcap(path, [(1.0, _frame()), (2.0, _frame())])

    def forbidden_read_bytes(self):
        raise AssertionError("read_capture must stream, not load the file")

    monkeypatch.setattr("pathlib.Path.read_bytes", forbidden_read_bytes)
    capture = read_capture(path)
    assert len(capture.packets) == 2


def test_max_packets_does_not_parse_what_follows(tmp_path):
    path = tmp_path / "a.pcap"
    write_pcap(path, [(1.0, _frame()), (2.0, _frame())])
    path.write_bytes(path.read_bytes() + b"garbage-not-a-packet-header")
    capture = read_capture(path, max_packets=2)
    assert len(capture.packets) == 2
    assert capture.truncated_by_limit is True


def test_pcapng_max_packets_does_not_parse_what_follows(tmp_path):
    path = tmp_path / "a.pcapng"
    write_pcapng(path, [(1.0, _frame()), (2.0, _frame())])
    path.write_bytes(path.read_bytes() + b"\xde\xad\xbe\xef" * 8)
    capture = read_capture(path, max_packets=2)
    assert len(capture.packets) == 2
    assert capture.truncated_by_limit is True


def test_pcapng_ts_resol_above_nine_is_a_power_of_ten(tmp_path):
    path = tmp_path / "a.pcapng"
    write_pcapng(path, [(1.5, _frame())], ts_resol=10)
    capture = read_capture(path)
    assert capture.interfaces[0].ts_resol == pytest.approx(1e-10)
    assert capture.packets[0].ts == pytest.approx(1.5)


def test_capture_truncations_only_raise_pcap_error(tmp_path):
    ng_path = tmp_path / "a.pcapng"
    write_pcapng(ng_path, [(1.0, _frame(b"ng"))])
    valid_ng = ng_path.read_bytes()
    for cut in range(len(valid_ng)):
        try:
            read_capture_bytes(valid_ng[:cut])
        except PcapError:
            pass
    pcap_path = tmp_path / "a.pcap"
    write_pcap(pcap_path, [(1.0, _frame(b"pc"))])
    valid_pcap = pcap_path.read_bytes()
    for cut in range(len(valid_pcap)):
        try:
            read_capture_bytes(valid_pcap[:cut])
        except PcapError:
            pass
