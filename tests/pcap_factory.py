"""Synthetic packet and capture builders used by the tests.

Everything here is invented for tests: documentation-range addresses,
made-up names, and fake credentials that must never appear in tool output.
Checksums are left at zero; the analyser does not validate them.
"""

from __future__ import annotations

import struct

CLIENT = "192.0.2.10"
SERVER = "198.51.100.20"
DNS_SERVER = "192.0.2.53"
OTHER = "203.0.113.7"


def mac(raw: bytes) -> bytes:
    return bytes(raw)


def eth_frame(payload: bytes, ethertype: int = 0x0800, vlan_id: int | None = None) -> bytes:
    dst = b"\x02\x00\x00\x00\x00\x02"
    src = b"\x02\x00\x00\x00\x00\x01"
    if vlan_id is None:
        return dst + src + struct.pack(">H", ethertype) + payload
    return dst + src + struct.pack(">HHH", 0x8100, vlan_id, ethertype) + payload


def ipv4_packet(
    src: str,
    dst: str,
    proto: int,
    payload: bytes,
    *,
    ttl: int = 64,
    ident: int = 0x1234,
    flags_frag: int = 0,
) -> bytes:
    total_len = 20 + len(payload)
    header = struct.pack(
        ">BBHHHBBH",
        0x45,
        0,
        total_len,
        ident,
        flags_frag,
        ttl,
        proto,
        0,
    )
    return (
        header
        + bytes(int(part) for part in src.split("."))
        + bytes(int(part) for part in dst.split("."))
        + payload
    )


def ipv6_packet(
    src: str,
    dst: str,
    next_header: int,
    payload: bytes,
    *,
    hop_limit: int = 64,
) -> bytes:
    import ipaddress

    header = struct.pack(
        ">IHBB",
        0x60000000,
        len(payload),
        next_header,
        hop_limit,
    )
    return (
        header
        + ipaddress.IPv6Address(src).packed
        + ipaddress.IPv6Address(dst).packed
        + payload
    )


def tcp_segment(
    sport: int,
    dport: int,
    payload: bytes = b"",
    *,
    seq: int = 1000,
    ack: int = 1000,
    flags: int = 0x18,
) -> bytes:
    header = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 8192, 0, 0)
    return header + payload


def udp_datagram(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def tcp_frame(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    payload: bytes = b"",
    *,
    seq: int = 1000,
    ack: int = 1000,
    flags: int = 0x18,
    ethertype: int = 0x0800,
) -> bytes:
    segment = tcp_segment(sport, dport, payload, seq=seq, ack=ack, flags=flags)
    if ethertype == 0x86DD:
        packet = ipv6_packet(src, dst, 6, segment)
    else:
        packet = ipv4_packet(src, dst, 6, segment)
    return eth_frame(packet, ethertype=ethertype)


def udp_frame(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    datagram = udp_datagram(sport, dport, payload)
    return eth_frame(ipv4_packet(src, dst, 17, datagram))


def dns_name_wire(name: str) -> bytes:
    out = bytearray()
    for label in name.split("."):
        encoded = label.encode("ascii")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def dns_query(name: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    flags = 0x0100
    header = struct.pack(">HHHHHH", txid, flags, 1, 0, 0, 0)
    return header + dns_name_wire(name) + struct.pack(">HH", qtype, 1)


def dns_response_for(
    name: str,
    qtype: int,
    answers: list[tuple[int, bytes, int]],
    *,
    txid: int = 0x1234,
) -> bytes:
    flags = 0x8180
    header = struct.pack(">HHHHHH", txid, flags, 1, len(answers), 0, 0)
    question = dns_name_wire(name) + struct.pack(">HH", qtype, 1)
    out = bytearray(header + question)
    for rtype, rdata, ttl in answers:
        out.extend(b"\xc0\x0c")
        out.extend(struct.pack(">HHIH", rtype, 1, ttl, len(rdata)))
        out.extend(rdata)
    return bytes(out)


def tls_client_hello(sni: str) -> bytes:
    name = sni.encode("ascii")
    server_name_data = (
        struct.pack(">H", len(name) + 3)
        + b"\x00"
        + struct.pack(">H", len(name))
        + name
    )
    extension = struct.pack(">HH", 0, len(server_name_data)) + server_name_data
    client_hello = (
        struct.pack(">H", 0x0303)
        + bytes(range(32))
        + b"\x00"
        + struct.pack(">H", 2)
        + b"\x00\x2f"
        + b"\x01\x00"
        + struct.pack(">H", len(extension))
        + extension
    )
    handshake = b"\x01" + len(client_hello).to_bytes(3, "big") + client_hello
    record = b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake
    return record


def write_pcap(
    path,
    frames,
    *,
    linktype: int = 1,
    endian: str = "<",
    resolution: str = "us",
    snaplen: int = 65535,
) -> None:
    if resolution == "us":
        magic = b"\xd4\xc3\xb2\xa1" if endian == "<" else b"\xa1\xb2\xc3\xd4"
        divisor = 1_000_000
    else:
        magic = b"\x4d\x3c\xb2\xa1" if endian == "<" else b"\xa1\xb2\x3c\x4d"
        divisor = 1_000_000_000
    out = bytearray(magic)
    out.extend(
        struct.pack(f"{endian}HHIIII", 2, 4, 0, 0, snaplen, linktype)
    )
    for ts, frame in frames:
        sec = int(ts)
        frac = round((ts - sec) * divisor)
        if frac >= divisor:
            sec += 1
            frac -= divisor
        out.extend(struct.pack(f"{endian}IIII", sec, frac, len(frame), len(frame)))
        out.extend(frame)
    path.write_bytes(bytes(out))


def _pcapng_block(block_type: int, body: bytes, endian: str) -> bytes:
    padded = body + b"\x00" * ((4 - len(body) % 4) % 4)
    total = 12 + len(padded)
    if block_type == 0x0A0D0D0A:
        type_bytes = b"\x0a\x0d\x0d\x0a"
    else:
        type_bytes = struct.pack(f"{endian}I", block_type)
    return (
        type_bytes
        + struct.pack(f"{endian}I", total)
        + padded
        + struct.pack(f"{endian}I", total)
    )


def _pcapng_section(endian: str) -> bytes:
    body = struct.pack(f"{endian}IHHq", 0x1A2B3C4D, 1, 0, -1)
    return _pcapng_block(0x0A0D0D0A, body, endian)


def _pcapng_interface(
    linktype: int, endian: str, snaplen: int = 65535, ts_resol: int | None = None
) -> bytes:
    body = struct.pack(f"{endian}HHI", linktype, 0, snaplen)
    if ts_resol is not None:
        opt_value = bytes([ts_resol])
        padded_opt = opt_value + b"\x00" * 3
        options = struct.pack(f"{endian}HH", 9, 1) + padded_opt + struct.pack(f"{endian}HH", 0, 0)
        body += options
    return _pcapng_block(1, body, endian)


def _pcapng_epb(ts: float, frame: bytes, interface_id: int, endian: str, scale: int) -> bytes:
    ticks = round(ts * scale)
    body = struct.pack(
        f"{endian}IIIII",
        interface_id,
        (ticks >> 32) & 0xFFFFFFFF,
        ticks & 0xFFFFFFFF,
        len(frame),
        len(frame),
    ) + frame
    return _pcapng_block(6, body, endian)


def write_pcapng(
    path,
    frames,
    *,
    linktype: int = 1,
    endian: str = "<",
    interfaces: list[int] | None = None,
    ts_resol: int = 6,
) -> None:
    """frames: (ts, frame) or (ts, frame, interface_id)."""
    scale = 10**ts_resol if ts_resol < 0x80 else 2 ** (ts_resol & 0x7F)
    # For ts_resol given as a power-of-two code (>=128), scale is handled
    # by the caller passing scale-consistent timestamps; tests use 6.
    if ts_resol >= 0x80:
        scale = 2 ** (ts_resol & 0x7F)
    linktypes = interfaces if interfaces is not None else [linktype]
    out = bytearray(_pcapng_section(endian))
    for interface_linktype in linktypes:
        out.extend(_pcapng_interface(interface_linktype, endian, ts_resol=ts_resol))
    for item in frames:
        if len(item) == 3:
            ts, frame, interface_id = item
        else:
            ts, frame = item
            interface_id = 0
        out.extend(_pcapng_epb(ts, frame, interface_id, endian, scale))
    path.write_bytes(bytes(out))


def write_pcapng_spb(path, frames, *, linktype: int = 1, endian: str = "<") -> None:
    out = bytearray(_pcapng_section(endian))
    out.extend(_pcapng_interface(linktype, endian))
    for frame in frames:
        body = struct.pack(f"{endian}I", len(frame)) + frame
        out.extend(_pcapng_block(3, body, endian))
    path.write_bytes(bytes(out))


def demo_frames(base_ts: float = 1_700_000_000.0):
    """The capture used for the README example. Invented test data only."""
    frames = []
    frames.append(
        (
            base_ts,
            udp_frame(CLIENT, DNS_SERVER, 53000, 53, dns_query("www.example.com", 1, 0x1111)),
        )
    )
    frames.append(
        (
            base_ts + 1,
            udp_frame(
                CLIENT,
                DNS_SERVER,
                53001,
                53,
                dns_query("a3f9k2m7x8q1w5e9r4t6y0u2i8o3p5abcd.example.com", 16, 0x2222),
            ),
        )
    )
    frames.append(
        (
            base_ts + 2,
            tcp_frame(
                CLIENT,
                SERVER,
                49152,
                80,
                b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
                seq=1000,
                ack=5000,
            ),
        )
    )
    frames.append(
        (
            base_ts + 3,
            tcp_frame(
                SERVER,
                CLIENT,
                80,
                49152,
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
                seq=5000,
                ack=1048,
            ),
        )
    )
    frames.append(
        (
            base_ts + 4,
            tcp_frame(
                SERVER,
                CLIENT,
                21,
                49153,
                b"220 files.example.com ready\r\n",
                seq=2000,
                ack=3000,
            ),
        )
    )
    frames.append(
        (
            base_ts + 5,
            tcp_frame(
                CLIENT,
                SERVER,
                49153,
                21,
                b"USER analyst\r\nPASS SyntheticDemoPass!\r\n",
                seq=3000,
                ack=2030,
            ),
        )
    )
    frames.append(
        (
            base_ts + 6,
            tcp_frame(
                SERVER,
                CLIENT,
                21,
                49153,
                b"230 logged in\r\n",
                seq=2030,
                ack=3042,
            ),
        )
    )
    for index in range(5):
        frames.append(
            (
                base_ts + 10 + index * 10,
                udp_frame(CLIENT, "198.51.100.99", 50000, 9999, b"ping-0001"),
            )
        )
    frames.sort(key=lambda item: item[0])
    return frames


def write_demo_capture(path) -> None:
    write_pcap(path, demo_frames())
