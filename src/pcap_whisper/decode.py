"""Ethernet / IP / TCP / UDP decoding for captured frames.

Checksums are not validated. A capture taken on the host that sent the
traffic often carries checksum-offload placeholder values, so a checksum
check would mostly flag the capturing setup, not the traffic.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

from pcap_whisper.pcap import Capture, PacketRecord

__all__ = [
    "LINKTYPE_NAMES",
    "DecodedPacket",
    "decode_capture",
    "decode_frame",
]

LINKTYPE_NAMES = {
    0: "BSD loopback",
    1: "Ethernet",
    12: "Raw IP",
    101: "Raw IP",
    108: "Loopback",
    113: "Linux cooked (SLL)",
    276: "Linux cooked v2 (SLL2)",
}

_ETHERTYPE_IPV4 = 0x0800
_ETHERTYPE_IPV6 = 0x86DD
_ETHERTYPE_VLAN = 0x8100
_ETHERTYPE_QINQ = 0x88A8

_PROTO_ICMP = 1
_PROTO_TCP = 6
_PROTO_UDP = 17
_PROTO_ICMPV6 = 58


@dataclass
class DecodedPacket:
    index: int
    ts: float
    wire_len: int
    cap_len: int
    interface_id: int = 0
    src_mac: str = ""
    dst_mac: str = ""
    ethertype: int | None = None
    vlan_ids: list[int] = field(default_factory=list)
    ip_version: int | None = None
    src_ip: str = ""
    dst_ip: str = ""
    ip_proto: int | None = None
    ttl: int | None = None
    fragmented: bool = False
    fragment_offset: int = 0
    transport: str = ""
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str = ""
    seq: int | None = None
    ack: int | None = None
    payload: bytes = b""
    decode_error: str = ""
    truncated: bool = False
    _transport_data: bytes = field(default=b"", repr=False)


def decode_capture(capture: Capture) -> list[DecodedPacket]:
    interfaces = capture.interfaces or []
    packets: list[DecodedPacket] = []
    for index, record in enumerate(capture.packets):
        if record.interface_id < len(interfaces):
            linktype = interfaces[record.interface_id].linktype
        elif interfaces:
            linktype = interfaces[0].linktype
        else:
            linktype = 0
        packets.append(decode_frame(record, index, linktype))
    return packets


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def decode_frame(record: PacketRecord, index: int, linktype: int) -> DecodedPacket:
    packet = DecodedPacket(
        index=index,
        ts=record.ts,
        wire_len=record.wire_len,
        cap_len=record.cap_len,
        interface_id=record.interface_id,
        truncated=record.wire_len > record.cap_len,
    )
    data = record.data
    try:
        ip_data, ethertype = _strip_link_layer(data, linktype, packet)
    except _DecodeError as exc:
        packet.decode_error = str(exc)
        return packet
    if ip_data is None:
        return packet
    packet.ethertype = ethertype
    if ethertype is not None and ethertype not in (_ETHERTYPE_IPV4, _ETHERTYPE_IPV6):
        # ARP, LLDP and other link-layer traffic: counted in the packet
        # total, but it is not IP and not a decode failure.
        return packet
    if not ip_data:
        packet.decode_error = "empty network-layer payload"
        return packet
    try:
        _decode_ip(ip_data, packet)
    except _DecodeError as exc:
        packet.decode_error = str(exc)
    return packet


class _DecodeError(ValueError):
    pass


def _unwrap_vlan_tags(
    data: bytes, offset: int, ethertype: int, packet: DecodedPacket
) -> tuple[int, int]:
    while ethertype in (_ETHERTYPE_VLAN, _ETHERTYPE_QINQ):
        if len(data) < offset + 4:
            raise _DecodeError("truncated VLAN header")
        tci = struct.unpack_from(">H", data, offset)[0]
        packet.vlan_ids.append(tci & 0x0FFF)
        ethertype = struct.unpack_from(">H", data, offset + 2)[0]
        offset += 4
    return offset, ethertype


def _strip_link_layer(
    data: bytes, linktype: int, packet: DecodedPacket
) -> tuple[bytes | None, int | None]:
    if linktype == 1:  # Ethernet
        if len(data) < 14:
            raise _DecodeError("truncated Ethernet header")
        packet.dst_mac = _mac(data[0:6])
        packet.src_mac = _mac(data[6:12])
        ethertype = struct.unpack_from(">H", data, 12)[0]
        offset = 14
        while ethertype in (_ETHERTYPE_VLAN, _ETHERTYPE_QINQ):
            if len(data) < offset + 4:
                raise _DecodeError("truncated VLAN header")
            tci = struct.unpack_from(">H", data, offset)[0]
            packet.vlan_ids.append(tci & 0x0FFF)
            ethertype = struct.unpack_from(">H", data, offset + 2)[0]
            offset += 4
        if ethertype < 0x0600:
            # 802.3 length field: LLC/SNAP payloads are not decoded here.
            return None, ethertype
        return data[offset:], ethertype
    if linktype in (101, 12):  # Raw IP
        return data, None
    if linktype == 113:  # Linux SLL
        if len(data) < 16:
            raise _DecodeError("truncated Linux SLL header")
        ethertype = struct.unpack_from(">H", data, 14)[0]
        offset, ethertype = _unwrap_vlan_tags(data, 16, ethertype, packet)
        return data[offset:], ethertype
    if linktype == 276:  # Linux SLL2
        if len(data) < 20:
            raise _DecodeError("truncated Linux SLL2 header")
        ethertype = struct.unpack_from(">H", data, 0)[0]
        offset, ethertype = _unwrap_vlan_tags(data, 20, ethertype, packet)
        return data[offset:], ethertype
    if linktype == 0:  # BSD loopback: 4-byte address family, host order
        if len(data) < 4:
            raise _DecodeError("truncated loopback header")
        return data[4:], None
    if linktype == 108:  # Loopback: 4-byte address family, network order
        if len(data) < 4:
            raise _DecodeError("truncated loopback header")
        family = struct.unpack_from(">I", data, 0)[0]
        if family not in (2, 24, 28, 30):
            raise _DecodeError(f"invalid loopback address family {family}")
        return data[4:], None
    raise _DecodeError(f"unsupported linktype {linktype}")


def _decode_ip(data: bytes, packet: DecodedPacket) -> None:
    version = data[0] >> 4
    if version == 4:
        _decode_ipv4(data, packet)
    elif version == 6:
        _decode_ipv6(data, packet)
    else:
        raise _DecodeError(f"unknown IP version {version}")
    if packet.fragmented:
        packet.transport = "fragment"
        return
    if packet.ip_proto == _PROTO_TCP:
        _decode_tcp(packet)
    elif packet.ip_proto == _PROTO_UDP:
        _decode_udp(packet)
    elif packet.ip_proto == _PROTO_ICMP:
        packet.transport = "icmp"
        packet.payload = packet._transport_data
    elif packet.ip_proto == _PROTO_ICMPV6:
        packet.transport = "icmpv6"
        packet.payload = packet._transport_data
    else:
        packet.transport = "other"
        packet.payload = packet._transport_data
    packet._transport_data = b""


def _decode_ipv4(data: bytes, packet: DecodedPacket) -> None:
    if len(data) < 20:
        raise _DecodeError("truncated IPv4 header")
    ihl = (data[0] & 0x0F) * 4
    if ihl < 20:
        raise _DecodeError(f"invalid IPv4 header length {ihl}")
    if len(data) < ihl:
        raise _DecodeError("truncated IPv4 options")
    total_len = struct.unpack_from(">H", data, 2)[0]
    flags_frag = struct.unpack_from(">H", data, 6)[0]
    packet.fragmented = bool(flags_frag & 0x2000) or bool(flags_frag & 0x1FFF)
    packet.fragment_offset = flags_frag & 0x1FFF
    packet.ttl = data[8]
    packet.ip_proto = data[9]
    packet.ip_version = 4
    packet.src_ip = str(ipaddress.IPv4Address(data[12:16]))
    packet.dst_ip = str(ipaddress.IPv4Address(data[16:20]))
    end = len(data) if total_len == 0 else min(total_len, len(data))
    if packet.fragment_offset:
        packet._transport_data = b""
        return
    packet._transport_data = data[ihl:end]


def _decode_ipv6(data: bytes, packet: DecodedPacket) -> None:
    if len(data) < 40:
        raise _DecodeError("truncated IPv6 header")
    payload_len = struct.unpack_from(">H", data, 4)[0]
    packet.ip_proto = data[6]
    packet.ttl = data[7]
    packet.ip_version = 6
    packet.src_ip = str(ipaddress.IPv6Address(data[8:24]))
    packet.dst_ip = str(ipaddress.IPv6Address(data[24:40]))
    end = len(data) if payload_len == 0 else min(40 + payload_len, len(data))
    offset = 40
    next_header = packet.ip_proto
    # Walk common extension headers; give up (transport "other") on the rest.
    while next_header in (0, 43, 51, 60, 135, 44):
        if next_header == 44:  # Fragment header: 8 bytes.
            if offset + 8 > end:
                raise _DecodeError("truncated IPv6 fragment header")
            offset_flags = struct.unpack_from(">H", data, offset + 2)[0]
            frag_off = offset_flags >> 3
            # The low bit is the More Fragments flag. A first fragment
            # (offset 0, M=1) is still a fragment; only an atomic
            # fragment (offset 0, M=0) carries a whole packet, so the
            # walk continues with whatever header follows it.
            packet.fragmented = frag_off > 0 or bool(offset_flags & 1)
            packet.fragment_offset = frag_off
            packet.ip_proto = data[offset]
            if packet.fragmented:
                packet._transport_data = b""
                return
            next_header = data[offset]
            offset += 8
            continue
        if offset + 2 > end:
            raise _DecodeError("truncated IPv6 extension header")
        if next_header == 51:  # AH: length field counts 4-octet units, minus 2.
            header_len = (data[offset + 1] + 2) * 4
        else:
            header_len = (data[offset + 1] + 1) * 8
        if offset + header_len > end:
            raise _DecodeError("truncated IPv6 extension header")
        next_header = data[offset]
        packet.ip_proto = next_header
        offset += header_len
    packet.ip_proto = next_header
    packet._transport_data = data[offset:end]


def _decode_tcp(packet: DecodedPacket) -> None:
    data = packet._transport_data
    if len(data) < 20:
        raise _DecodeError("truncated TCP header")
    packet.transport = "tcp"
    packet.src_port, packet.dst_port, packet.seq, packet.ack = struct.unpack_from(
        ">HHII", data, 0
    )
    data_offset = (data[12] >> 4) * 4
    if data_offset < 20:
        raise _DecodeError(f"invalid TCP header length {data_offset}")
    if len(data) < data_offset:
        raise _DecodeError("truncated TCP options")
    flags_byte = data[13]
    names = []
    for bit, name in (
        (0x01, "FIN"),
        (0x02, "SYN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x10, "ACK"),
        (0x20, "URG"),
        (0x40, "ECE"),
        (0x80, "CWR"),
    ):
        if flags_byte & bit:
            names.append(name)
    # NS flag lives in byte 12 bit 0.
    if data[12] & 0x01:
        names.append("NS")
    packet.tcp_flags = ",".join(names)
    packet.payload = data[data_offset:]


def _decode_udp(packet: DecodedPacket) -> None:
    data = packet._transport_data
    if len(data) < 8:
        raise _DecodeError("truncated UDP header")
    packet.transport = "udp"
    packet.src_port, packet.dst_port, length, _checksum = struct.unpack_from(
        ">HHHH", data, 0
    )
    end = len(data) if length == 0 else min(length, len(data))
    if length != 0 and length < 8:
        raise _DecodeError(f"invalid UDP length {length}")
    packet.payload = data[8:end]
