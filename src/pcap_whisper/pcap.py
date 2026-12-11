"""Classic pcap and pcapng reading, standard library only.

Files are streamed block by block and packet by packet; the whole
capture is never loaded into memory. ``--max-packets`` stops the read
at the limit without parsing what follows.
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

__all__ = [
    "Capture",
    "Interface",
    "PacketRecord",
    "PcapError",
    "read_capture",
    "read_capture_bytes",
]

_CHUNK = 65536


class PcapError(ValueError):
    """Raised when a capture file cannot be parsed."""


@dataclass(frozen=True)
class PacketRecord:
    ts: float
    data: bytes
    wire_len: int
    interface_id: int = 0

    @property
    def cap_len(self) -> int:
        return len(self.data)


@dataclass(frozen=True)
class Interface:
    linktype: int
    snaplen: int = 0
    ts_resol: float = 1e-6
    description: str = ""


@dataclass
class Capture:
    fmt: str
    packets: list[PacketRecord] = field(default_factory=list)
    interfaces: list[Interface] = field(default_factory=list)
    snaplen: int = 0
    version_major: int = 2
    version_minor: int = 4
    truncated_by_limit: bool = False

    @property
    def linktype(self) -> int:
        if self.interfaces:
            return self.interfaces[0].linktype
        return 0

    @property
    def wire_bytes(self) -> int:
        return sum(packet.wire_len for packet in self.packets)

    @property
    def captured_bytes(self) -> int:
        return sum(packet.cap_len for packet in self.packets)


# Classic pcap magics, keyed by the first four bytes as read from the file:
# a1b2c3d4 big-endian and d4c3b2a1 little-endian, microsecond resolution;
# a1b23c4d big-endian and 4d3cb2a1 little-endian, nanosecond resolution.
_PCAPP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}

_PCAPNG_SECTION_MAGIC = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BYTE_ORDER_MAGIC = 0x1A2B3C4D

# Block types (read in the section byte order).
_BLOCK_SHB = 0x0A0D0D0A
_BLOCK_IDB = 0x00000001
_BLOCK_SPB = 0x00000003
_BLOCK_EPB = 0x00000006


def read_capture(path: str | Path, max_packets: int | None = None) -> Capture:
    """Stream a capture file from disk, one packet at a time."""
    with open(path, "rb") as stream:
        return _read_stream(stream, max_packets)


def read_capture_bytes(data: bytes, max_packets: int | None = None) -> Capture:
    return _read_stream(io.BytesIO(data), max_packets)


def _read_exact(stream: BinaryIO, count: int, error: str) -> bytes:
    """Read exactly ``count`` bytes in chunks, or raise ``error``."""
    if count == 0:
        return b""
    chunks: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = stream.read(min(remaining, _CHUNK))
        if not chunk:
            raise PcapError(error)
        chunks.append(chunk)
        remaining -= len(chunk)
    if len(chunks) == 1:
        return chunks[0]
    return b"".join(chunks)


def _discard_exact(stream: BinaryIO, count: int, error: str) -> None:
    remaining = count
    while remaining > 0:
        chunk = stream.read(min(remaining, _CHUNK))
        if not chunk:
            raise PcapError(error)
        remaining -= len(chunk)


def _stream_size(stream: BinaryIO) -> int | None:
    try:
        position = stream.tell()
        stream.seek(0, io.SEEK_END)
        size = stream.tell()
        stream.seek(position, io.SEEK_SET)
        return size
    except (OSError, ValueError):
        return None


def _read_stream(stream: BinaryIO, max_packets: int | None) -> Capture:
    if max_packets is not None and max_packets < 1:
        raise PcapError("max_packets must be at least 1")
    magic = stream.read(4)
    if len(magic) < 4:
        raise PcapError("file is too short to be a pcap or pcapng capture")
    stream.seek(0)
    if magic == _PCAPNG_SECTION_MAGIC:
        return _read_pcapng(stream, max_packets)
    if magic in _PCAPP_MAGICS:
        return _read_pcap(stream, max_packets)
    raise PcapError(
        "unrecognised capture format: expected classic pcap or pcapng magic"
    )


def _read_pcap(stream: BinaryIO, max_packets: int | None) -> Capture:
    size = _stream_size(stream)
    magic = _read_exact(stream, 4, "truncated classic pcap global header")
    endian, divisor = _PCAPP_MAGICS[magic]
    rest = _read_exact(stream, 20, "truncated classic pcap global header")
    major, minor, _thiszone, _sigfigs, snaplen, linktype = struct.unpack(
        f"{endian}HHIIII", rest
    )
    capture = Capture(
        fmt="pcap",
        interfaces=[
            Interface(linktype=linktype, snaplen=snaplen, ts_resol=1.0 / divisor)
        ],
        snaplen=snaplen,
        version_major=major,
        version_minor=minor,
    )
    header = struct.Struct(f"{endian}IIII")
    offset = 24
    while True:
        if max_packets is not None and len(capture.packets) >= max_packets:
            # One byte is enough to know more follows; the rest is not read.
            capture.truncated_by_limit = bool(stream.read(1))
            return capture
        header_bytes = stream.read(header.size)
        if not header_bytes:
            return capture
        if len(header_bytes) < header.size:
            raise PcapError(f"truncated packet header at offset {offset}")
        ts_sec, ts_frac, incl_len, orig_len = header.unpack(header_bytes)
        offset += header.size
        if snaplen and incl_len > snaplen:
            raise PcapError(
                f"packet captured length {incl_len} exceeds snaplen {snaplen} "
                f"at offset {offset}"
            )
        if orig_len < incl_len:
            raise PcapError(
                f"packet wire length {orig_len} is shorter than captured "
                f"length {incl_len} at offset {offset}"
            )
        if ts_frac >= divisor:
            raise PcapError(
                f"packet timestamp fraction {ts_frac} is out of range at offset {offset}"
            )
        if size is not None and size - offset < incl_len:
            raise PcapError(
                f"truncated packet data at offset {offset}: "
                f"header promises {incl_len} bytes, {size - offset} remain"
            )
        packet_data = _read_exact(
            stream,
            incl_len,
            f"truncated packet data at offset {offset}: "
            f"header promises {incl_len} bytes",
        )
        offset += incl_len
        ts = ts_sec + ts_frac / divisor
        capture.packets.append(
            PacketRecord(ts=ts, data=packet_data, wire_len=orig_len)
        )


def _check_block_length(total_len: int, offset: int, file_len: int | None) -> None:
    if total_len < 12 or total_len % 4 != 0:
        raise PcapError(f"invalid pcapng block length {total_len} at offset {offset}")
    if file_len is not None and offset + total_len > file_len:
        raise PcapError(
            f"truncated pcapng block at offset {offset}: "
            f"length {total_len} exceeds remaining {file_len - offset} bytes"
        )


def _read_trailing(stream: BinaryIO, endian: str, offset: int) -> int:
    raw = _read_exact(
        stream, 4, f"truncated pcapng block at offset {offset}"
    )
    return struct.unpack(f"{endian}I", raw)[0]


def _check_trailing(trailing: int, total_len: int, offset: int) -> None:
    if trailing != total_len:
        raise PcapError(
            f"pcapng block length mismatch at offset {offset}: "
            f"leading {total_len}, trailing {trailing}"
        )


def _finish_pcapng(capture: Capture) -> Capture:
    if not capture.interfaces and capture.packets:
        raise PcapError("pcapng packets present but no interface description block")
    if capture.interfaces:
        capture.snaplen = capture.interfaces[0].snaplen
    return capture


def _read_pcapng(stream: BinaryIO, max_packets: int | None) -> Capture:
    capture = Capture(fmt="pcapng")
    size = _stream_size(stream)
    offset = 0
    endian: str | None = None
    # Interface ids in packet blocks are section-relative. Keep every
    # section's interfaces (global ids) and map through this base offset.
    section_base = 0
    while True:
        if max_packets is not None and len(capture.packets) >= max_packets:
            capture.truncated_by_limit = bool(stream.read(1))
            return _finish_pcapng(capture)
        block_start = offset
        type_bytes = stream.read(4)
        if not type_bytes:
            break
        if len(type_bytes) < 4:
            raise PcapError(f"truncated pcapng block header at offset {block_start}")
        offset += 4
        if type_bytes == _PCAPNG_SECTION_MAGIC:
            endian, total_len = _read_section_header(
                stream, capture, block_start, size
            )
            offset = block_start + total_len
            section_base = len(capture.interfaces)
            continue
        if endian is None:
            raise PcapError("pcapng block before any section header block")
        len_bytes = _read_exact(
            stream, 4, f"truncated pcapng block header at offset {block_start}"
        )
        offset += 4
        block_type, total_len = struct.unpack(f"{endian}II", type_bytes + len_bytes)
        _check_block_length(total_len, block_start, size)
        body_len = total_len - 12
        if block_type == _BLOCK_IDB:
            body = _read_exact(
                stream, body_len, f"truncated pcapng block at offset {block_start}"
            )
            offset += body_len
            trailing = _read_trailing(stream, endian, block_start)
            offset += 4
            _check_trailing(trailing, total_len, block_start)
            capture.interfaces.append(_parse_interface_block(body, endian))
        elif block_type == _BLOCK_EPB:
            if body_len < 20:
                raise PcapError("truncated pcapng enhanced packet block")
            header = _read_exact(
                stream, 20, f"truncated pcapng block at offset {block_start}"
            )
            offset += 20
            record, cap_len = _enhanced_header(
                header, endian, capture, section_base, body_len
            )
            data = _read_exact(
                stream,
                cap_len,
                "truncated packet data in pcapng enhanced packet block",
            )
            offset += cap_len
            remainder = body_len - 20 - cap_len
            _discard_exact(
                stream, remainder, f"truncated pcapng block at offset {block_start}"
            )
            offset += remainder
            trailing = _read_trailing(stream, endian, block_start)
            offset += 4
            _check_trailing(trailing, total_len, block_start)
            capture.packets.append(
                PacketRecord(
                    ts=record.ts,
                    data=data,
                    wire_len=record.wire_len,
                    interface_id=record.interface_id,
                )
            )
        elif block_type == _BLOCK_SPB:
            if body_len < 4:
                raise PcapError("truncated pcapng simple packet block")
            wire_bytes = _read_exact(
                stream, 4, f"truncated pcapng block at offset {block_start}"
            )
            offset += 4
            wire_len = struct.unpack(f"{endian}I", wire_bytes)[0]
            interface = _interface_for(capture, section_base)
            cap_len = (
                min(wire_len, interface.snaplen) if interface.snaplen else wire_len
            )
            if cap_len > body_len - 4:
                raise PcapError("truncated packet data in pcapng simple packet block")
            data = _read_exact(
                stream,
                cap_len,
                "truncated packet data in pcapng simple packet block",
            )
            offset += cap_len
            remainder = body_len - 4 - cap_len
            _discard_exact(
                stream, remainder, f"truncated pcapng block at offset {block_start}"
            )
            offset += remainder
            trailing = _read_trailing(stream, endian, block_start)
            offset += 4
            _check_trailing(trailing, total_len, block_start)
            capture.packets.append(
                PacketRecord(
                    ts=0.0, data=data, wire_len=wire_len, interface_id=section_base
                )
            )
        else:
            # Other block types are skipped; their payload is not needed here.
            _discard_exact(
                stream, body_len, f"truncated pcapng block at offset {block_start}"
            )
            offset += body_len
            trailing = _read_trailing(stream, endian, block_start)
            offset += 4
            _check_trailing(trailing, total_len, block_start)
    return _finish_pcapng(capture)


def _read_section_header(
    stream: BinaryIO,
    capture: Capture,
    block_start: int,
    size: int | None,
) -> tuple[str, int]:
    err = f"truncated pcapng section header block at offset {block_start}"
    len_bytes = _read_exact(stream, 4, err)
    bom_bytes = _read_exact(stream, 4, err)
    magic_be = struct.unpack(">I", bom_bytes)[0]
    magic_le = struct.unpack("<I", bom_bytes)[0]
    if magic_be == _PCAPNG_BYTE_ORDER_MAGIC:
        endian = ">"
    elif magic_le == _PCAPNG_BYTE_ORDER_MAGIC:
        endian = "<"
    else:
        raise PcapError(f"bad pcapng byte-order magic at offset {block_start}")
    total_len = struct.unpack(f"{endian}I", len_bytes)[0]
    _check_block_length(total_len, block_start, size)
    if total_len < 28:
        raise PcapError(
            f"invalid pcapng section header block length {total_len} "
            f"at offset {block_start}"
        )
    rest = _read_exact(stream, total_len - 16, err)
    major, minor = struct.unpack_from(f"{endian}HH", rest, 0)
    trailing = _read_trailing(stream, endian, block_start)
    _check_trailing(trailing, total_len, block_start)
    capture.version_major = major
    capture.version_minor = minor
    return endian, total_len


def _parse_options(data: bytes, start: int, end: int, endian: str) -> dict[int, bytes]:
    options: dict[int, bytes] = {}
    offset = start
    opt_header = struct.Struct(f"{endian}HH")
    while offset + opt_header.size <= end:
        code, length = opt_header.unpack_from(data, offset)
        offset += opt_header.size
        if code == 0:
            break
        if offset + length > end:
            raise PcapError("truncated pcapng option")
        options[code] = data[offset : offset + length]
        offset += length + ((4 - length % 4) % 4)
    return options


def _ts_resol_from_options(options: dict[int, bytes]) -> float:
    raw = options.get(9)  # if_tsresol
    if not raw:
        return 1e-6
    value = raw[0]
    if value & 0x80:
        return 2.0 ** -(value & 0x7F)
    return 10.0 ** -value


def _parse_interface_block(body: bytes, endian: str) -> Interface:
    if len(body) < 8:
        raise PcapError("truncated pcapng interface description block")
    linktype, _reserved, snaplen = struct.unpack_from(f"{endian}HHI", body, 0)
    options = _parse_options(body, 8, len(body), endian)
    description = ""
    raw_desc = options.get(2)  # if_description
    if raw_desc:
        description = raw_desc.decode("utf-8", errors="replace")
    return Interface(
        linktype=linktype,
        snaplen=snaplen,
        ts_resol=_ts_resol_from_options(options),
        description=description,
    )


def _interface_for(capture: Capture, interface_id: int) -> Interface:
    if not capture.interfaces:
        raise PcapError("pcapng packet block before any interface description block")
    if interface_id >= len(capture.interfaces):
        raise PcapError(
            f"pcapng packet references interface {interface_id}, "
            f"only {len(capture.interfaces)} defined"
        )
    return capture.interfaces[interface_id]


def _enhanced_header(
    header: bytes,
    endian: str,
    capture: Capture,
    section_base: int,
    body_len: int,
) -> tuple[PacketRecord, int]:
    section_interface_id, ts_high, ts_low, cap_len, wire_len = struct.unpack(
        f"{endian}IIIII", header
    )
    interface_id = section_base + section_interface_id
    interface = _interface_for(capture, interface_id)
    if interface.snaplen and cap_len > interface.snaplen:
        raise PcapError(
            f"packet captured length {cap_len} exceeds snaplen "
            f"{interface.snaplen} in pcapng enhanced packet block"
        )
    if wire_len < cap_len:
        raise PcapError(
            "packet wire length is shorter than captured length "
            "in pcapng enhanced packet block"
        )
    if cap_len > body_len - 20:
        raise PcapError("truncated packet data in pcapng enhanced packet block")
    ts = ((ts_high << 32) | ts_low) * interface.ts_resol
    # Data is filled in by the caller once it has been read.
    return (
        PacketRecord(ts=ts, data=b"", wire_len=wire_len, interface_id=interface_id),
        cap_len,
    )
