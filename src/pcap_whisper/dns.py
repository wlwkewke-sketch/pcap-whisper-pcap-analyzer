"""DNS message parsing and name heuristics.

Heuristics here produce labelled leads, not verdicts. A high-entropy or
over-long label can be a tunnel, a CDN hostname, a hash, or a
tracking identifier. The report says so.
"""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field

__all__ = [
    "DnsMessage",
    "DnsQuestion",
    "DnsRecord",
    "DnsError",
    "entropy",
    "name_reasons",
    "parent_domain",
    "parse_dns_message",
]

QTYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    65: "HTTPS",
    255: "ANY",
}


class DnsError(ValueError):
    pass


@dataclass(frozen=True)
class DnsQuestion:
    name: str
    qtype: int
    qclass: int

    @property
    def qtype_name(self) -> str:
        return QTYPE_NAMES.get(self.qtype, f"TYPE{self.qtype}")


@dataclass(frozen=True)
class DnsRecord:
    name: str
    rtype: int
    rclass: int
    ttl: int
    rdata: bytes

    @property
    def rtype_name(self) -> str:
        return QTYPE_NAMES.get(self.rtype, f"TYPE{self.rtype}")


@dataclass
class DnsMessage:
    txid: int
    is_response: bool
    opcode: int
    questions: list[DnsQuestion] = field(default_factory=list)
    answers: list[DnsRecord] = field(default_factory=list)
    authorities: list[DnsRecord] = field(default_factory=list)
    additionals: list[DnsRecord] = field(default_factory=list)


def parse_dns_message(data: bytes) -> DnsMessage:
    if len(data) < 12:
        raise DnsError("truncated DNS header")
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from(
        ">HHHHHH", data, 0
    )
    message = DnsMessage(
        txid=txid,
        is_response=bool(flags & 0x8000),
        opcode=(flags >> 11) & 0x0F,
    )
    offset = 12
    for _ in range(qdcount):
        name, offset = _read_name(data, offset)
        if offset + 4 > len(data):
            raise DnsError("truncated DNS question")
        qtype, qclass = struct.unpack_from(">HH", data, offset)
        offset += 4
        message.questions.append(
            DnsQuestion(name=name, qtype=qtype, qclass=qclass)
        )
    for section, count in (
        (message.answers, ancount),
        (message.authorities, nscount),
        (message.additionals, arcount),
    ):
        for _ in range(count):
            name, offset = _read_name(data, offset)
            if offset + 10 > len(data):
                raise DnsError("truncated DNS resource record")
            rtype, rclass, ttl, rdlen = struct.unpack_from(">HHIH", data, offset)
            offset += 10
            if offset + rdlen > len(data):
                raise DnsError("truncated DNS rdata")
            section.append(
                DnsRecord(
                    name=name,
                    rtype=rtype,
                    rclass=rclass,
                    ttl=ttl,
                    rdata=data[offset : offset + rdlen],
                )
            )
            offset += rdlen
    return message


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    next_offset = offset
    jumps = 0
    while True:
        if offset >= len(data):
            raise DnsError("truncated DNS name")
        length = data[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DnsError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if pointer >= len(data):
                raise DnsError("DNS compression pointer out of bounds")
            if not jumped:
                next_offset = offset + 2
            jumped = True
            jumps += 1
            if jumps > 20:
                raise DnsError("DNS compression pointer loop")
            offset = pointer
            continue
        if length & 0xC0:
            raise DnsError("invalid DNS label type")
        offset += 1
        if offset + length > len(data):
            raise DnsError("truncated DNS label")
        labels.append(data[offset : offset + length].decode("utf-8", errors="replace"))
        offset += length
    return ".".join(labels), next_offset


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = len(text)
    value = 0.0
    for count in counts.values():
        probability = count / total
        value -= probability * math.log2(probability)
    return value


def parent_domain(name: str) -> str:
    """Last two labels, lowercased (DNS names are case-insensitive).

    An approximation: there is no public-suffix list.
    """
    labels = [label for label in name.rstrip(".").split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels).lower()
    return ".".join(labels[-2:]).lower()


# Thresholds for the labelled leads. Kept in one place so they are easy to audit.
LONG_LABEL = 32
ENTROPY_LABEL_MIN_LEN = 16
ENTROPY_THRESHOLD = 3.7
LONG_NAME = 100


def name_reasons(name: str) -> list[str]:
    reasons: list[str] = []
    labels = [label for label in name.rstrip(".").split(".") if label]
    if len(name.rstrip(".")) > LONG_NAME:
        reasons.append(f"name is {len(name.rstrip('.'))} characters (over {LONG_NAME})")
    for label in labels:
        if len(label) >= LONG_LABEL:
            reasons.append(
                f"label {label[:40]!r}... is {len(label)} characters "
                f"(at least {LONG_LABEL})"
                if len(label) > 40
                else f"label {label!r} is {len(label)} characters "
                f"(at least {LONG_LABEL})"
            )
        if (
            len(label) >= ENTROPY_LABEL_MIN_LEN
            and entropy(label.lower()) >= ENTROPY_THRESHOLD
        ):
            reasons.append(
                f"label {label!r} has high entropy "
                f"({entropy(label.lower()):.2f} bits/char over {ENTROPY_THRESHOLD:.1f})"
            )
    # De-duplicate while keeping order (one finding per name, reasons merged).
    seen: set[str] = set()
    unique: list[str] = []
    for reason in reasons:
        if reason not in seen:
            seen.add(reason)
            unique.append(reason)
    return unique
