"""Turn decoded packets into an inventory, findings, and leads."""

from __future__ import annotations

import re
import statistics
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from pcap_whisper import __version__
from pcap_whisper.decode import LINKTYPE_NAMES, DecodedPacket, decode_capture
from pcap_whisper.dns import DnsError, name_reasons, parent_domain, parse_dns_message
from pcap_whisper.pcap import Capture
from pcap_whisper.redact import REDACTED, redact_text

__all__ = ["Finding", "Report", "analyze_capture"]

_SEVERITY_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

_SERVICE_HINTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    80: "http",
    110: "pop3",
    123: "ntp",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    9200: "elasticsearch",
}

_HTTP_REQUEST_RE = re.compile(
    r"^(GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS|TRACE|CONNECT|"
    r"PROPFIND|PROPPATCH|MKCOL|COPY|MOVE|LOCK|UNLOCK)[ \t]+(\S+)[ \t]+HTTP/1\.[01]\b",
    re.MULTILINE,
)
_HTTP_RESPONSE_RE = re.compile(r"^HTTP/1\.[01][ \t]+\d{3}\b", re.MULTILINE)
_FTP_PASS_RE = re.compile(r"^PASS[ \t]+\S+", re.IGNORECASE | re.MULTILINE)
_FTP_USER_RE = re.compile(r"^USER[ \t]+\S+", re.IGNORECASE | re.MULTILINE)
_FTP_CMD_RE = re.compile(
    r"^(USER|PASS|RETR|STOR|LIST|CWD|QUIT|TYPE|PASV|PORT|MKD|RMD|DELE|"
    r"AUTH|PBSZ|PROT|EPSV|EPRT|SITE|SYST|FEAT|RNFR|RNTO|STAT|NOOP|ACCT|"
    r"APPE|STOU|ABOR|REIN|HELP|ALLO|SMNT|STRU|MODE)[ \t\r]",
    re.IGNORECASE | re.MULTILINE,
)
_FTP_FILE_CMD_RE = re.compile(
    r"^(RETR|STOR|STOU|APPE|DELE|RMD|MKD|LIST|CWD|RNFR|RNTO)\b",
    re.IGNORECASE | re.MULTILINE,
)
_FTP_AUTH_TLS_RE = re.compile(r"^AUTH[ \t]+(TLS|SSL)\b", re.IGNORECASE | re.MULTILINE)
_GREETING_220_RE = re.compile(r"^220[ \t-]", re.MULTILINE)
_SMTP_CLIENT_RE = re.compile(
    r"^(HELO|EHLO|MAIL[ \t]+FROM:|RCPT[ \t]+TO:|DATA\b|AUTH[ \t]+\S+|"
    r"STARTTLS\b|QUIT\b|RSET\b|VRFY\b)",
    re.IGNORECASE | re.MULTILINE,
)
# AUTH takes a mechanism token and an optional initial response. Any
# mechanism counts, not only the common ones; TLS/SSL/PBSZ/PROT are FTP
# security commands, not SMTP SASL mechanisms, and are excluded by
# _smtp_auth_matches.
_SMTP_AUTH_RE = re.compile(
    r"^[ \t]*AUTH[ \t]+([A-Za-z0-9][A-Za-z0-9._+\-]*)(?:[ \t]+(\S+))?",
    re.IGNORECASE | re.MULTILINE,
)
_SMTP_NOT_MECHANISMS = {"TLS", "SSL", "PBSZ", "PROT"}
_KV_SHAPE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_-]*)([\"']?\s*[:=]\s*[\"']?)[^\s&,;\"']+"
)
_KV_QUOTED_SHAPE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_-]*)([\"']?\s*[:=]\s*[\"'])[^\"'\r\n]*"
)


def _smtp_auth_matches(text: str) -> list[re.Match[str]]:
    return [
        match
        for match in _SMTP_AUTH_RE.finditer(text)
        if match.group(1).upper() not in _SMTP_NOT_MECHANISMS
    ]


def _starts_like_http(text: str) -> bool:
    stripped = text.lstrip()
    return bool(
        _HTTP_REQUEST_RE.match(stripped) or _HTTP_RESPONSE_RE.match(stripped)
    )


def _detected_credential_key(key: str) -> bool:
    """Stricter than redaction: status fields are not credentials.

    ``token_count`` and ``password_changed`` describe state, while
    ``client_secret``, ``refresh_token`` and ``password_confirmation``
    name the credential itself. Redaction stays broad either way.
    """
    parts = [part for part in re.split(r"[-_]+", key.lower()) if part]
    if not parts:
        return False
    normalized = "".join(parts)
    strong_exact = {
        "password", "passwd", "pwd", "pass", "passphrase", "secret",
        "token", "apikey", "accesstoken", "authtoken", "refreshtoken",
        "idtoken", "sessionid", "clientsecret", "secretkey",
        "privatekey", "authkey", "credential", "credentials",
    }
    if normalized in strong_exact:
        return True
    if normalized.endswith(
        ("accesstoken", "authtoken", "refreshtoken", "idtoken",
         "sessionid", "clientsecret")
    ):
        return True
    if parts[-1] in (
        "password", "passwd", "pwd", "pass", "passphrase", "secret", "token",
    ):
        return True
    if len(parts) >= 2 and parts[-2:] == ["api", "key"]:
        return True
    if len(parts) >= 2 and parts[1] in ("confirmation", "field", "value", "hash"):
        return parts[0] in (
            "password", "passwd", "pwd", "pass", "passphrase", "secret", "token",
        )
    return False


def _has_credential_kv(text: str) -> bool:
    """Credential key=value or key: value shape, cookie headers aside.

    Cookie headers are redacted and reported with the session, but a
    cookie alone does not raise this to a credentials finding.
    """
    for line in text.splitlines():
        lowered = line.lstrip().lower()
        if lowered.startswith(("cookie:", "set-cookie:")):
            continue
        for pattern in (_KV_QUOTED_SHAPE_RE, _KV_SHAPE_RE):
            if any(
                _detected_credential_key(match.group(1))
                for match in pattern.finditer(line)
            ):
                return True
    return False


def _line_has_credential_shape(line: str) -> bool:
    lowered = line.lstrip().lower()
    if lowered.startswith(
        ("authorization:", "proxy-authorization:", "cookie:", "set-cookie:")
    ):
        return True
    if re.search(r"(?i)\b[a-z][a-z0-9+.\-]*://[^\s/:@]+:[^\s/@]+@", line):
        return True
    return _has_credential_kv(line)
_SMTP_SERVER_RE = re.compile(r"^(220|221|250|251|354|421|450|451|500|501|502|503|504|"
                             r"550|551|552|553)[ \t-]", re.MULTILINE)


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    what: str
    why: str
    evidence: list[str]
    remediation: str
    packets: list[int] = field(default_factory=list)
    tshark_filter: str = ""

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "title": self.title,
            "what": self.what,
            "why": self.why,
            "evidence": list(self.evidence),
            "remediation": self.remediation,
            "packets": list(self.packets),
            "tshark_filter": self.tshark_filter,
        }


@dataclass
class _Conversation:
    transport: str
    a_ip: str
    a_port: int
    b_ip: str
    b_port: int
    initiator: tuple[str, int]
    packets: list[DecodedPacket] = field(default_factory=list)
    tcp_flags: set[str] = field(default_factory=set)

    @property
    def key(self) -> tuple:
        ends = sorted([(self.a_ip, self.a_port), (self.b_ip, self.b_port)])
        return (self.transport, ends[0], ends[1])

    @property
    def wire_bytes(self) -> int:
        return sum(packet.wire_len for packet in self.packets)

    @property
    def payload_bytes(self) -> int:
        return sum(len(packet.payload) for packet in self.packets)

    def label(self) -> str:
        other_ip = self.b_ip if self.initiator == (self.a_ip, self.a_port) else self.a_ip
        other_port = self.b_port if self.initiator == (self.a_ip, self.a_port) else self.a_port
        return f"{self.initiator[0]}:{self.initiator[1]} -> {other_ip}:{other_port}"

    def server_port(self) -> int:
        # The well-known side, when exactly one side is below 1024.
        ports = [self.a_port, self.b_port]
        low = [port for port in ports if port and port < 1024]
        return low[0] if len(low) == 1 else self.b_port

    def assembled_bytes(self, endpoint: tuple[str, int]) -> bytes:
        return self._assemble(endpoint)[0]

    def _assemble(
        self, endpoint: tuple[str, int]
    ) -> tuple[bytes, list[bytes]]:
        """Payload bytes from one endpoint in TCP sequence order.

        Segments are sorted by sequence number (relative to the first
        segment seen, so 32-bit wrap is handled), overlapping and
        retransmitted bytes are kept once in the primary stream, and a
        gap in the sequence space becomes a line break instead of
        joining two fragments into a fake line. UDP has no sequence
        numbers, so its payloads stay in capture order.

        When a later segment disagrees with bytes already assembled
        (a conflicting retransmission), the primary stream keeps the
        first version, but the conflicting payload is returned as an
        alternative so text checks can see both versions instead of
        silently trusting whichever arrived first.
        """
        segments: list[tuple[int | None, int, bytes]] = []
        for packet in self.packets:
            if (packet.src_ip, packet.src_port) != endpoint:
                continue
            if not packet.payload:
                continue
            seq = packet.seq
            if seq is not None and "SYN" in packet.tcp_flags.split(","):
                seq += 1
            segments.append((seq, packet.index, packet.payload))
        if not segments:
            return b"", []
        if any(seq is None for seq, _index, _payload in segments):
            return b"".join(payload for _seq, _index, payload in segments), []
        reference = segments[0][0] or 0

        def relative(seq: int) -> int:
            return ((seq - reference + 2**31) % 2**32) - 2**31

        ordered = sorted(segments, key=lambda item: (relative(item[0] or 0), item[1]))
        stream = bytearray()
        assembled: dict[int, int] = {}
        conflicts: list[bytes] = []
        expected: int | None = None
        for seq, _index, payload in ordered:
            start = relative(seq or 0)
            end = start + len(payload)
            if expected is not None and start < expected:
                overlap_end = min(end, expected)
                differs = any(
                    assembled.get(pos) not in (None, payload[pos - start])
                    for pos in range(start, overlap_end)
                )
                if differs and payload not in conflicts:
                    conflicts.append(payload)
            if expected is None:
                stream.extend(payload)
                for offset, byte in enumerate(payload):
                    assembled[start + offset] = byte
            elif start > expected:
                stream.extend(b"\n")
                stream.extend(payload)
                for offset, byte in enumerate(payload):
                    assembled[start + offset] = byte
            elif end <= expected:
                continue
            elif start < expected:
                suffix = payload[expected - start :]
                stream.extend(suffix)
                for offset, byte in enumerate(suffix):
                    assembled[expected + offset] = byte
            else:
                stream.extend(payload)
                for offset, byte in enumerate(payload):
                    assembled[start + offset] = byte
            expected = end
        return bytes(stream), conflicts

    def text_from(self, endpoint: tuple[str, int]) -> str:
        primary, conflicts = self._assemble(endpoint)
        text = primary.decode("utf-8", errors="replace")
        if conflicts:
            extra = "\n".join(
                payload.decode("utf-8", errors="replace") for payload in conflicts
            )
            text = f"{text}\n{extra}"
        return text

    def server_endpoint(self, port: int) -> tuple[str, int]:
        if self.a_port == port:
            return (self.a_ip, self.a_port)
        if self.b_port == port:
            return (self.b_ip, self.b_port)
        return self.initiator

    def client_endpoint(self, server: tuple[str, int]) -> tuple[str, int]:
        if server == (self.a_ip, self.a_port):
            return (self.b_ip, self.b_port)
        return (self.a_ip, self.a_port)


@dataclass
class Report:
    source_name: str
    capture: dict
    protocols: dict[str, int]
    endpoints: list[dict]
    conversations: list[dict]
    dns_inventory: list[dict]
    dns_summary: dict
    findings: list[Finding]
    periodicity: list[dict]
    timeline: list[dict]
    warnings: list[str]

    def exit_code(self) -> int:
        if any(finding.severity in ("HIGH", "MEDIUM") for finding in self.findings):
            return 1
        return 0

    def to_dict(self) -> dict:
        return {
            "tool": "pcap-whisper",
            "version": __version__,
            "file": self.capture,
            "protocols": self.protocols,
            "endpoints": self.endpoints,
            "conversations": self.conversations,
            "dns": {"queries": self.dns_inventory, "summary": self.dns_summary},
            "findings": [finding.to_dict() for finding in self.findings],
            "periodicity": self.periodicity,
            "timeline": self.timeline,
            "warnings": self.warnings,
        }


def _text(payload: bytes) -> str:
    return payload.decode("utf-8", errors="replace")


def _lines(text: str) -> list[str]:
    return [line.strip() for line in text.splitlines() if line.strip()]


def _evidence_line(line: str, limit: int = 140) -> str:
    cleaned = redact_text(line.strip())
    return cleaned[:limit]


# Default service ports for the protocol predicate in a tshark filter.
# The predicate is added only when a finding packet actually uses that
# port, so dissector bindings on other ports are never assumed.
_FILTER_PORTS = {
    "FTP": ("ftp", 21),
    "HTTP": ("http", 80),
    "SMTP": ("smtp", 25),
    "TELNET": ("telnet", 23),
    "DNS": ("dns", 53),
}


def _tshark_filter(finding: Finding, by_number: dict[int, DecodedPacket]) -> str:
    """Ready-to-paste display filter that reproduces one finding.

    Built only from packet numbers and addresses/ports already decoded.
    Frame numbers pin the exact packets; address and port terms are
    added only when every finding packet shares them, so an aggregated
    finding (several DNS queries) never gets an impossible conjunction.
    No payload text is included, so the filter cannot carry a secret.
    """
    packets = [by_number[number] for number in finding.packets if number in by_number]
    if not packets:
        return ""
    numbers = sorted(set(finding.packets))
    parts = ["frame.number in {" + " ".join(str(number) for number in numbers) + "}"]

    pairs = {
        tuple(sorted((packet.src_ip, packet.dst_ip)))
        for packet in packets
        if packet.src_ip and packet.dst_ip
    }
    if len(pairs) == 1:
        for ip in next(iter(pairs)):
            field_name = "ipv6.addr" if ":" in ip else "ip.addr"
            parts.append(f"{field_name} == {ip}")

    port_sets = [
        {port for port in (packet.src_port, packet.dst_port) if port}
        for packet in packets
    ]
    common_ports = set.intersection(*port_sets) if port_sets else set()
    transports = {packet.transport for packet in packets if packet.transport}
    if common_ports and len(transports) == 1:
        transport = next(iter(transports)).lower()
        if transport in ("tcp", "udp"):
            parts.append(f"{transport}.port == {min(common_ports)}")

    seen_ports = set().union(*port_sets) if port_sets else set()
    for prefix, (predicate, default_port) in _FILTER_PORTS.items():
        if finding.rule.startswith(prefix) and default_port in seen_ports:
            parts.append(predicate)
            break
    return " && ".join(parts)


def _tls_sni(payload: bytes) -> str:
    """Extract SNI from a TLS ClientHello record, or return ''."""
    try:
        if len(payload) < 5 or payload[0] != 0x16:
            return ""
        record_len = struct.unpack_from(">H", payload, 3)[0]
        body = payload[5 : 5 + record_len]
        if len(body) < 4 or body[0] != 0x01:
            return ""
        offset = 4 + 2 + 32  # handshake header, version, random
        if offset >= len(body):
            return ""
        offset += 1 + body[offset]  # session id
        if offset + 2 > len(body):
            return ""
        cipher_len = struct.unpack_from(">H", body, offset)[0]
        offset += 2 + cipher_len
        if offset >= len(body):
            return ""
        offset += 1 + body[offset]  # compression methods: length byte + values
        if offset + 2 > len(body):
            return ""
        ext_total = struct.unpack_from(">H", body, offset)[0]
        offset += 2
        ext_end = min(len(body), offset + ext_total)
        while offset + 4 <= ext_end:
            ext_type, ext_len = struct.unpack_from(">HH", body, offset)
            offset += 4
            this_ext_end = min(ext_end, offset + ext_len)
            if ext_type == 0:  # server_name
                if offset + 5 > this_ext_end:
                    return ""
                name_type = body[offset + 2]
                name_len = struct.unpack_from(">H", body, offset + 3)[0]
                name_start = offset + 5
                if name_type == 0 and name_start + name_len <= this_ext_end:
                    return body[name_start : name_start + name_len].decode(
                        "utf-8", errors="replace"
                    )
                return ""
            offset += ext_len
    except (IndexError, struct.error):
        return ""
    return ""


def analyze_capture(
    capture: Capture,
    source_name: str,
    dns_txt_threshold: int = 5,
    unique_subdomain_threshold: int = 8,
) -> Report:
    packets = decode_capture(capture)
    display_name = redact_text(Path(source_name).name or source_name)

    protocols: Counter[str] = Counter()
    endpoint_stats: dict[str, dict] = {}
    decode_errors: Counter[str] = Counter()
    conversations: dict[tuple, _Conversation] = {}
    dns_inventory: list[dict] = []
    # Name reasons computed on the queried name before redaction,
    # parallel to dns_inventory; stored names are redacted.
    dns_name_reasons: list[list[str]] = []
    http_packet_counts: Counter[tuple] = Counter()
    dns_parse_errors = 0
    timeline: list[dict] = []
    tls_sni_seen: set[tuple[tuple, str]] = set()
    truncated_packets = 0
    fragmented_packets = 0

    def endpoint(ip: str) -> dict:
        return endpoint_stats.setdefault(
            ip,
            {
                "ip": ip,
                "packets_sent": 0,
                "packets_received": 0,
                "wire_bytes_sent": 0,
                "wire_bytes_received": 0,
                "ports_seen": set(),
            },
        )

    for packet in packets:
        if packet.truncated:
            truncated_packets += 1
        if packet.decode_error:
            decode_errors[packet.decode_error] += 1
            continue
        if packet.fragmented:
            fragmented_packets += 1
        if packet.ip_version == 4:
            protocols["IPv4"] += 1
        elif packet.ip_version == 6:
            protocols["IPv6"] += 1
        if packet.transport and packet.transport != "fragment":
            protocols[packet.transport.upper().replace("ICMPV6", "ICMPv6")] += 1
        if packet.src_ip:
            sent = endpoint(packet.src_ip)
            sent["packets_sent"] += 1
            sent["wire_bytes_sent"] += packet.wire_len
            if packet.src_port:
                sent["ports_seen"].add(packet.src_port)
        if packet.dst_ip:
            received = endpoint(packet.dst_ip)
            received["packets_received"] += 1
            received["wire_bytes_received"] += packet.wire_len
            if packet.dst_port:
                received["ports_seen"].add(packet.dst_port)

        if packet.transport in ("tcp", "udp") and packet.src_port is not None:
            conv_key = _conversation_key(packet)
            conversation = conversations.get(conv_key)
            if conversation is None:
                conversation = _Conversation(
                    transport=packet.transport,
                    a_ip=packet.src_ip,
                    a_port=packet.src_port or 0,
                    b_ip=packet.dst_ip,
                    b_port=packet.dst_port or 0,
                    initiator=(packet.src_ip, packet.src_port or 0),
                )
                conversations[conv_key] = conversation
            conversation.packets.append(packet)
            if packet.tcp_flags:
                conversation.tcp_flags.update(packet.tcp_flags.split(","))

        # Application packet tags and timeline events (packet-local only).
        # DNS over TCP is handled after the loop from reassembled
        # streams, where a message split across segments still parses.
        if packet.payload and packet.transport in ("tcp", "udp"):
            ports = {packet.src_port, packet.dst_port}
            if 53 in ports and packet.transport == "udp":
                _handle_dns_packet(
                    packet, dns_inventory, timeline, protocols, dns_name_reasons
                )
            if packet.transport == "tcp" and packet.payload[:1] == b"\x16":
                sni = _tls_sni(packet.payload)
                if sni:
                    protocols["TLS"] += 1
                    conv_key = _conversation_key(packet)
                    marker = (conv_key, sni)
                    if marker not in tls_sni_seen:
                        tls_sni_seen.add(marker)
                        timeline.append(
                            {
                                "ts": round(packet.ts, 6),
                                "packet": packet.index + 1,
                                "event": "tls_client_hello",
                                "detail": (
                                    f"{packet.src_ip} -> {packet.dst_ip} "
                                    f"SNI {redact_text(sni)}"
                                ),
                            }
                        )
            text = _text(packet.payload)
            http_endpoint = (packet.src_ip, packet.src_port or 0)
            http_key = _conversation_key(packet)
            for request in _HTTP_REQUEST_RE.finditer(text):
                protocols["HTTP"] += 1
                http_packet_counts[(http_key, http_endpoint, "request")] += 1
                timeline.append(
                    {
                        "ts": round(packet.ts, 6),
                        "packet": packet.index + 1,
                        "event": "http_request",
                        "detail": _evidence_line(request.group(0)),
                    }
                )
            for _response in _HTTP_RESPONSE_RE.finditer(text):
                protocols["HTTP"] += 1
                http_packet_counts[(http_key, http_endpoint, "response")] += 1

    # A ClientHello split across TCP segments does not parse from any
    # single packet; try the reassembled stream from each endpoint too.
    for conversation in conversations.values():
        if conversation.transport != "tcp":
            continue
        other = conversation.client_endpoint(conversation.initiator)
        for endpoint in (conversation.initiator, other):
            peer = other if endpoint == conversation.initiator else conversation.initiator
            data = conversation.assembled_bytes(endpoint)
            if not data or data[:1] != b"\x16":
                continue
            sni = _tls_sni(data)
            if not sni:
                continue
            marker = (conversation.key, sni)
            if marker in tls_sni_seen:
                continue
            tls_sni_seen.add(marker)
            protocols["TLS"] += 1
            first = next(
                packet
                for packet in conversation.packets
                if (packet.src_ip, packet.src_port) == endpoint and packet.payload
            )
            timeline.append(
                {
                    "ts": round(first.ts, 6),
                    "packet": first.index + 1,
                    "event": "tls_client_hello",
                    "detail": f"{endpoint[0]} -> {peer[0]} SNI {redact_text(sni)}",
                }
            )

    # HTTP messages split across segments, or pipelined behind other
    # bytes in one segment, do not start a packet payload. Count what
    # the reassembled streams contain beyond the packet-local matches.
    for conversation in conversations.values():
        if conversation.transport != "tcp":
            continue
        other = conversation.client_endpoint(conversation.initiator)
        for endpoint in (conversation.initiator, other):
            primary_text = conversation.assembled_bytes(endpoint).decode(
                "utf-8", errors="replace"
            )
            if not primary_text:
                continue
            packet_map = None
            for kind, pattern in (
                ("request", _HTTP_REQUEST_RE),
                ("response", _HTTP_RESPONSE_RE),
            ):
                matches = list(pattern.finditer(primary_text))
                local = http_packet_counts.get(
                    (conversation.key, endpoint, kind), 0
                )
                extra = matches[local:]
                if not extra:
                    continue
                protocols["HTTP"] += len(extra)
                if kind != "request":
                    continue
                if packet_map is None:
                    packet_map = _stream_packet_map(conversation, endpoint)
                for match in extra:
                    packet_no, packet_ts = _packet_at_stream_offset(
                        conversation, packet_map, packets, match.start(), endpoint
                    )
                    timeline.append(
                        {
                            "ts": round(packet_ts, 6),
                            "packet": packet_no,
                            "event": "http_request",
                            "detail": _evidence_line(match.group(0)),
                        }
                    )

    # DNS over TCP: two-byte length prefix per message (RFC 7766),
    # parsed from the reassembled stream in each direction.
    for conversation in conversations.values():
        if conversation.transport != "tcp":
            continue
        if 53 not in (conversation.a_port, conversation.b_port):
            continue
        other = conversation.client_endpoint(conversation.initiator)
        for endpoint in (conversation.initiator, other):
            peer = other if endpoint == conversation.initiator else conversation.initiator
            data = conversation.assembled_bytes(endpoint)
            if not data:
                continue
            packet_map = _stream_packet_map(conversation, endpoint)
            offset = 0
            while offset < len(data):
                if len(data) - offset < 2:
                    protocols["DNS_PARSE_ERRORS"] += 1
                    break
                declared = struct.unpack_from(">H", data, offset)[0]
                if declared == 0:
                    protocols["DNS_PARSE_ERRORS"] += 1
                    break
                if declared > len(data) - offset - 2:
                    protocols["DNS_PARSE_ERRORS"] += 1
                    break
                message_start = offset
                raw = data[offset + 2 : offset + 2 + declared]
                offset += 2 + declared
                try:
                    message = parse_dns_message(raw)
                except DnsError:
                    protocols["DNS_PARSE_ERRORS"] += 1
                    continue
                protocols["DNS"] += 1
                packet_no, packet_ts = _packet_at_stream_offset(
                    conversation, packet_map, packets, message_start, endpoint
                )
                if message.is_response:
                    for answer in message.answers:
                        timeline.append(
                            {
                                "ts": round(packet_ts, 6),
                                "packet": packet_no,
                                "event": "dns_answer",
                                "detail": (
                                    f"{peer[0]} got "
                                    f"{redact_text(answer.name)} {answer.rtype_name}"
                                ),
                            }
                        )
                    continue
                for question in message.questions:
                    dns_inventory.append(
                        {
                            "ts": round(packet_ts, 6),
                            "packet": packet_no,
                            "src": endpoint[0],
                            "dst": peer[0],
                            "name": redact_text(question.name),
                            "qtype": question.qtype_name,
                            "qtype_code": question.qtype,
                        }
                    )
                    dns_name_reasons.append(name_reasons(question.name))
                    timeline.append(
                        {
                            "ts": round(packet_ts, 6),
                            "packet": packet_no,
                            "event": "dns_query",
                            "detail": (
                                f"{endpoint[0]} asked "
                                f"{redact_text(question.name) or '.'} "
                                f"{question.qtype_name}"
                            ),
                        }
                    )

    if len(dns_name_reasons) == len(dns_inventory) and len(dns_inventory) > 1:
        paired = sorted(
            zip(dns_inventory, dns_name_reasons), key=lambda item: item[0]["packet"]
        )
        dns_inventory = [item[0] for item in paired]
        dns_name_reasons = [item[1] for item in paired]

    dns_parse_errors = int(protocols.pop("DNS_PARSE_ERRORS", 0))
    findings: list[Finding] = []
    findings.extend(
        _cleartext_findings(conversations, tls_sni_seen)
    )
    dns_findings, dns_summary = _dns_findings(
        dns_inventory, dns_txt_threshold, unique_subdomain_threshold,
        dns_name_reasons,
    )
    findings.extend(dns_findings)
    periodicity, periodicity_findings = _periodicity(packets)
    findings.extend(periodicity_findings)
    timeline.sort(key=lambda item: (item["packet"], item["ts"]))
    findings.sort(
        key=lambda finding: (
            _SEVERITY_RANK.get(finding.severity, 9),
            finding.rule,
            finding.packets[0] if finding.packets else 0,
            finding.title,
        )
    )
    by_number = {packet.index + 1: packet for packet in packets}
    for finding in findings:
        finding.tshark_filter = _tshark_filter(finding, by_number)

    endpoints = []
    for stats in endpoint_stats.values():
        endpoints.append(
            {
                "ip": stats["ip"],
                "packets_sent": stats["packets_sent"],
                "packets_received": stats["packets_received"],
                "wire_bytes_sent": stats["wire_bytes_sent"],
                "wire_bytes_received": stats["wire_bytes_received"],
                "ports": sorted(stats["ports_seen"]),
            }
        )
    endpoints.sort(
        key=lambda item: (
            -(item["wire_bytes_sent"] + item["wire_bytes_received"]),
            item["ip"],
        )
    )

    conversation_dicts = []
    for conversation in conversations.values():
        response_count = sum(
            1
            for packet in conversation.packets
            if (packet.src_ip, packet.src_port) != conversation.initiator
        )
        conversation_dicts.append(
            {
                "transport": conversation.transport.upper(),
                "flow": conversation.label(),
                "a": f"{conversation.a_ip}:{conversation.a_port}",
                "b": f"{conversation.b_ip}:{conversation.b_port}",
                "service_hint": _SERVICE_HINTS.get(conversation.server_port(), ""),
                "packets": len(conversation.packets),
                "packets_from_initiator": len(conversation.packets) - response_count,
                "packets_to_initiator": response_count,
                "wire_bytes": conversation.wire_bytes,
                "payload_bytes": conversation.payload_bytes,
                "first_ts": round(conversation.packets[0].ts, 6),
                "last_ts": round(conversation.packets[-1].ts, 6),
                "duration_seconds": round(
                    conversation.packets[-1].ts - conversation.packets[0].ts, 6
                ),
                "tcp_flags": sorted(conversation.tcp_flags),
                "packets_index": [packet.index + 1 for packet in conversation.packets],
            }
        )
    conversation_dicts.sort(key=lambda item: (-item["wire_bytes"], item["flow"]))

    warnings: list[str] = []
    for reason, count in sorted(decode_errors.items()):
        warnings.append(f"{count} packet(s) could not be decoded: {reason}")
    if truncated_packets:
        warnings.append(
            f"{truncated_packets} packet(s) were captured shorter than their wire length"
        )
    if fragmented_packets:
        warnings.append(
            f"{fragmented_packets} packet(s) are IP fragments; "
            "fragment payloads are not decoded as transport traffic"
        )
    if dns_parse_errors:
        warnings.append(
            f"{dns_parse_errors} packet(s) on port 53 did not parse as DNS"
        )
    if capture.truncated_by_limit:
        warnings.append("packet limit reached; the rest of the capture was not read")
    if capture.fmt == "pcapng" and any(
        packet.interface_id >= len(capture.interfaces) for packet in packets
    ):
        warnings.append("some packets reference interfaces not described in the capture")

    timestamps = [packet.ts for packet in packets]
    capture_info = {
        "name": display_name,
        "format": capture.fmt,
        "version": f"{capture.version_major}.{capture.version_minor}",
        "linktype": capture.linktype,
        "linktype_name": LINKTYPE_NAMES.get(capture.linktype, "unknown"),
        "snaplen": capture.snaplen,
        "interfaces": [
            {
                "id": index,
                "linktype": interface.linktype,
                "linktype_name": LINKTYPE_NAMES.get(interface.linktype, "unknown"),
                "snaplen": interface.snaplen,
                "ts_resol": interface.ts_resol,
                "description": redact_text(interface.description),
            }
            for index, interface in enumerate(capture.interfaces)
        ],
        "packet_count": len(packets),
        "wire_bytes": capture.wire_bytes,
        "captured_bytes": capture.captured_bytes,
        "first_ts": round(min(timestamps), 6) if timestamps else None,
        "last_ts": round(max(timestamps), 6) if timestamps else None,
        "duration_seconds": (
            round(max(timestamps) - min(timestamps), 6) if timestamps else 0.0
        ),
        "truncated_packets": truncated_packets,
        "fragmented_packets": fragmented_packets,
        "undecodable_packets": sum(decode_errors.values()),
    }

    return Report(
        source_name=display_name,
        capture=capture_info,
        protocols=dict(sorted(protocols.items())),
        endpoints=endpoints,
        conversations=conversation_dicts,
        dns_inventory=dns_inventory,
        dns_summary=dns_summary,
        findings=findings,
        periodicity=periodicity,
        timeline=timeline,
        warnings=warnings,
    )


def _conversation_key(packet: DecodedPacket) -> tuple:
    ends = sorted(
        [
            (packet.src_ip, packet.src_port or 0),
            (packet.dst_ip, packet.dst_port or 0),
        ]
    )
    return (packet.transport, ends[0], ends[1])


def _stream_packet_map(
    conversation: _Conversation, endpoint: tuple[str, int]
) -> dict[int, int]:
    """Stream offset -> packet number for the primary assembled stream."""
    segments: list[tuple[int | None, int, bytes]] = []
    for packet in conversation.packets:
        if (packet.src_ip, packet.src_port) != endpoint or not packet.payload:
            continue
        seq = packet.seq
        if seq is not None and "SYN" in packet.tcp_flags.split(","):
            seq += 1
        segments.append((seq, packet.index, packet.payload))
    mapping: dict[int, int] = {}
    if not segments:
        return mapping
    if any(seq is None for seq, _index, _payload in segments):
        offset = 0
        for _seq, index, payload in segments:
            mapping[offset] = index + 1
            offset += len(payload)
        return mapping
    reference = segments[0][0] or 0

    def relative(seq: int) -> int:
        return ((seq - reference + 2**31) % 2**32) - 2**31

    ordered = sorted(segments, key=lambda item: (relative(item[0] or 0), item[1]))
    stream_offset = 0
    expected: int | None = None
    for seq, index, payload in ordered:
        start = relative(seq or 0)
        end = start + len(payload)
        if expected is None:
            mapping[stream_offset] = index + 1
            stream_offset += len(payload)
        elif start > expected:
            stream_offset += 1  # gap line break in the assembled stream
            mapping[stream_offset] = index + 1
            stream_offset += len(payload)
        elif end <= expected:
            continue
        elif start < expected:
            mapping[stream_offset] = index + 1
            stream_offset += len(payload) - (expected - start)
        else:
            mapping[stream_offset] = index + 1
            stream_offset += len(payload)
        expected = end
    return mapping


def _packet_at_stream_offset(
    conversation: _Conversation,
    packet_map: dict[int, int],
    packets: list[DecodedPacket],
    offset: int,
    endpoint: tuple[str, int],
) -> tuple[int, float]:
    packet_no: int | None = None
    for start in sorted(packet_map):
        if start > offset:
            break
        packet_no = packet_map[start]
    if packet_no is None:
        for packet in conversation.packets:
            if (packet.src_ip, packet.src_port) == endpoint and packet.payload:
                packet_no = packet.index + 1
                break
    if packet_no is None:
        first = conversation.packets[0]
        return first.index + 1, first.ts
    if 1 <= packet_no <= len(packets):
        return packet_no, packets[packet_no - 1].ts
    return packet_no, 0.0


def _handle_dns_packet(
    packet: DecodedPacket,
    inventory: list[dict],
    timeline: list[dict],
    protocols: Counter,
    name_reasons_seen: list[list[str]] | None = None,
) -> None:
    """UDP DNS only; DNS over TCP is parsed from reassembled streams."""
    try:
        message = parse_dns_message(packet.payload)
    except DnsError:
        protocols["DNS_PARSE_ERRORS"] += 1
        return
    protocols["DNS"] += 1
    if message.is_response:
        for answer in message.answers:
            timeline.append(
                {
                    "ts": round(packet.ts, 6),
                    "packet": packet.index + 1,
                    "event": "dns_answer",
                    "detail": (
                        f"{packet.dst_ip} got "
                        f"{redact_text(answer.name)} {answer.rtype_name}"
                    ),
                }
            )
        return
    for question in message.questions:
        inventory.append(
            {
                "ts": round(packet.ts, 6),
                "packet": packet.index + 1,
                "src": packet.src_ip,
                "dst": packet.dst_ip,
                "name": redact_text(question.name),
                "qtype": question.qtype_name,
                "qtype_code": question.qtype,
            }
        )
        if name_reasons_seen is not None:
            name_reasons_seen.append(name_reasons(question.name))
        timeline.append(
            {
                "ts": round(packet.ts, 6),
                "packet": packet.index + 1,
                "event": "dns_query",
                "detail": (
                    f"{packet.src_ip} asked "
                    f"{redact_text(question.name) or '.'} "
                    f"{question.qtype_name}"
                ),
            }
        )


def _dns_findings(
    inventory: list[dict],
    txt_threshold: int,
    unique_threshold: int,
    orig_reasons: list[list[str]] | None = None,
) -> tuple[list[Finding], dict]:
    if not inventory:
        return [], {
            "queries": 0,
            "unique_names": 0,
            "qtypes": {},
            "txt_queries": 0,
            "suspicious_name_groups": 0,
        }
    by_parent: dict[tuple[str, str], dict] = {}
    txt_groups: Counter[tuple[str, str]] = Counter()
    names_by_parent: dict[tuple[str, str], set[str]] = defaultdict(set)
    suspicious_names_by_parent: dict[tuple[str, str], set[str]] = defaultdict(set)
    reasons_by_name: dict[str, list[str]] = {}
    use_orig = orig_reasons is not None and len(orig_reasons) == len(inventory)
    for index, query in enumerate(inventory):
        name = query["name"] or "."
        parent = parent_domain(name)
        group_key = (query["src"], parent)
        names_by_parent[group_key].add(name.lower())
        if query["qtype_code"] == 16:
            txt_groups[(query["src"], parent)] += 1
        reasons = orig_reasons[index] if use_orig else name_reasons(name)
        reasons_by_name.setdefault(name.lower(), reasons)
        if reasons:
            suspicious_names_by_parent[group_key].add(name.lower())
            slot = by_parent.setdefault(
                group_key,
                {
                    "names": [],
                    "packet_indexes": [],
                    "reasons": [],
                },
            )
            if name.lower() not in [item.lower() for item in slot["names"]]:
                slot["names"].append(name)
            if query["packet"] not in slot["packet_indexes"]:
                slot["packet_indexes"].append(query["packet"])
            for reason in reasons:
                label_reason = re.sub(r"^label '[^']+'", "label", reason)
                label_reason = re.sub(r"^label \"[^\"]+\"", "label", label_reason)
                label_reason = redact_text(label_reason)
                if label_reason not in slot["reasons"]:
                    slot["reasons"].append(label_reason)

    findings: list[Finding] = []
    for (src, parent), slot in sorted(by_parent.items()):
        examples = []
        for name in slot["names"][:5]:
            found = reasons_by_name.get(name.lower(), [])
            detail = ", ".join(redact_text(item) for item in found[:2])
            examples.append(f"{name} ({detail})" if detail else name)
        findings.append(
            Finding(
                rule="DNS-SUSPICIOUS-NAME",
                severity="LOW",
                title=(
                    f"DNS names from {src} under {parent} have long or "
                    "high-entropy labels (lead)"
                ),
                what=(
                    "One or more queried names have over-long or high-entropy "
                    "labels."
                ),
                why=(
                    "Long or encoded subdomains are how DNS tunnelling and "
                    "exfiltration hide in query traffic. They are also common "
                    "in CDNs, anti-virus reputation lookups, and tracking "
                    "names, so this is a lead to check, not a verdict."
                ),
                evidence=examples,
                remediation=(
                    "Check the querying host for unknown processes making "
                    "these queries, and confirm the names against the "
                    "services the host is supposed to use."
                ),
                packets=slot["packet_indexes"],
            )
        )

    for (src, parent), count in sorted(txt_groups.items()):
        if count < txt_threshold:
            continue
        examples = []
        seen_examples: set[str] = set()
        for query in inventory:
            if (
                query["src"] == src
                and query["qtype_code"] == 16
                and parent_domain(query["name"] or ".") == parent
                and query["name"].lower() not in seen_examples
            ):
                seen_examples.add(query["name"].lower())
                examples.append(query["name"])
            if len(examples) >= 5:
                break
        findings.append(
            Finding(
                rule="DNS-TXT-VOLUME",
                severity="LOW",
                title=f"{src} made {count} TXT queries under {parent} (lead)",
                what=f"{count} TXT queries from {src} for names under {parent}.",
                why=(
                    "TXT records are sometimes used to move data through DNS "
                    "because query and answer sizes are less constrained than "
                    "for address records. Legitimate uses (mail authentication "
                    "checks, service discovery) usually involve a small number "
                    "of well-known names."
                ),
                evidence=examples,
                remediation=(
                    "Confirm which process on the host issues these TXT "
                    "queries and whether the parent domain is expected for it."
                ),
                packets=[
                    query["packet"]
                    for query in inventory
                    if query["src"] == src
                    and query["qtype_code"] == 16
                    and parent_domain(query["name"] or ".") == parent
                ],
            )
        )

    for (src, parent), names in sorted(names_by_parent.items()):
        if len(names) < unique_threshold:
            continue
        suspicious = suspicious_names_by_parent.get((src, parent), set())
        if len(suspicious) < 4:
            continue
        findings.append(
            Finding(
                rule="DNS-UNIQUE-SUBDOMAINS",
                severity="LOW",
                title=(
                    f"{src} queried {len(names)} distinct names under {parent} (lead)"
                ),
                what=(
                    f"{len(names)} distinct subdomains under {parent} from {src}; "
                    f"{len(suspicious)} of them have long or high-entropy labels."
                ),
                why=(
                    "Many unique encoded subdomains under one parent domain "
                    "is the shape of data moving through DNS queries. Content "
                    "distribution and software-update names can look similar."
                ),
                evidence=sorted(names)[:5],
                remediation=(
                    "Identify the querying process and the expected service "
                    "for the parent domain; check query volume over a longer "
                    "capture."
                ),
                packets=[
                    query["packet"]
                    for query in inventory
                    if query["src"] == src
                    and parent_domain(query["name"] or ".") == parent
                ],
            )
        )

    qtypes: Counter[str] = Counter(query["qtype"] for query in inventory)
    summary = {
        "queries": len(inventory),
        "unique_names": len({query["name"].lower() for query in inventory}),
        "qtypes": dict(sorted(qtypes.items())),
        "txt_queries": sum(1 for query in inventory if query["qtype_code"] == 16),
        "suspicious_name_groups": len(by_parent),
    }
    return findings, summary


def _ep_label(endpoint: tuple[str, int]) -> str:
    return f"{endpoint[0]}:{endpoint[1]}"


def _flow_label(
    conversation: _Conversation,
    source: tuple[str, int],
    dest: tuple[str, int],
) -> str:
    return f"{_ep_label(source)} -> {_ep_label(dest)}"


def _first_packets(conversation: _Conversation, predicate, limit: int = 6) -> list[int]:
    found: list[int] = []
    for packet in conversation.packets:
        if predicate(packet) and (packet.index + 1) not in found:
            found.append(packet.index + 1)
        if len(found) >= limit:
            break
    return found


def _matching_packets(conversation: _Conversation, predicate, limit: int = 6) -> list[int]:
    """Packets whose own payload matches, falling back to payload packets.

    The fallback covers evidence reassembled from segments that no
    single packet carries on its own (a command split across segments).
    """
    found = _first_packets(conversation, predicate, limit)
    if found:
        return found
    return _first_packets(conversation, lambda packet: bool(packet.payload), limit)


def _cleartext_findings(
    conversations: dict[tuple, _Conversation], tls_seen: set
) -> list[Finding]:
    findings: list[Finding] = []
    for conversation in conversations.values():
        if conversation.transport != "tcp":
            continue
        candidates: list[Finding] = []
        ftp = _ftp_finding(conversation)
        if ftp is not None:
            candidates.append(ftp)
        http = _http_finding(conversation)
        if http is not None:
            candidates.append(http)
        smtp = _smtp_finding(conversation)
        if smtp is not None:
            candidates.append(smtp)
        telnet = _telnet_finding(conversation)
        if telnet is not None:
            candidates.append(telnet)
        if not candidates:
            continue
        # One cleartext finding per conversation: the highest severity wins,
        # so the same flow is not reported three times at three severities.
        candidates.sort(key=lambda item: (_SEVERITY_RANK[item.severity], item.rule))
        findings.append(candidates[0])
    return findings


def _ftp_finding(conversation: _Conversation) -> Finding | None:
    endpoints = [
        (conversation.a_ip, conversation.a_port),
        (conversation.b_ip, conversation.b_port),
    ]
    texts = {endpoint: conversation.text_from(endpoint) for endpoint in endpoints}
    if any(_starts_like_http(text) for text in texts.values()):
        return None
    on_ftp_port = 21 in (conversation.a_port, conversation.b_port)
    if on_ftp_port:
        server = conversation.server_endpoint(21)
    else:
        server = next(
            (
                endpoint
                for endpoint in endpoints
                if _GREETING_220_RE.search(texts[endpoint])
            ),
            None,
        )
        if server is None:
            server = conversation.client_endpoint(conversation.initiator)
    client = conversation.client_endpoint(server)
    client_text = texts[client]
    server_text = texts[server]
    if server_text.lstrip().startswith("+OK") and not on_ftp_port:
        return None
    pass_lines = [line for line in _lines(client_text) if _FTP_PASS_RE.match(line)]
    user_lines = [line for line in _lines(client_text) if _FTP_USER_RE.match(line)]
    commands = {match.group(1).upper() for match in _FTP_CMD_RE.finditer(client_text)}
    has_commands = bool(commands)
    banner_lines = [
        line for line in _lines(server_text) if _GREETING_220_RE.match(line)
    ]
    has_banner = bool(banner_lines)
    auth_tls = _FTP_AUTH_TLS_RE.search(client_text)
    if not on_ftp_port:
        strong = (has_banner and (pass_lines or user_lines or has_commands)) or (
            pass_lines and (user_lines or len(commands) >= 2)
        )
        if not strong:
            return None
    elif not pass_lines and not has_commands and not has_banner:
        return None
    evidence = [_evidence_line(line) for line in (user_lines[:1] + pass_lines[:2])]
    if has_banner:
        evidence.append(_evidence_line(banner_lines[0]))
    flow = _flow_label(conversation, client, server)
    if pass_lines:
        packet_indexes = _matching_packets(
            conversation,
            lambda packet: bool(_FTP_PASS_RE.search(_text(packet.payload))),
        )
        return Finding(
            rule="FTP-PASSWORD-CLEARTEXT",
            severity="HIGH",
            title=f"FTP password sent in cleartext ({flow})",
            what="A PASS command was sent over an unencrypted FTP session.",
            why=(
                "Anyone able to read this traffic segment can recover the "
                "password exactly as sent. Captures of it should be treated "
                "as credential material."
            ),
            evidence=evidence or [f"PASS {REDACTED}"],
            remediation=(
                "Move file transfer to SFTP or FTPS, disable plain FTP, and "
                "rotate the password: traffic in this capture was readable."
            ),
            packets=packet_indexes,
        )
    if auth_tls and not _FTP_FILE_CMD_RE.search(client_text[: auth_tls.start()]):
        # Explicit FTPS: the session upgraded before any file command,
        # and no password was seen in plaintext above.
        return None
    packet_indexes = _matching_packets(
        conversation,
        lambda packet: bool(
            _FTP_CMD_RE.search(_text(packet.payload))
            or _text(packet.payload).lstrip().startswith("220")
        ),
    )
    return Finding(
        rule="FTP-CLEARTEXT",
        severity="MEDIUM",
        title=f"Plaintext FTP session ({flow})",
        what="An unencrypted FTP control session was observed.",
        why=(
            "FTP sends commands, file names, and any credentials "
            "without encryption, so the session content is readable on path."
        ),
        evidence=evidence or [f"FTP session {flow}"],
        remediation=(
            "Replace FTP with SFTP or FTPS and disable the plain FTP service."
        ),
        packets=packet_indexes,
    )


def _http_finding(conversation: _Conversation) -> Finding | None:
    initiator = conversation.initiator
    responder = conversation.client_endpoint(initiator)
    initiator_text = conversation.text_from(initiator)
    responder_text = conversation.text_from(responder)
    request_initiator = _HTTP_REQUEST_RE.search(initiator_text)
    request_responder = _HTTP_REQUEST_RE.search(responder_text)
    request_match = request_initiator or request_responder
    response_match = _HTTP_RESPONSE_RE.search(initiator_text) or _HTTP_RESPONSE_RE.search(
        responder_text
    )
    if not request_match and not response_match:
        return None
    if request_responder and not request_initiator:
        requester, peer = responder, initiator
    else:
        requester, peer = initiator, responder
    flow = _flow_label(conversation, requester, peer)
    client_text = initiator_text
    server_text = responder_text
    evidence: list[str] = []

    def add_evidence(line: str) -> None:
        if len(evidence) >= 6:
            return
        cleaned = _evidence_line(line)
        if cleaned and cleaned not in evidence:
            evidence.append(cleaned)

    combined = client_text + "\n" + server_text
    if request_match:
        add_evidence(request_match.group(0))
    if response_match:
        for line in _lines(combined):
            if _HTTP_RESPONSE_RE.match(line):
                add_evidence(line)
                break
    for line in _lines(combined):
        if _line_has_credential_shape(line):
            add_evidence(line)
    has_authorization = bool(
        re.search(r"(?im)^(?:Authorization|Proxy-Authorization)[ \t]*:", combined)
    )
    has_password_shape = _has_credential_kv(combined)
    # Credentials in URL userinfo (scheme://user:password@host) are sent
    # in the request target, not in a form field. A port has no "@".
    has_url_credentials = bool(
        re.search(r"(?i)\b[a-z][a-z0-9+.\-]*://[^\s/:@]+:[^\s/@]+@", combined)
    )
    packet_indexes = _matching_packets(
        conversation,
        lambda packet: bool(
            _HTTP_REQUEST_RE.match(_text(packet.payload))
            or _HTTP_RESPONSE_RE.match(_text(packet.payload))
        ),
    )
    if has_authorization or has_password_shape or has_url_credentials:
        return Finding(
            rule="HTTP-CREDENTIALS-CLEARTEXT",
            severity="HIGH",
            title=f"Credentials sent over plaintext HTTP ({flow})",
            what=(
                "An Authorization or credential header, a password- or "
                "token-shaped field, or a password in URL userinfo "
                "travelled over HTTP without TLS."
            ),
            why=(
                "HTTP offers no confidentiality on the path. The credential "
                "material in this capture is recoverable by any reader of "
                "the traffic, and the endpoint may also accept it from "
                "anywhere the request can be replayed."
            ),
            evidence=evidence,
            remediation=(
                "Serve the application over HTTPS only, redirect and refuse "
                "plain HTTP, and rotate the credential sent here."
            ),
            packets=packet_indexes,
        )
    return Finding(
        rule="HTTP-CLEARTEXT",
        severity="MEDIUM",
        title=f"Plaintext HTTP traffic ({flow})",
        what="HTTP requests or responses travelled without TLS.",
        why=(
            "Request content, responses, and any session handling on this "
            "connection are readable and modifiable on path."
        ),
        evidence=evidence,
        remediation=(
            "Move the service to HTTPS, redirect plain HTTP, and enable HSTS "
            "once HTTPS is enforced."
        ),
        packets=packet_indexes,
    )


def _smtp_finding(conversation: _Conversation) -> Finding | None:
    endpoints = [
        (conversation.a_ip, conversation.a_port),
        (conversation.b_ip, conversation.b_port),
    ]
    texts = {endpoint: conversation.text_from(endpoint) for endpoint in endpoints}
    if any(_starts_like_http(text) for text in texts.values()):
        return None
    on_smtp_port = 25 in (conversation.a_port, conversation.b_port) or 587 in (
        conversation.a_port,
        conversation.b_port,
    )
    if on_smtp_port:
        server_port = 25 if 25 in (conversation.a_port, conversation.b_port) else 587
        server = conversation.server_endpoint(server_port)
    else:
        server = next(
            (
                endpoint
                for endpoint in endpoints
                if _GREETING_220_RE.search(texts[endpoint])
            ),
            None,
        )
        if server is None:
            server = conversation.client_endpoint(conversation.initiator)
    client = conversation.client_endpoint(server)
    client_text = texts[client]
    server_text = texts[server]
    auth_matches = _smtp_auth_matches(client_text)
    has_mail = bool(re.search(r"(?im)^MAIL[ \t]+FROM:", client_text))
    has_data = bool(re.search(r"(?im)^DATA\b", client_text))
    has_commands = bool(_SMTP_CLIENT_RE.search(client_text))
    has_greeting = bool(_SMTP_SERVER_RE.match(server_text.strip()))
    has_220 = bool(_GREETING_220_RE.search(server_text))
    has_specific = bool(
        re.search(
            r"(?im)^(EHLO|HELO|MAIL[ \t]+FROM:|RCPT[ \t]+TO:|DATA\b|STARTTLS\b)",
            client_text,
        )
    )
    has_starttls = bool(re.search(r"(?im)^STARTTLS\b", client_text))
    stripped_auth = _smtp_auth_matches(client_text.lstrip())
    auth_at_start = bool(stripped_auth and stripped_auth[0].start() == 0)
    if not on_smtp_port:
        strong = (
            (has_220 and (has_specific or auth_matches))
            or (auth_matches and has_specific)
            or auth_at_start
            or (has_mail and has_data)
            or (has_mail and bool(re.search(r"(?im)^(EHLO|HELO)\b", client_text)))
        )
        if not strong:
            return None
    elif not auth_matches and not has_commands and not has_greeting:
        return None
    flow = _flow_label(conversation, client, server)
    if auth_matches:
        packet_indexes = _matching_packets(
            conversation,
            lambda packet: bool(_smtp_auth_matches(_text(packet.payload))),
        )
        evidence = []
        for match in auth_matches[:2]:
            mechanism = match.group(1).upper()
            evidence.append(f"AUTH {mechanism} {REDACTED}")
        return Finding(
            rule="SMTP-AUTH-CLEARTEXT",
            severity="HIGH",
            title=f"SMTP AUTH sent without TLS ({flow})",
            what=(
                "SMTP AUTH was used on a plaintext connection. Depending on "
                "the mechanism, the credential or reusable password-equivalent "
                "material crossed the network unencrypted."
            ),
            why=(
                "Anyone reading this traffic segment can recover credential "
                "material. PLAIN and LOGIN expose the password itself; other "
                "mechanisms can still expose reusable proof material."
            ),
            evidence=evidence,
            remediation=(
                "Require STARTTLS or implicit TLS before AUTH, disable AUTH "
                "on plaintext, and rotate the account password."
            ),
            packets=packet_indexes,
        )
    if has_starttls and not has_mail and not has_data:
        # STARTTLS was negotiated and no mail or AUTH was seen in
        # plaintext; the pre-TLS EHLO exchange is not a finding.
        return None
    severity = "MEDIUM" if has_mail or has_data else "LOW"
    packet_indexes = _matching_packets(
        conversation,
        lambda packet: bool(
            _SMTP_CLIENT_RE.search(_text(packet.payload))
            or _SMTP_SERVER_RE.match(_text(packet.payload).strip())
        ),
    )
    evidence_lines = []
    for line in _lines(client_text):
        if _SMTP_CLIENT_RE.match(line):
            evidence_lines.append(_evidence_line(line))
            break
    if server_text.strip():
        first = _lines(server_text)[:1]
        if first:
            evidence_lines.append(_evidence_line(first[0]))
    if not evidence_lines:
        evidence_lines = [f"SMTP session {flow}"]
    return Finding(
        rule="SMTP-CLEARTEXT",
        severity=severity,
        title=f"Plaintext SMTP session ({flow})",
        what="Mail submission traffic travelled without TLS.",
        why=(
            "Message content and envelope addresses are readable on path, and "
            "submission credentials, if any were added later, would be too."
        ),
        evidence=evidence_lines,
        remediation=(
            "Enforce STARTTLS or implicit TLS for submission and relay, and "
            "do not accept AUTH before encryption is established."
        ),
        packets=packet_indexes,
    )


def _telnet_finding(conversation: _Conversation) -> Finding | None:
    if not any(packet.payload for packet in conversation.packets):
        return None
    on_telnet_port = 23 in (conversation.a_port, conversation.b_port)
    iac_count = conversation.assembled_bytes(
        (conversation.a_ip, conversation.a_port)
    ).count(0xFF) + conversation.assembled_bytes(
        (conversation.b_ip, conversation.b_port)
    ).count(0xFF)
    endpoints = [
        (conversation.a_ip, conversation.a_port),
        (conversation.b_ip, conversation.b_port),
    ]
    texts = {endpoint: conversation.text_from(endpoint) for endpoint in endpoints}

    def prompt_endpoint(fragment: str) -> tuple[str, int] | None:
        for endpoint in endpoints:
            if fragment in texts[endpoint].lower():
                return endpoint
        return None

    password_from = prompt_endpoint("password:")
    if password_from is None:
        password_from = prompt_endpoint("password :")
    login_from = prompt_endpoint("login:")
    if not on_telnet_port and password_from is None and login_from is None:
        # IAC bytes alone on a non-Telnet port can be binary data; only the
        # port or an interactive prompt makes this a Telnet session.
        return None
    if on_telnet_port:
        server = conversation.server_endpoint(23)
    elif password_from is not None:
        server = password_from
    elif login_from is not None:
        server = login_from
    else:
        server = conversation.client_endpoint(conversation.initiator)
    client = conversation.client_endpoint(server)
    server_text = texts[server]
    client_text = texts[client]
    combined_lower = (server_text + "\n" + client_text).lower()
    has_password_prompt = "password:" in combined_lower or "password :" in combined_lower
    has_login_prompt = "login:" in combined_lower
    flow = _flow_label(conversation, client, server)
    if has_password_prompt:
        packet_indexes = _matching_packets(
            conversation,
            lambda packet: "password" in _text(packet.payload).lower(),
        )
    else:
        packet_indexes = _first_packets(
            conversation, lambda packet: bool(packet.payload)
        )
    evidence = [f"Telnet session {flow}"]
    if iac_count:
        evidence.append(f"{iac_count} IAC negotiation byte(s) observed")
    for line in _lines(server_text):
        lowered = line.lower()
        if "password" in lowered or "login" in lowered:
            evidence.append(_evidence_line(line))
            break
    if has_password_prompt:
        return Finding(
            rule="TELNET-CREDENTIALS-CLEARTEXT",
            severity="HIGH",
            title=f"Telnet login credentials in cleartext ({flow})",
            what=(
                "A Telnet logon prompt was observed; anything typed after "
                "it crossed the network unencrypted."
            ),
            why=(
                "Telnet has no encryption. Every keystroke of the logon, "
                "including the password, is recoverable from this capture."
            ),
            evidence=evidence,
            remediation=(
                "Disable Telnet, use SSH instead, and rotate any password "
                "typed over this session."
            ),
            packets=packet_indexes,
        )
    if on_telnet_port or has_login_prompt:
        return Finding(
            rule="TELNET-CLEARTEXT",
            severity="MEDIUM",
            title=f"Plaintext Telnet session ({flow})",
            what="A Telnet session was observed without encryption.",
            why=(
                "Telnet sends the whole interactive session, including any "
                "logon and commands, readable on path."
            ),
            evidence=evidence,
            remediation=(
                "Disable Telnet and administer the device over SSH. Rotate "
                "any credential that may have been typed in this session."
            ),
            packets=packet_indexes,
        )
    return None


def _periodicity(packets: list[DecodedPacket]) -> tuple[list[dict], list[Finding]]:
    groups: dict[tuple, list[DecodedPacket]] = defaultdict(list)
    for packet in packets:
        if packet.decode_error or not packet.transport:
            continue
        if packet.transport not in ("tcp", "udp") or not packet.dst_ip:
            continue
        key = (packet.src_ip, packet.dst_ip, packet.dst_port, packet.transport)
        groups[key].append(packet)

    rows: list[dict] = []
    findings: list[Finding] = []
    for (src, dst, dst_port, transport), group in sorted(groups.items()):
        if len(group) < 5:
            continue
        ordered = sorted(group, key=lambda packet: packet.ts)
        intervals = [
            ordered[index + 1].ts - ordered[index].ts
            for index in range(len(ordered) - 1)
        ]
        if len(intervals) < 4:
            continue
        median = statistics.median(intervals)
        if median < 0.5:
            continue
        mean = statistics.mean(intervals)
        deviation = statistics.pstdev(intervals) if len(intervals) > 1 else 0.0
        cv = deviation / mean if mean else 0.0
        sizes = Counter(packet.wire_len for packet in ordered)
        dominant_size, dominant_count = sizes.most_common(1)[0]
        dominant_fraction = dominant_count / len(ordered)
        regular = cv < 0.20 and dominant_fraction >= 0.80
        row = {
            "src": src,
            "dst": dst,
            "dst_port": dst_port,
            "transport": transport.upper(),
            "packets": len(ordered),
            "first_ts": round(ordered[0].ts, 6),
            "last_ts": round(ordered[-1].ts, 6),
            "median_interval_seconds": round(median, 6),
            "interval_cv": round(cv, 4),
            "dominant_size": dominant_size,
            "dominant_size_fraction": round(dominant_fraction, 4),
            "regular": regular,
            "packets_index": [packet.index + 1 for packet in ordered],
        }
        rows.append(row)
        if not regular:
            continue
        findings.append(
            Finding(
                rule="PERIODIC-FLOW",
                severity="INFO",
                title=(
                    f"Regular repeated packets to {dst}:{dst_port} from {src} (lead)"
                ),
                what=(
                    f"{len(ordered)} {transport.upper()} packets from {src} to "
                    f"{dst}:{dst_port} repeat at a median interval of "
                    f"{median:.1f}s with the same frame size in "
                    f"{dominant_fraction:.0%} of cases."
                ),
                why=(
                    "Clockwork timing to one destination is consistent with "
                    "beaconing or polling. It is also consistent with NTP, "
                    "monitoring probes, media keepalives, and scheduled jobs, "
                    "which is why this is labelled a lead, not a finding of "
                    "compromise."
                ),
                evidence=[
                    f"{len(ordered)} packets, median interval {median:.3f}s, "
                    f"interval variation {cv:.2f}",
                    f"dominant frame size {dominant_size} bytes "
                    f"({dominant_fraction:.0%})",
                ],
                remediation=(
                    "Identify the process on the source host responsible for "
                    "this destination and confirm it matches an expected "
                    "service or scheduled task."
                ),
                packets=row["packets_index"],
            )
        )
    rows.sort(key=lambda row: (row["src"], row["dst"], row["dst_port"] or 0))
    return rows, findings
