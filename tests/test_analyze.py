"""End-to-end analysis tests on synthetic captures built byte by byte."""

import base64
import json
import struct

from pcap_factory import (
    CLIENT,
    DNS_SERVER,
    SERVER,
    dns_query,
    dns_response_for,
    eth_frame,
    tcp_frame,
    tls_client_hello,
    udp_frame,
    write_pcap,
    write_pcapng,
)

from pcap_whisper.analyze import analyze_capture
from pcap_whisper.cli import format_human
from pcap_whisper.pcap import read_capture

FTP_SECRET = "SyntheticFtpPass1!"
HTTP_SECRET = "SyntheticHttpPass2!"
SMTP_SECRET = "SyntheticSmtpPass3!"
COOKIE_SECRET = "synthetic-cookie-value-4"


def _analyze(tmp_path, frames, name="capture.pcap", **kwargs):
    path = tmp_path / name
    write_pcap(path, frames)
    return analyze_capture(read_capture(path), name, **kwargs)


def _rules(report):
    return [finding.rule for finding in report.findings]


def _serialized(report) -> str:
    return json.dumps(report.to_dict()) + format_human(report)


def test_ftp_password_is_high_and_redacted(tmp_path):
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 21, 49153, b"220 ready\r\n")),
        (
            2.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49153,
                21,
                f"USER analyst\r\nPASS {FTP_SECRET}\r\n".encode(),
            ),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["FTP-PASSWORD-CLEARTEXT"]
    finding = report.findings[0]
    assert finding.severity == "HIGH"
    assert any("PASS [REDACTED]" in item for item in finding.evidence)
    assert FTP_SECRET not in _serialized(report)
    assert report.exit_code() == 1


def test_ftp_without_password_is_medium(tmp_path):
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 21, 49153, b"220 ready\r\n")),
        (2.0, tcp_frame(CLIENT, SERVER, 49153, 21, b"USER analyst\r\nLIST\r\n")),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["FTP-CLEARTEXT"]
    assert report.findings[0].severity == "MEDIUM"


def test_repeated_ftp_pass_is_one_finding(tmp_path):
    payload = f"PASS {FTP_SECRET}\r\nPASS {FTP_SECRET}\r\n".encode()
    frames = [(1.0, tcp_frame(CLIENT, SERVER, 49153, 21, payload))]
    report = _analyze(tmp_path, frames)
    assert _rules(report).count("FTP-PASSWORD-CLEARTEXT") == 1
    assert FTP_SECRET not in _serialized(report)


def test_http_basic_auth_is_high_and_redacted(tmp_path):
    token = base64.b64encode(f"analyst:{HTTP_SECRET}".encode()).decode()
    request = (
        f"POST /login HTTP/1.1\r\nHost: example.com\r\n"
        f"Authorization: Basic {token}\r\nContent-Length: 0\r\n\r\n"
    ).encode()
    frames = [(1.0, tcp_frame(CLIENT, SERVER, 49152, 80, request))]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["HTTP-CREDENTIALS-CLEARTEXT"]
    assert report.findings[0].severity == "HIGH"
    assert HTTP_SECRET not in _serialized(report)
    assert token not in _serialized(report)


def test_http_cookie_is_redacted(tmp_path):
    request = (
        f"GET /account HTTP/1.1\r\nHost: example.com\r\n"
        f"Cookie: session={COOKIE_SECRET}\r\n\r\n"
    ).encode()
    frames = [(1.0, tcp_frame(CLIENT, SERVER, 49152, 80, request))]
    report = _analyze(tmp_path, frames)
    assert COOKIE_SECRET not in _serialized(report)
    assert _rules(report) == ["HTTP-CLEARTEXT"]


def test_plain_http_get_is_medium(tmp_path):
    frames = [
        (
            1.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49152,
                80,
                b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ),
        )
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["HTTP-CLEARTEXT"]
    assert report.findings[0].severity == "MEDIUM"
    assert report.protocols["HTTP"] == 1


def test_http_password_in_query_is_high(tmp_path):
    frames = [
        (
            1.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49152,
                80,
                f"GET /login?password={HTTP_SECRET} HTTP/1.1\r\nHost: x\r\n\r\n".encode(),
            ),
        )
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["HTTP-CREDENTIALS-CLEARTEXT"]
    assert HTTP_SECRET not in _serialized(report)


def test_smtp_auth_plain_is_high_and_redacted(tmp_path):
    token = base64.b64encode(f"\x00analyst\x00{SMTP_SECRET}".encode()).decode()
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 25, 49154, b"220 mail.example.com\r\n")),
        (
            2.0,
            tcp_frame(CLIENT, SERVER, 49154, 25, f"AUTH PLAIN {token}\r\n".encode()),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["SMTP-AUTH-CLEARTEXT"]
    assert report.findings[0].severity == "HIGH"
    assert SMTP_SECRET not in _serialized(report)
    assert token not in _serialized(report)


def test_smtp_without_auth_is_medium_when_sending_mail(tmp_path):
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 25, 49154, b"220 mail.example.com\r\n")),
        (
            2.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49154,
                25,
                b"EHLO client.example.com\r\nMAIL FROM: <a@example.com>\r\nDATA\r\n",
            ),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["SMTP-CLEARTEXT"]
    assert report.findings[0].severity == "MEDIUM"


def test_telnet_password_prompt_is_high(tmp_path):
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 23, 49155, b"login: ", seq=2000)),
        (2.0, tcp_frame(CLIENT, SERVER, 49155, 23, b"analyst\r\n", seq=3000)),
        (3.0, tcp_frame(SERVER, CLIENT, 23, 49155, b"Password: ", seq=2007)),
        (
            4.0,
            tcp_frame(CLIENT, SERVER, 49155, 23, b"typed-secret\r\n", seq=3009),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["TELNET-CREDENTIALS-CLEARTEXT"]
    assert report.findings[0].severity == "HIGH"
    assert "typed-secret" not in _serialized(report)


def test_telnet_without_prompt_is_medium(tmp_path):
    frames = [
        (
            1.0,
            tcp_frame(SERVER, CLIENT, 23, 49155, b"\xff\xfd\x01\xff\xfd\x03"),
        ),
        (2.0, tcp_frame(CLIENT, SERVER, 49155, 23, b"\xff\xfb\x03")),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["TELNET-CLEARTEXT"]
    assert report.findings[0].severity == "MEDIUM"


def test_tls_only_traffic_has_no_cleartext_finding(tmp_path):
    frames = [
        (
            1.0,
            tcp_frame(CLIENT, SERVER, 49152, 443, tls_client_hello("api.example.com")),
        ),
        (2.0, tcp_frame(SERVER, CLIENT, 443, 49152, b"\x16\x03\x03\x00\x04\x0e\x00\x00\x00")),
    ]
    report = _analyze(tmp_path, frames)
    assert report.findings == []
    assert report.exit_code() == 0
    assert report.protocols["TLS"] == 1
    events = [item for item in report.timeline if item["event"] == "tls_client_hello"]
    assert events and "api.example.com" in events[0]["detail"]


def test_dns_query_inventory_and_normal_names(tmp_path):
    frames = [
        (1.0, udp_frame(CLIENT, DNS_SERVER, 53000, 53, dns_query("www.example.com", 1))),
        (2.0, udp_frame(CLIENT, DNS_SERVER, 53001, 53, dns_query("mail.example.com", 15))),
    ]
    report = _analyze(tmp_path, frames)
    assert [query["name"] for query in report.dns_inventory] == [
        "www.example.com",
        "mail.example.com",
    ]
    assert report.dns_summary["qtypes"] == {"A": 1, "MX": 1}
    assert "DNS-SUSPICIOUS-NAME" not in _rules(report)


def test_dns_high_entropy_name_is_lead_not_verdict(tmp_path):
    name = "a3f9k2m7x8q1w5e9r4t6y0u2i8o3p5abcd.example.com"
    frames = [(1.0, udp_frame(CLIENT, DNS_SERVER, 53000, 53, dns_query(name, 1)))]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["DNS-SUSPICIOUS-NAME"]
    assert report.findings[0].severity == "LOW"
    assert "lead" in report.findings[0].title
    assert report.exit_code() == 0


def test_dns_txt_volume_threshold(tmp_path):
    frames = []
    for index in range(6):
        frames.append(
            (
                float(index),
                udp_frame(
                    CLIENT,
                    DNS_SERVER,
                    53000 + index,
                    53,
                    dns_query(f"data{index}.example.com", 16, 0x1000 + index),
                ),
            )
        )
    report = _analyze(tmp_path, frames)
    assert "DNS-TXT-VOLUME" in _rules(report)
    below = _analyze(tmp_path, frames[:3], name="below.pcap")
    assert "DNS-TXT-VOLUME" not in _rules(below)


def test_dns_unique_subdomains_lead(tmp_path):
    frames = []
    for index in range(9):
        label = f"x{index}k2m7q1w5e9r4t6y0u2i8o3p5abcd{index}"
        frames.append(
            (
                float(index),
                udp_frame(
                    CLIENT,
                    DNS_SERVER,
                    53000 + index,
                    53,
                    dns_query(f"{label}.example.com", 1, 0x2000 + index),
                ),
            )
        )
    report = _analyze(tmp_path, frames)
    assert "DNS-UNIQUE-SUBDOMAINS" in _rules(report)


def test_dns_response_is_not_a_query(tmp_path):
    response = dns_response_for("example.com", 1, [(1, bytes([192, 0, 2, 9]), 300)])
    frames = [(1.0, udp_frame(DNS_SERVER, CLIENT, 53, 53000, response))]
    report = _analyze(tmp_path, frames)
    assert report.dns_inventory == []
    assert report.protocols["DNS"] == 1


def test_malformed_dns_packet_does_not_cascade(tmp_path):
    frames = [(1.0, udp_frame(CLIENT, DNS_SERVER, 53000, 53, b"\x00\x01garbage"))]
    report = _analyze(tmp_path, frames)
    assert report.dns_inventory == []
    assert report.findings == []
    assert any("port 53" in warning for warning in report.warnings)


def test_periodic_same_size_flow_is_lead(tmp_path):
    frames = []
    for index in range(6):
        frames.append(
            (
                10.0 + index * 10.0,
                udp_frame(CLIENT, "198.51.100.99", 50000, 9999, b"ping-0001"),
            )
        )
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["PERIODIC-FLOW"]
    assert report.findings[0].severity == "INFO"
    assert report.periodicity[0]["regular"] is True
    assert report.exit_code() == 0


def test_irregular_flow_is_not_periodic(tmp_path):
    times = [0.0, 1.0, 9.0, 11.0, 30.0, 31.0]
    frames = [
        (ts, udp_frame(CLIENT, "198.51.100.99", 50000, 9999, b"ping-0001"))
        for ts in times
    ]
    report = _analyze(tmp_path, frames)
    assert "PERIODIC-FLOW" not in _rules(report)


def test_periodic_timing_with_varying_sizes_is_not_a_lead(tmp_path):
    frames = []
    for index in range(6):
        payload = b"x" * (10 + index * 3)
        frames.append(
            (
                float(index * 10),
                udp_frame(CLIENT, "198.51.100.99", 50000, 9999, payload),
            )
        )
    report = _analyze(tmp_path, frames)
    assert "PERIODIC-FLOW" not in _rules(report)
    assert report.periodicity[0]["regular"] is False


def test_endpoints_and_protocols_inventory(tmp_path):
    frames = [
        (1.0, udp_frame(CLIENT, DNS_SERVER, 53000, 53, dns_query("www.example.com"))),
        (2.0, tcp_frame(CLIENT, SERVER, 49152, 443, tls_client_hello("example.com"))),
    ]
    report = _analyze(tmp_path, frames)
    ips = {item["ip"] for item in report.endpoints}
    assert CLIENT in ips and DNS_SERVER in ips and SERVER in ips
    assert report.protocols["IPv4"] == 2
    assert report.protocols["UDP"] == 1
    assert report.protocols["TCP"] == 1
    assert report.capture["packet_count"] == 2


def test_truncated_and_undecodable_packets_become_warnings_only(tmp_path):
    bad_ip = eth_frame(b"\x45\x00\x00")
    good = udp_frame(CLIENT, DNS_SERVER, 53000, 53, dns_query("www.example.com"))
    frames = [(1.0, bad_ip), (2.0, good)]
    report = _analyze(tmp_path, frames)
    assert report.capture["undecodable_packets"] == 1
    assert report.findings == []
    assert any("could not be decoded" in warning for warning in report.warnings)
    # The good packet is still counted; the bad one produced no extra findings.
    assert report.capture["packet_count"] == 2


def test_no_payload_on_ftp_port_is_not_a_session(tmp_path):
    syn = tcp_frame(CLIENT, SERVER, 49153, 21, b"", flags=0x02)
    report = _analyze(tmp_path, [(1.0, syn)])
    assert report.findings == []


def test_pcapng_input_uses_same_analysis(tmp_path):
    path = tmp_path / "capture.pcapng"
    frames = [
        (
            1.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49152,
                80,
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ),
        )
    ]
    write_pcapng(path, frames)
    report = analyze_capture(read_capture(path), "capture.pcapng")
    assert report.capture["format"] == "pcapng"
    assert "HTTP-CLEARTEXT" in _rules(report)


def test_ipv6_http_is_flagged(tmp_path):
    frames = [
        (
            1.0,
            tcp_frame(
                "2001:db8::10",
                "2001:db8::20",
                49152,
                80,
                b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
                ethertype=0x86DD,
            ),
        )
    ]
    report = _analyze(tmp_path, frames)
    assert "HTTP-CLEARTEXT" in _rules(report)
    assert report.protocols["IPv6"] == 1


def test_finding_fields_are_complete(tmp_path):
    frames = [
        (
            1.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49153,
                21,
                f"PASS {FTP_SECRET}\r\n".encode(),
            ),
        )
    ]
    report = _analyze(tmp_path, frames)
    finding = report.findings[0].to_dict()
    for key in ("rule", "severity", "title", "what", "why", "evidence", "remediation"):
        assert finding[key]
    assert finding["packets"] == [1]


def test_ftp_pass_split_and_out_of_order_is_high(tmp_path):
    # The "SS ..." segment arrives first on the wire; sequence numbers
    # put it after the "USER analyst\r\nPA" segment.
    frames = [
        (
            1.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49153,
                21,
                f"SS {FTP_SECRET}\r\n".encode(),
                seq=1016,
            ),
        ),
        (
            2.0,
            tcp_frame(CLIENT, SERVER, 49153, 21, b"USER analyst\r\nPA", seq=1000),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["FTP-PASSWORD-CLEARTEXT"]
    assert FTP_SECRET not in _serialized(report)


def test_retransmitted_ftp_pass_is_reported_once(tmp_path):
    payload = f"USER a\r\nPASS {FTP_SECRET}\r\n".encode()
    frames = [
        (1.0, tcp_frame(CLIENT, SERVER, 49153, 21, payload, seq=1000)),
        (2.0, tcp_frame(CLIENT, SERVER, 49153, 21, payload, seq=1000)),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["FTP-PASSWORD-CLEARTEXT"]
    joined = "\n".join(report.findings[0].evidence)
    assert joined.count("PASS [REDACTED]") == 1
    assert FTP_SECRET not in _serialized(report)


def test_ftp_pass_finding_points_at_pass_packet(tmp_path):
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 21, 49153, b"220 ready\r\n", seq=2000)),
        (
            2.0,
            tcp_frame(CLIENT, SERVER, 49153, 21, b"USER analyst\r\n", seq=3000),
        ),
        (3.0, tcp_frame(SERVER, CLIENT, 21, 49153, b"331 password please\r\n", seq=2011)),
        (
            4.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49153,
                21,
                f"PASS {FTP_SECRET}\r\n".encode(),
                seq=3014,
            ),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["FTP-PASSWORD-CLEARTEXT"]
    assert report.findings[0].packets == [4]


def test_telnet_syn_only_is_not_a_session(tmp_path):
    syn = tcp_frame(CLIENT, SERVER, 49155, 23, b"", flags=0x02, seq=100)
    report = _analyze(tmp_path, [(1.0, syn)])
    assert report.findings == []


def test_http_url_userinfo_password_is_high_and_redacted(tmp_path):
    payload = (
        f"GET http://user:{HTTP_SECRET}@example.com/ HTTP/1.1\r\n"
        "Host: example.com\r\n\r\n"
    ).encode()
    frames = [(1.0, tcp_frame(CLIENT, SERVER, 49152, 80, payload))]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["HTTP-CREDENTIALS-CLEARTEXT"]
    assert report.findings[0].severity == "HIGH"
    assert HTTP_SECRET not in _serialized(report)
    assert any("[REDACTED]@" in item for item in report.findings[0].evidence)


def test_http_response_only_has_evidence(tmp_path):
    payload = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    frames = [(1.0, tcp_frame(SERVER, CLIENT, 80, 49152, payload))]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["HTTP-CLEARTEXT"]
    assert report.findings[0].evidence
    assert any(item.startswith("HTTP/1.1") for item in report.findings[0].evidence)


def test_dns_over_tcp_two_messages_in_one_segment(tmp_path):
    first = dns_query("one.example.com", 1, 0x1111)
    second = dns_query("two.example.com", 28, 0x2222)
    payload = (
        struct.pack(">H", len(first)) + first + struct.pack(">H", len(second)) + second
    )
    frames = [(1.0, tcp_frame(CLIENT, DNS_SERVER, 53000, 53, payload))]
    report = _analyze(tmp_path, frames)
    assert [query["name"] for query in report.dns_inventory] == [
        "one.example.com",
        "two.example.com",
    ]
    assert report.protocols["DNS"] == 2
    assert report.dns_summary["qtypes"] == {"A": 1, "AAAA": 1}


def test_dns_txt_volume_groups_names_case_insensitively(tmp_path):
    parents = [
        "Example.COM",
        "EXAMPLE.com",
        "example.COM",
        "eXaMpLe.cOm",
        "EXAMPLE.COM",
        "example.com",
    ]
    frames = []
    for index, parent in enumerate(parents):
        frames.append(
            (
                float(index),
                udp_frame(
                    CLIENT,
                    DNS_SERVER,
                    53000 + index,
                    53,
                    dns_query(f"data{index}.{parent}", 16, 0x3000 + index),
                ),
            )
        )
    report = _analyze(tmp_path, frames)
    assert "DNS-TXT-VOLUME" in _rules(report)


def test_tls_client_hello_split_across_segments(tmp_path):
    hello = tls_client_hello("split.example.com")
    half = len(hello) // 2
    frames = [
        (
            1.0,
            tcp_frame(CLIENT, SERVER, 49152, 443, hello[:half], seq=1000),
        ),
        (
            2.0,
            tcp_frame(
                CLIENT, SERVER, 49152, 443, hello[half:], seq=1000 + half
            ),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert report.protocols["TLS"] == 1
    events = [item for item in report.timeline if item["event"] == "tls_client_hello"]
    assert events and "split.example.com" in events[0]["detail"]
    assert report.findings == []


def test_http_json_password_body_is_high_and_redacted(tmp_path):
    payload = (
        'POST /login HTTP/1.1\r\nHost: example.com\r\n'
        'Content-Type: application/json\r\n\r\n'
        '{"user": "analyst", "password": "' + HTTP_SECRET + '"}'
    ).encode()
    frames = [(1.0, tcp_frame(CLIENT, SERVER, 49152, 80, payload))]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["HTTP-CREDENTIALS-CLEARTEXT"]
    assert HTTP_SECRET not in _serialized(report)


def test_smtp_auth_login_two_step_does_not_leak_response(tmp_path):
    token = base64.b64encode(f"analyst:{SMTP_SECRET}".encode()).decode()
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 25, 49154, b"220 mail.example.com\r\n", seq=2000)),
        (
            2.0,
            tcp_frame(CLIENT, SERVER, 49154, 25, b"AUTH LOGIN\r\n", seq=3000),
        ),
        (
            3.0,
            tcp_frame(CLIENT, SERVER, 49154, 25, f"{token}\r\n".encode(), seq=3012),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["SMTP-AUTH-CLEARTEXT"]
    assert token not in _serialized(report)
    assert SMTP_SECRET not in _serialized(report)


def test_ftp_password_on_nondefault_port_is_high(tmp_path):
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 2121, 49153, b"220 ready\r\n", seq=2000)),
        (
            2.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49153,
                2121,
                f"USER analyst\r\nPASS {FTP_SECRET}\r\n".encode(),
                seq=3000,
            ),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["FTP-PASSWORD-CLEARTEXT"]
    assert FTP_SECRET not in _serialized(report)


def test_binary_payload_on_ftp_port_is_not_an_ftp_session(tmp_path):
    frames = [(1.0, tcp_frame(SERVER, CLIENT, 21, 49153, b"\x00\x01\x02binary\xff", seq=2000))]
    report = _analyze(tmp_path, frames)
    assert report.findings == []


def test_http_on_ftp_port_is_http_not_ftp(tmp_path):
    frames = [
        (
            1.0,
            tcp_frame(
                SERVER,
                CLIENT,
                21,
                49153,
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                seq=2000,
            ),
        ),
        (
            2.0,
            tcp_frame(CLIENT, SERVER, 49153, 21, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", seq=3000),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["HTTP-CLEARTEXT"]


def test_smtp_auth_on_nondefault_port_is_high(tmp_path):
    token = base64.b64encode(f"\x00a\x00{SMTP_SECRET}".encode()).decode()
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 2525, 49154, b"220 mail.example.com\r\n", seq=2000)),
        (
            2.0,
            tcp_frame(CLIENT, SERVER, 49154, 2525, f"AUTH PLAIN {token}\r\n".encode(), seq=3000),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["SMTP-AUTH-CLEARTEXT"]
    assert token not in _serialized(report)


def test_smtp_unknown_auth_mechanism_is_high_and_redacted(tmp_path):
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 25, 49154, b"220 mail.example.com\r\n", seq=2000)),
        (
            2.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49154,
                25,
                f"AUTH SCRAM-SHA-1 {SMTP_SECRET}\r\n".encode(),
                seq=3000,
            ),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["SMTP-AUTH-CLEARTEXT"]
    assert SMTP_SECRET not in _serialized(report)


def test_smtp_starttls_without_plaintext_mail_is_not_flagged(tmp_path):
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 587, 49154, b"220 mail.example.com\r\n", seq=2000)),
        (
            2.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49154,
                587,
                b"EHLO client.example.com\r\nSTARTTLS\r\n",
                seq=3000,
            ),
        ),
        (3.0, tcp_frame(SERVER, CLIENT, 587, 49154, b"220 ready to start TLS\r\n", seq=2022)),
        (
            4.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49154,
                587,
                b"\x16\x03\x03\x00\x04\x0e\x00\x00\x00",
                seq=3034,
            ),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert report.findings == []


def test_smtp_mail_before_starttls_is_still_flagged(tmp_path):
    frames = [
        (
            1.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49154,
                25,
                b"EHLO client.example.com\r\nMAIL FROM: <a@example.com>\r\nSTARTTLS\r\n",
                seq=3000,
            ),
        )
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["SMTP-CLEARTEXT"]
    assert report.findings[0].severity == "MEDIUM"


def test_ftps_auth_tls_without_plaintext_password_is_not_flagged(tmp_path):
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 21, 49153, b"220 ready\r\n", seq=2000)),
        (2.0, tcp_frame(CLIENT, SERVER, 49153, 21, b"AUTH TLS\r\n", seq=3000)),
        (3.0, tcp_frame(SERVER, CLIENT, 21, 49153, b"234 proceeding\r\n", seq=2011)),
        (
            4.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49153,
                21,
                b"\x16\x03\x03\x00\x04\x0e\x00\x00\x00",
                seq=3009,
            ),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert report.findings == []


def test_ftp_password_before_auth_tls_is_still_high(tmp_path):
    frames = [
        (
            1.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49153,
                21,
                f"USER analyst\r\nPASS {FTP_SECRET}\r\nAUTH TLS\r\n".encode(),
                seq=3000,
            ),
        )
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["FTP-PASSWORD-CLEARTEXT"]
    assert FTP_SECRET not in _serialized(report)


def test_conflicting_retransmission_password_is_seen_either_order(tmp_path):
    benign_first = [
        (1.0, tcp_frame(SERVER, CLIENT, 21, 49153, b"220 ready\r\n", seq=2000)),
        (
            2.0,
            tcp_frame(CLIENT, SERVER, 49153, 21, b"USER analyst\r\nLIST\r\n", seq=3000),
        ),
        (
            3.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49153,
                21,
                f"USER analyst\r\nPASS {FTP_SECRET}\r\n".encode(),
                seq=3000,
            ),
        ),
    ]
    report = _analyze(tmp_path, benign_first)
    assert _rules(report) == ["FTP-PASSWORD-CLEARTEXT"]
    assert report.findings[0].packets == [3]
    assert FTP_SECRET not in _serialized(report)


def test_dns_over_tcp_message_split_across_segments(tmp_path):
    message = dns_query("splitdns.example.com", 1, 0x4444)
    payload = struct.pack(">H", len(message)) + message
    half = len(payload) // 2
    frames = [
        (1.0, tcp_frame(CLIENT, DNS_SERVER, 53000, 53, payload[:half], seq=1000)),
        (
            2.0,
            tcp_frame(CLIENT, DNS_SERVER, 53000, 53, payload[half:], seq=1000 + half),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert [query["name"] for query in report.dns_inventory] == [
        "splitdns.example.com"
    ]
    assert report.dns_inventory[0]["packet"] == 1
    assert report.protocols["DNS"] == 1
    assert not any("port 53" in warning for warning in report.warnings)


def test_http_connect_with_proxy_auth_is_high(tmp_path):
    frames = [
        (
            1.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49152,
                8080,
                f"CONNECT example.com:443 HTTP/1.1\r\nHost: x\r\n"
                f"Proxy-Authorization: Basic abc{HTTP_SECRET}\r\n\r\n".encode(),
            ),
        )
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["HTTP-CREDENTIALS-CLEARTEXT"]
    assert HTTP_SECRET not in _serialized(report)


def test_http_request_split_across_segments_is_counted(tmp_path):
    frames = [
        (1.0, tcp_frame(CLIENT, SERVER, 49152, 80, b"GET /index.html HT", seq=1000)),
        (
            2.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49152,
                80,
                b"TP/1.1\r\nHost: example.com\r\n\r\n",
                seq=1018,
            ),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["HTTP-CLEARTEXT"]
    assert report.protocols["HTTP"] == 1


def test_http_pipelined_requests_in_one_packet_are_counted(tmp_path):
    payload = (
        b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"
        b"GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n"
    )
    frames = [(1.0, tcp_frame(CLIENT, SERVER, 49152, 80, payload))]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["HTTP-CLEARTEXT"]
    assert report.protocols["HTTP"] == 2


def test_http_custom_api_key_header_is_high(tmp_path):
    frames = [
        (
            1.0,
            tcp_frame(
                CLIENT,
                SERVER,
                49152,
                80,
                f"GET / HTTP/1.1\r\nHost: x\r\nX-Api-Key: {HTTP_SECRET}\r\n\r\n".encode(),
            ),
        )
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["HTTP-CREDENTIALS-CLEARTEXT"]
    assert HTTP_SECRET not in _serialized(report)


def test_http_compound_password_fields_are_high(tmp_path):
    for body in (
        '{"password_confirmation": "' + HTTP_SECRET + '"}',
        '{"token": "' + HTTP_SECRET + '"}',
        "current_password=" + HTTP_SECRET + "&user=analyst",
    ):
        payload = (
            "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\n" + body
        ).encode()
        frames = [(1.0, tcp_frame(CLIENT, SERVER, 49152, 80, payload))]
        report = _analyze(tmp_path, frames)
        assert _rules(report) == ["HTTP-CREDENTIALS-CLEARTEXT"], body
        assert HTTP_SECRET not in _serialized(report)


def test_http_benign_token_counts_are_not_credentials(tmp_path):
    payload = (
        b'POST /stats HTTP/1.1\r\nHost: example.com\r\n\r\n'
        b'{"tokens_used": 42, "tokenizer": "bert", "token_count": 3,'
        b' "password_changed": false, "auth_enabled": true,'
        b' "session_state": "active"}'
    )
    frames = [(1.0, tcp_frame(CLIENT, SERVER, 49152, 80, payload))]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["HTTP-CLEARTEXT"]


def test_telnet_password_prompt_on_nondefault_port_without_iac(tmp_path):
    frames = [
        (1.0, tcp_frame(SERVER, CLIENT, 2323, 49155, b"Password: ", seq=2000)),
        (
            2.0,
            tcp_frame(CLIENT, SERVER, 49155, 2323, f"{FTP_SECRET}\r\n".encode(), seq=3000),
        ),
    ]
    report = _analyze(tmp_path, frames)
    assert _rules(report) == ["TELNET-CREDENTIALS-CLEARTEXT"]
    assert FTP_SECRET not in _serialized(report)


def test_dns_name_with_password_label_is_redacted_but_still_a_lead(tmp_path):
    name = f"password={HTTP_SECRET}abcdefghijklmnop.example.com"
    frames = [(1.0, udp_frame(CLIENT, DNS_SERVER, 53000, 53, dns_query(name, 16)))]
    report = _analyze(tmp_path, frames)
    assert "DNS-SUSPICIOUS-NAME" in _rules(report)
    assert HTTP_SECRET not in _serialized(report)
    assert "[REDACTED]" in _serialized(report)
