"""CLI tests: formats, exit codes, stderr banner, redaction in output."""

import json

import pytest
from pcap_factory import (
    CLIENT,
    SERVER,
    dns_query,
    tcp_frame,
    udp_frame,
    write_demo_capture,
    write_pcap,
)

from pcap_whisper import __version__
from pcap_whisper.cli import main

SECRET = "SyntheticCliPass9!"


def _http_capture(tmp_path, secret=None):
    path = tmp_path / "capture.pcap"
    if secret:
        payload = (
            f"POST /login?password={secret} HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ).encode()
    else:
        payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    write_pcap(
        path,
        [(1.0, tcp_frame(CLIENT, SERVER, 49152, 80, payload))],
    )
    return path


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_help_lists_real_options(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in (
        "--json",
        "--max-packets",
        "--dns-txt-threshold",
        "--baseline",
        "--version",
    ):
        assert flag in out
    assert "--scope" not in out
    assert "--show-secrets" not in out


def test_missing_file_argument_is_usage_error(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2


def test_missing_capture_file_exit_2(capsys):
    assert main(["does-not-exist.pcap"]) == 2
    assert "not found" in capsys.readouterr().err


def test_malformed_capture_exit_2_no_stdout(capsys, tmp_path):
    path = tmp_path / "bad.pcap"
    path.write_bytes(b"this is not a capture")
    assert main([str(path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot parse" in captured.err


def test_human_output_has_no_authorized_use_banner(capsys, tmp_path):
    # Offline file parser: the network-tools banner would be noise.
    path = _http_capture(tmp_path)
    code = main([str(path)])
    captured = capsys.readouterr()
    assert code == 1
    assert "Authorized use only" not in captured.err
    assert "Authorized use only" not in captured.out
    assert "HTTP-CLEARTEXT" in captured.out
    assert "pcap-whisper report" in captured.out


def test_json_output_is_clean_and_parseable(capsys, tmp_path):
    path = _http_capture(tmp_path)
    code = main([str(path), "--json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["tool"] == "pcap-whisper"
    assert payload["version"] == __version__
    assert payload["file"]["packet_count"] == 1
    assert payload["findings"][0]["rule"] == "HTTP-CLEARTEXT"
    assert "Authorized use only" not in captured.err
    assert "Authorized use only" not in captured.out


def test_secret_never_in_human_or_json_output(capsys, tmp_path):
    path = _http_capture(tmp_path, secret=SECRET)
    assert main([str(path)]) == 1
    human = capsys.readouterr().out
    assert SECRET not in human
    assert "[REDACTED]" in human
    assert main([str(path), "--json"]) == 1
    machine = capsys.readouterr().out
    assert SECRET not in machine


def test_clean_capture_exit_0(capsys, tmp_path):
    path = tmp_path / "dns.pcap"
    write_pcap(
        path,
        [(1.0, udp_frame(CLIENT, "192.0.2.53", 53000, 53, dns_query("www.example.com")))],
    )
    assert main([str(path)]) == 0
    out = capsys.readouterr().out
    assert "No findings." in out


def test_bad_max_packets_is_usage_error(capsys, tmp_path):
    path = _http_capture(tmp_path)
    assert main([str(path), "--max-packets", "0"]) == 2
    assert "--max-packets" in capsys.readouterr().err


def test_empty_capture_is_clean_exit_0(capsys, tmp_path):
    path = tmp_path / "empty.pcap"
    write_pcap(path, [])
    assert main([str(path)]) == 0
    assert "No findings." in capsys.readouterr().out


def test_invalid_utf8_payload_does_not_crash_output(capsys, tmp_path):
    path = tmp_path / "binary.pcap"
    write_pcap(
        path,
        [
            (
                1.0,
                tcp_frame(
                    CLIENT, SERVER, 49152, 80, b"GET /\xff\xfe HTTP/1.1\r\n\r\n"
                ),
            )
        ],
    )
    assert main([str(path)]) == 1
    assert "HTTP-CLEARTEXT" in capsys.readouterr().out
    assert main([str(path), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"][0]["rule"] == "HTTP-CLEARTEXT"


def test_demo_capture_end_to_end(capsys, tmp_path):
    path = tmp_path / "demo.pcap"
    write_demo_capture(path)
    code = main([str(path), "--json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    rules = [finding["rule"] for finding in payload["findings"]]
    assert "FTP-PASSWORD-CLEARTEXT" in rules
    assert "HTTP-CLEARTEXT" in rules
    assert "DNS-SUSPICIOUS-NAME" in rules
    assert "PERIODIC-FLOW" in rules
    assert "SyntheticDemoPass!" not in captured.out
    assert payload["dns"]["summary"]["queries"] == 2


def test_verdict_line_is_first(capsys, tmp_path):
    path = tmp_path / "demo.pcap"
    write_demo_capture(path)
    assert main([str(path)]) == 1
    out = capsys.readouterr().out
    first = out.splitlines()[0]
    assert first.startswith("Verdict: 2 finding(s) need attention (1 HIGH, 1 MEDIUM)")
    assert "2 lead(s) to check" in first


def test_tshark_filters_reproduce_demo_findings(capsys, tmp_path):
    path = tmp_path / "demo.pcap"
    write_demo_capture(path)
    assert main([str(path), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    by_rule = {finding["rule"]: finding["tshark_filter"] for finding in payload["findings"]}

    ftp = by_rule["FTP-PASSWORD-CLEARTEXT"]
    assert "frame.number in {6}" in ftp
    assert "ip.addr == 192.0.2.10" in ftp
    assert "ip.addr == 198.51.100.20" in ftp
    assert "tcp.port == 21" in ftp
    assert ftp.endswith("ftp")

    http = by_rule["HTTP-CLEARTEXT"]
    assert "frame.number in {3 4}" in http
    assert "tcp.port == 80" in http
    assert http.endswith("http")

    dns = by_rule["DNS-SUSPICIOUS-NAME"]
    assert "frame.number in {2}" in dns
    assert "udp.port == 53" in dns
    assert dns.endswith("dns")

    periodic = by_rule["PERIODIC-FLOW"]
    assert "frame.number in {8 9 10 11 12}" in periodic
    assert "udp.port == 9999" in periodic
    assert "SyntheticDemoPass!" not in periodic


def test_tshark_filter_uses_ipv6_terms_and_no_secret(capsys, tmp_path):
    path = tmp_path / "v6.pcap"
    write_pcap(
        path,
        [
            (
                1.0,
                tcp_frame(
                    "2001:db8::1",
                    "2001:db8::2",
                    49152,
                    80,
                    f"POST /login?password={SECRET} HTTP/1.1\r\nHost: example.com\r\n\r\n".encode(),
                    ethertype=0x86DD,
                ),
            )
        ],
    )
    assert main([str(path), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    finding = payload["findings"][0]
    assert finding["rule"] == "HTTP-CREDENTIALS-CLEARTEXT"
    assert "ipv6.addr == 2001:db8::1" in finding["tshark_filter"]
    assert "ipv6.addr == 2001:db8::2" in finding["tshark_filter"]
    assert SECRET not in finding["tshark_filter"]
    # The human report carries the same filter, also secret-free.
    assert main([str(path)]) == 1
    human = capsys.readouterr().out
    assert "tshark filter:" in human
    assert SECRET not in human


def _run_json(capsys, *args):
    code = main([*args, "--json"])
    return code, json.loads(capsys.readouterr().out)


def test_baseline_same_capture_reports_no_changes(capsys, tmp_path):
    path = _http_capture(tmp_path)
    code, first = _run_json(capsys, str(path))
    assert code == 1
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps(first), encoding="utf-8")

    code, second = _run_json(capsys, str(path), "--baseline", str(baseline))
    assert code == 1
    diff = second["baseline_diff"]
    assert diff["new_findings"] == []
    assert diff["resolved_findings"] == []
    assert diff["unchanged_finding_count"] == 1
    assert diff["new_endpoints"] == []
    assert diff["resolved_endpoints"] == []
    assert diff["unchanged_endpoint_count"] == 2

    assert main([str(path), "--baseline", str(baseline)]) == 1
    human = capsys.readouterr().out
    assert "Baseline diff" in human
    assert "New findings: 0" in human


def test_baseline_resolved_when_fix_removes_finding(capsys, tmp_path):
    # Build the "before" capture with the secret, the "after" one without.
    before_dir = tmp_path / "before"
    before_dir.mkdir()
    after_dir = tmp_path / "after"
    after_dir.mkdir()
    before = _http_capture(before_dir, secret=SECRET)
    after = _http_capture(after_dir)
    _, baseline_payload = _run_json(capsys, str(before))
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps(baseline_payload), encoding="utf-8")

    code, current = _run_json(capsys, str(after), "--baseline", str(baseline))
    # Plain HTTP is still a MEDIUM finding, but the credentials finding
    # (same host pair, different rule) shows up as resolved and the
    # plaintext session as new under its own rule.
    assert code == 1
    diff = current["baseline_diff"]
    resolved_rules = [item["rule"] for item in diff["resolved_findings"]]
    new_rules = [item["rule"] for item in diff["new_findings"]]
    assert resolved_rules == ["HTTP-CREDENTIALS-CLEARTEXT"]
    assert new_rules == ["HTTP-CLEARTEXT"]


def test_baseline_invalid_file_exit_2_no_stdout(capsys, tmp_path):
    path = _http_capture(tmp_path)
    bad = tmp_path / "bad-baseline.json"
    bad.write_text('{"tool": "pcap-whisper"}', encoding="utf-8")
    assert main([str(path), "--baseline", str(bad)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "invalid baseline" in captured.err
    assert "Traceback" not in captured.err

    assert main([str(path), "--baseline", str(tmp_path / "missing.json")]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot read baseline" in captured.err


def test_control_characters_in_payload_do_not_reach_output(capsys, tmp_path):
    path = tmp_path / "escape.pcap"
    payload = b"GET /\x1b[31mRED\x07 HTTP/1.1\r\nHost: example.com\r\n\r\n"
    write_pcap(path, [(1.0, tcp_frame(CLIENT, SERVER, 49152, 80, payload))])
    assert main([str(path)]) == 1
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\x07" not in out
    assert "HTTP-CLEARTEXT" in out
    assert main([str(path), "--json"]) == 1
    raw = capsys.readouterr().out
    assert "\x1b" not in raw

    def strings(value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for key, item in value.items():
                yield from strings(key)
                yield from strings(item)
        elif isinstance(value, list):
            for item in value:
                yield from strings(item)

    for value in strings(json.loads(raw)):
        assert "\x1b" not in value
        assert "\x07" not in value
