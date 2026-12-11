"""Baseline diff: identity rules and report validation."""

import json

import pytest

from pcap_whisper.baseline import (
    BaselineError,
    diff_baseline,
    finding_key,
    load_baseline,
)


def _finding(rule, title, severity="HIGH"):
    return {"rule": rule, "severity": severity, "title": title}


def test_key_ignores_client_ephemeral_port():
    before = _finding(
        "FTP-PASSWORD-CLEARTEXT",
        "FTP password sent in cleartext (192.0.2.10:49153 -> 198.51.100.20:21)",
    )
    after = _finding(
        "FTP-PASSWORD-CLEARTEXT",
        "FTP password sent in cleartext (192.0.2.10:51234 -> 198.51.100.20:21)",
    )
    assert finding_key(before) == finding_key(after)
    # A different service port is a different finding.
    other_port = _finding(
        "FTP-PASSWORD-CLEARTEXT",
        "FTP password sent in cleartext (192.0.2.10:49153 -> 198.51.100.20:2121)",
    )
    assert finding_key(before) != finding_key(other_port)


def test_key_ignores_dns_counts():
    five = _finding(
        "DNS-TXT-VOLUME",
        "192.0.2.10 made 5 TXT queries under example.com (lead)",
        severity="LOW",
    )
    twelve = _finding(
        "DNS-TXT-VOLUME",
        "192.0.2.10 made 12 TXT queries under example.com (lead)",
        severity="LOW",
    )
    assert finding_key(five) == finding_key(twelve)
    suspicious = _finding(
        "DNS-SUSPICIOUS-NAME",
        "DNS names from 192.0.2.10 under example.com have long or "
        "high-entropy labels (lead)",
        severity="LOW",
    )
    key = finding_key(suspicious)
    assert key == ("DNS-SUSPICIOUS-NAME", "192.0.2.10", "example.com")


def test_key_periodic_flow_uses_destination_port():
    finding = _finding(
        "PERIODIC-FLOW",
        "Regular repeated packets to 198.51.100.99:9999 from 192.0.2.10 (lead)",
        severity="INFO",
    )
    assert finding_key(finding) == (
        "PERIODIC-FLOW",
        "192.0.2.10",
        "198.51.100.99",
        "9999",
    )


def test_diff_buckets_new_resolved_unchanged():
    baseline = {
        "findings": [
            _finding(
                "HTTP-CLEARTEXT",
                "Plaintext HTTP traffic (192.0.2.10:49152 -> 198.51.100.20:80)",
                severity="MEDIUM",
            ),
            _finding(
                "FTP-CLEARTEXT",
                "Plaintext FTP session (192.0.2.10:49153 -> 198.51.100.20:21)",
                severity="MEDIUM",
            ),
        ],
        "endpoints": [{"ip": "192.0.2.10"}, {"ip": "198.51.100.20"}],
    }
    current = {
        "findings": [
            _finding(
                "HTTP-CLEARTEXT",
                "Plaintext HTTP traffic (192.0.2.10:50001 -> 198.51.100.20:80)",
                severity="MEDIUM",
            )
        ],
        "endpoints": [{"ip": "192.0.2.10"}, {"ip": "192.0.2.53"}],
    }
    diff = diff_baseline(current, baseline)
    assert diff["new_findings"] == []
    assert [item["rule"] for item in diff["resolved_findings"]] == ["FTP-CLEARTEXT"]
    assert diff["unchanged_finding_count"] == 1
    assert diff["new_endpoints"] == ["192.0.2.53"]
    assert diff["resolved_endpoints"] == ["198.51.100.20"]
    assert diff["unchanged_endpoint_count"] == 1


def test_load_baseline_rejects_non_reports(tmp_path):
    wrong_tool = tmp_path / "other.json"
    wrong_tool.write_text(
        json.dumps({"tool": "something-else", "findings": [], "endpoints": []}),
        encoding="utf-8",
    )
    with pytest.raises(BaselineError, match="not a pcap-whisper report"):
        load_baseline(wrong_tool)

    shapeless = tmp_path / "shapeless.json"
    shapeless.write_text(json.dumps({"tool": "pcap-whisper"}), encoding="utf-8")
    with pytest.raises(BaselineError, match="'findings'"):
        load_baseline(shapeless)

    not_json = tmp_path / "broken.json"
    not_json.write_text("{nope", encoding="utf-8")
    with pytest.raises(BaselineError, match="not valid JSON"):
        load_baseline(not_json)

    with pytest.raises(BaselineError, match="cannot read baseline"):
        load_baseline(tmp_path / "missing.json")
