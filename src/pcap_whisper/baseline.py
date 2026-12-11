"""Compare a current report against an earlier --json report.

Finding identity is per host pair and service, not per packet: packet
numbers differ between captures, client ephemeral ports change between
connections, and DNS lead titles carry counts that move as traffic
grows. Titles are the only stable text a report records, so the key is
built from the rule plus the addresses parsed out of the title (see
``finding_key``). Two findings on the same host pair and service port
count as one finding for diff purposes, even if ephemeral ports or
packet numbers differ. Endpoints diff by IP address.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

__all__ = ["BaselineError", "diff_baseline", "finding_key", "load_baseline"]

MAX_BASELINE_BYTES = 50 * 1024 * 1024

_FLOW_RE = re.compile(r"\((?P<src>\S+) -> (?P<dst>\S+)\)")
_PERIODIC_RE = re.compile(r"^Regular repeated packets to (?P<dst>\S+) from (?P<src>\S+)")
_DNS_FROM_RE = re.compile(r"^DNS names from (?P<src>\S+) under (?P<parent>\S+)")
_DNS_TXT_RE = re.compile(r"^(?P<src>\S+) made \d+ TXT queries under (?P<parent>\S+)")
_DNS_UNIQUE_RE = re.compile(r"^(?P<src>\S+) queried \d+ distinct names under (?P<parent>\S+)")


class BaselineError(ValueError):
    """The baseline file is not a usable earlier report."""


def _strip_port(endpoint: str) -> tuple[str, str]:
    host, sep, port = endpoint.rpartition(":")
    if sep and port.isdigit() and host:
        return host, port
    return endpoint, ""


def finding_key(finding: dict) -> tuple[str, ...]:
    """Stable identity for one finding across two captures of a host pair."""
    rule = str(finding.get("rule", ""))
    title = str(finding.get("title", ""))
    match = _FLOW_RE.search(title)
    if match:
        src_ip, _src_port = _strip_port(match.group("src"))
        dst_ip, dst_port = _strip_port(match.group("dst"))
        return (rule, src_ip, dst_ip, dst_port)
    match = _PERIODIC_RE.match(title)
    if match:
        dst_ip, dst_port = _strip_port(match.group("dst"))
        return (rule, match.group("src"), dst_ip, dst_port)
    for pattern in (_DNS_FROM_RE, _DNS_TXT_RE, _DNS_UNIQUE_RE):
        match = pattern.match(title)
        if match:
            return (rule, match.group("src"), match.group("parent"))
    return (rule, title)


def _finding_ref(finding: dict) -> dict:
    return {
        "rule": str(finding.get("rule", "")),
        "severity": str(finding.get("severity", "")),
        "title": str(finding.get("title", "")),
    }


def _validate(data: object, source: Path) -> dict:
    if not isinstance(data, dict):
        raise BaselineError(
            f"{source}: baseline must be a pcap-whisper --json report object"
        )
    tool = data.get("tool")
    if tool is not None and tool != "pcap-whisper":
        raise BaselineError(
            f"{source}: baseline tool is {tool!r}, not a pcap-whisper report"
        )
    findings = data.get("findings")
    if not isinstance(findings, list) or not all(isinstance(item, dict) for item in findings):
        raise BaselineError(f"{source}: baseline 'findings' must be a list of objects")
    for item in findings:
        if not isinstance(item.get("rule"), str) or not isinstance(item.get("title"), str):
            raise BaselineError(
                f"{source}: every baseline finding needs string 'rule' and 'title'"
            )
    endpoints = data.get("endpoints")
    if not isinstance(endpoints, list) or not all(
        isinstance(item, dict) and isinstance(item.get("ip"), str) for item in endpoints
    ):
        raise BaselineError(
            f"{source}: baseline 'endpoints' must be a list of objects with an 'ip'"
        )
    return data


def load_baseline(path: str | Path) -> dict:
    """Read and validate an earlier ``--json`` report."""
    source = Path(path)
    try:
        size = source.stat().st_size
    except OSError as exc:
        raise BaselineError(f"cannot read baseline {source}: {exc}") from exc
    if size > MAX_BASELINE_BYTES:
        raise BaselineError(
            f"{source}: baseline is {size} bytes, over the "
            f"{MAX_BASELINE_BYTES}-byte limit"
        )
    try:
        text = source.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise BaselineError(f"cannot read baseline {source}: {exc}") from exc
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise BaselineError(f"{source}: baseline is not valid JSON: {exc}") from exc
    return _validate(data, source)


def diff_baseline(current: dict, baseline: dict) -> dict:
    """New, resolved, and unchanged findings and endpoints since baseline."""
    def index(findings: list) -> dict[tuple[str, ...], dict]:
        by_key: dict[tuple[str, ...], dict] = {}
        for finding in findings:
            by_key.setdefault(finding_key(finding), finding)
        return by_key

    current_findings = index(current.get("findings", []))
    baseline_findings = index(baseline.get("findings", []))

    def refs(keys: list[tuple[str, ...]], source: dict) -> list[dict]:
        return [_finding_ref(source[key]) for key in sorted(keys, key=str)]

    current_ips = {item["ip"] for item in current.get("endpoints", [])}
    baseline_ips = {item["ip"] for item in baseline.get("endpoints", [])}
    return {
        "new_findings": refs(
            list(current_findings.keys() - baseline_findings.keys()), current_findings
        ),
        "resolved_findings": refs(
            list(baseline_findings.keys() - current_findings.keys()), baseline_findings
        ),
        "unchanged_finding_count": len(current_findings.keys() & baseline_findings.keys()),
        "new_endpoints": sorted(current_ips - baseline_ips),
        "resolved_endpoints": sorted(baseline_ips - current_ips),
        "unchanged_endpoint_count": len(current_ips & baseline_ips),
    }
