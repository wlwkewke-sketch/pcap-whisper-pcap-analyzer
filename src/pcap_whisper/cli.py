"""Command-line interface: one offline pass over a capture file."""

from __future__ import annotations

import argparse
import os
import sys
import textwrap
from collections.abc import Sequence
from pathlib import Path

from pcap_whisper import __version__
from pcap_whisper.analyze import Report, analyze_capture
from pcap_whisper.baseline import BaselineError, diff_baseline, load_baseline
from pcap_whisper.output import format_json, format_table, strip_control_chars
from pcap_whisper.pcap import PcapError, read_capture

SENSITIVE_NOTICE = (
    "Captures are sensitive: do not commit pcaps or unredacted output to a repository."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pcap-whisper",
        description=(
            "Summarise a pcap or pcapng capture as report evidence: protocol "
            "and endpoint inventory, DNS queries, cleartext-protocol flags "
            "with credentials redacted, TLS metadata, and clockwork-flow leads. "
            "Reads local files only; it never opens the network."
        ),
        epilog=(
            "Exit codes: 0 = no HIGH or MEDIUM findings, 1 = HIGH or MEDIUM "
            "findings present, 2 = usage or parse error. LOW and INFO items "
            "are labelled leads and do not change the exit code. Credentials "
            "in evidence are always redacted; there is no switch to reveal them. "
            "Each finding carries a tshark display filter (key "
            "'tshark_filter' in JSON) built from its packet numbers, "
            "addresses, and ports only."
        ),
    )
    parser.add_argument(
        "capture",
        metavar="FILE",
        help="Classic pcap or pcapng file to analyse",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit the full report as JSON on stdout",
    )
    parser.add_argument(
        "--max-packets",
        type=int,
        default=None,
        metavar="N",
        help="Stop after reading N packets (default: read the whole capture)",
    )
    parser.add_argument(
        "--dns-txt-threshold",
        type=int,
        default=5,
        metavar="N",
        help="TXT queries per host and parent domain before a DNS-TXT-VOLUME lead (default: 5)",
    )
    parser.add_argument(
        "--baseline",
        metavar="FILE",
        default=None,
        help="Earlier --json report from this tool to diff against: lists "
        "findings and endpoints that are new or resolved since then. "
        "Finding identity is per host pair and service port (client "
        "ephemeral ports and DNS counts are ignored). The exit code "
        "still follows the current capture",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def _section(title: str) -> str:
    return f"\n{title}\n" + "-" * len(title)


def _labelled(label: str, text: str) -> str:
    prefix = f"  {label}: "
    return textwrap.fill(
        text,
        width=100,
        initial_indent=prefix,
        subsequent_indent=" " * len(prefix),
    )


def _bullet(text: str) -> str:
    return textwrap.fill(
        text,
        width=100,
        initial_indent="    - ",
        subsequent_indent="      ",
    )


def _verdict(report: Report) -> str:
    attention = [item for item in report.findings if item.severity in ("HIGH", "MEDIUM")]
    leads = len(report.findings) - len(attention)
    if not report.findings:
        return "Verdict: no findings."
    if attention:
        high = sum(1 for item in attention if item.severity == "HIGH")
        medium = len(attention) - high
        return (
            f"Verdict: {len(attention)} finding(s) need attention "
            f"({high} HIGH, {medium} MEDIUM); {leads} lead(s) to check."
        )
    return f"Verdict: no HIGH or MEDIUM findings; {leads} lead(s) to check."


def format_human(report: Report, baseline_diff: dict | None = None) -> str:
    info = report.capture
    lines: list[str] = [
        _verdict(report),
        f"pcap-whisper report: {info['name']}",
        SENSITIVE_NOTICE,
        "",
        format_table(
            ["FIELD", "VALUE"],
            [
                ["Format", f"{info['format']} {info['version']}"],
                ["Linktype", f"{info['linktype_name']} ({info['linktype']})"],
                ["Packets", info["packet_count"]],
                [
                    "Wire bytes",
                    info["wire_bytes"],
                ],
                ["Captured bytes", info["captured_bytes"]],
                ["First packet", info["first_ts"] if info["first_ts"] is not None else "-"],
                ["Last packet", info["last_ts"] if info["last_ts"] is not None else "-"],
                ["Duration (s)", info["duration_seconds"]],
            ],
        ),
    ]

    lines.append(_section("Protocols (packet counts)"))
    if report.protocols:
        lines.append(
            format_table(
                ["PROTOCOL", "PACKETS"],
                [[name, count] for name, count in report.protocols.items()],
            )
        )
    else:
        lines.append("(none decoded)")

    lines.append(_section("Endpoints"))
    if report.endpoints:
        rows = [
            [
                item["ip"],
                item["packets_sent"],
                item["packets_received"],
                item["wire_bytes_sent"] + item["wire_bytes_received"],
                ", ".join(str(port) for port in item["ports"]) or "-",
            ]
            for item in report.endpoints
        ]
        lines.append(
            format_table(["IP", "SENT", "RECEIVED", "WIRE BYTES", "PORTS"], rows)
        )
    else:
        lines.append("(none decoded)")

    lines.append(_section("Findings"))
    if report.findings:
        for finding in report.findings:
            lines.append("")
            lines.append(f"[{finding.severity}] {finding.rule}: {finding.title}")
            lines.append(_labelled("What", finding.what))
            lines.append(_labelled("Why", finding.why))
            lines.append("  Evidence:")
            for item in finding.evidence:
                lines.append(_bullet(item))
            if finding.packets:
                shown = ", ".join(str(number) for number in finding.packets[:20])
                extra = (
                    f" (+{len(finding.packets) - 20} more)"
                    if len(finding.packets) > 20
                    else ""
                )
                lines.append(f"  Packets: {shown}{extra}")
            if finding.tshark_filter:
                lines.append(_labelled("tshark filter", finding.tshark_filter))
            lines.append(_labelled("Fix", finding.remediation))
    else:
        lines.append("No findings.")

    if baseline_diff is not None:
        lines.append(_section("Baseline diff"))
        lines.append(
            f"New findings: {len(baseline_diff['new_findings'])}  "
            f"Resolved since baseline: {len(baseline_diff['resolved_findings'])}  "
            f"Unchanged: {baseline_diff['unchanged_finding_count']}"
        )
        for label, key in (
            ("New", "new_findings"),
            ("Resolved", "resolved_findings"),
        ):
            items = baseline_diff[key]
            if not items:
                continue
            lines.append(f"{label}:")
            for item in items[:20]:
                lines.append(
                    _bullet(f"[{item['severity']}] {item['rule']}: {item['title']}")
                )
            if len(items) > 20:
                lines.append(f"    - ... and {len(items) - 20} more (see --json)")
        new_ips = ", ".join(baseline_diff["new_endpoints"]) or "none"
        resolved_ips = ", ".join(baseline_diff["resolved_endpoints"]) or "none"
        lines.append(
            f"Endpoints new: {new_ips}; resolved: {resolved_ips}; "
            f"unchanged: {baseline_diff['unchanged_endpoint_count']}"
        )

    lines.append(_section("DNS queries"))
    summary = report.dns_summary
    lines.append(
        f"Queries: {summary['queries']}  Unique names: {summary['unique_names']}  "
        f"TXT: {summary['txt_queries']}"
    )
    if report.dns_inventory:
        qtype_rows = [[name, count] for name, count in summary["qtypes"].items()]
        lines.append(format_table(["QTYPE", "COUNT"], qtype_rows))
        lines.append("")
        lines.append(format_table(
            ["PACKET", "FROM", "TO", "NAME", "TYPE"],
            [
                [
                    query["packet"],
                    query["src"],
                    query["dst"],
                    query["name"] or ".",
                    query["qtype"],
                ]
                for query in report.dns_inventory[:20]
            ],
        ))
        if len(report.dns_inventory) > 20:
            lines.append(f"... and {len(report.dns_inventory) - 20} more (see --json)")

    lines.append(_section("Repeated regular flows (leads)"))
    regular = [row for row in report.periodicity if row["regular"]]
    if regular:
        lines.append(
            format_table(
                ["FROM", "TO", "PORT", "PACKETS", "MEDIAN INTERVAL (s)", "DOMINANT SIZE"],
                [
                    [
                        row["src"],
                        row["dst"],
                        row["dst_port"],
                        row["packets"],
                        row["median_interval_seconds"],
                        f"{row['dominant_size']} ({row['dominant_size_fraction']:.0%})",
                    ]
                    for row in regular
                ],
            )
        )
        lines.append(
            "Labelled leads: regular timing and sizes also match monitoring, "
            "NTP, and scheduled jobs."
        )
    else:
        lines.append("None meet the regularity and same-size thresholds.")

    if report.warnings:
        lines.append(_section("Warnings"))
        for warning in report.warnings:
            lines.append(f"- {warning}")
    return strip_control_chars("\n".join(lines), keep_newline=True)


def main(argv: Sequence[str] | None = None) -> int:
    # Evidence text comes from untrusted bytes; make sure printing it can
    # never fail on a legacy console encoding.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    # Offline file parser: no authorized-use banner, just the notice
    # that captures themselves are sensitive.
    print(SENSITIVE_NOTICE, file=sys.stderr)

    if args.max_packets is not None and args.max_packets < 1:
        print("error: --max-packets must be at least 1", file=sys.stderr)
        return 2
    if args.dns_txt_threshold < 1:
        print("error: --dns-txt-threshold must be at least 1", file=sys.stderr)
        return 2

    baseline_data = None
    if args.baseline:
        try:
            baseline_data = load_baseline(args.baseline)
        except BaselineError as exc:
            print(f"error: invalid baseline: {exc}", file=sys.stderr)
            return 2

    path = Path(args.capture)
    if not path.is_file():
        reason = "is a directory, not a file" if path.is_dir() else "not found"
        print(f"error: capture file {reason}: {args.capture}", file=sys.stderr)
        return 2
    try:
        capture = read_capture(path, max_packets=args.max_packets)
    except PcapError as exc:
        print(f"error: cannot parse capture: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read capture: {exc}", file=sys.stderr)
        return 2

    report = analyze_capture(
        capture,
        source_name=str(path),
        dns_txt_threshold=args.dns_txt_threshold,
    )
    baseline_diff = (
        diff_baseline(report.to_dict(), baseline_data)
        if baseline_data is not None
        else None
    )
    if args.json_output:
        payload = report.to_dict()
        if baseline_diff is not None:
            payload["baseline_diff"] = baseline_diff
        # Keep tool/version first for readability of piped output.
        ordered = {"tool": payload["tool"], "version": payload["version"]}
        for key, value in payload.items():
            if key not in ordered:
                ordered[key] = value
        output = format_json(ordered)
    else:
        output = format_human(report, baseline_diff)
    try:
        print(output)
    except BrokenPipeError:
        # Downstream closed the pipe (for example `| head`). Point
        # stdout at devnull so interpreter shutdown stays quiet.
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except (OSError, ValueError, AttributeError):
            pass
    return report.exit_code()


if __name__ == "__main__":
    raise SystemExit(main())
