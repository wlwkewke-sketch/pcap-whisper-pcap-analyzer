# pcap-whisper

[![CI](https://github.com/kayal-cyber/pcap-whisper-pcap-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/pcap-whisper-pcap-analyzer/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/pcap-whisper-pcap-analyzer?style=social)](https://github.com/kayal-cyber/pcap-whisper-pcap-analyzer)

> One offline pass over a pcap or pcapng capture that produces a
> report-ready evidence pack: endpoint and protocol inventory, cleartext
> protocol flags with credentials redacted, a DNS query inventory with
> labelled leads, TLS metadata, and clockwork-flow leads. No Wireshark
> session, no network access, no switch to reveal secrets.

Captures are sensitive evidence. Treat the input file and any output from
older tools as credential material. This tool exists so the version you
paste into a report is safe by construction.

## Why another tool?

`tshark` is a deep interactive dissector and Zeek or Arkime assume a sensor
deployment. `pcap-whisper` is the opposite shape: a single dependency-free
pass (pure-Python classic pcap and pcapng reader, standard library only)
that answers the report questions directly, aggregates DNS and periodicity
signals per host instead of per packet, and redacts credential-shaped
values in every mode with no `--show-secrets` escape hatch. Each finding
also carries a `tshark` display filter built from its packet numbers,
addresses, and ports only, so an analyst can confirm it in Wireshark
without un-redacting anything, and `--baseline` answers whether a later
capture still has the same finding.

## Features

- Classic pcap and pcapng reading in pure Python: little- and big-endian
  files, microsecond and nanosecond timestamps, pcapng Enhanced and Simple
  Packet Blocks, multiple interfaces, and `if_tsresol` timestamp scales.
  The file is streamed packet by packet; `--max-packets` stops the read
  without parsing the rest. A truncated file header, truncated packet
  data in the file, and bad block lengths are hard parse errors
  (exit 2), not partial reports. Packets captured shorter than their
  wire length (snaplen) are warnings.
- Ethernet (including VLAN/QinQ tags), Linux SLL and SLL2, raw IP, and BSD
  loopback link types; IPv4 and IPv6 (with common extension headers);
  TCP and UDP. IP fragments and undecodable packets are counted as
  warnings and never turned into extra findings.
- Protocol and endpoint inventory, plus per-conversation packet and byte
  counts with TCP flags seen.
- Cleartext flags, one finding per conversation:
  - FTP `PASS` over plaintext: HIGH, password redacted.
  - HTTP `Authorization` and credential headers (such as `X-Api-Key`),
    password- and token-shaped fields (including JSON bodies and
    compound field names), or a password in URL userinfo: HIGH.
  - SMTP `AUTH` before TLS: HIGH, mechanism named, credential not quoted.
  - Telnet logon prompts: HIGH if a password prompt is seen, otherwise
    MEDIUM for the Telnet session itself.
  - Plain FTP, HTTP, and SMTP sessions without credentials: MEDIUM (SMTP
    greeting-only sessions are LOW). Sessions that negotiate FTPS
    (`AUTH TLS`) or SMTP `STARTTLS` and send no credentials or mail in
    plaintext are not flagged.
  FTP and SMTP are also recognised on non-default ports when the 220
  greeting and protocol commands are present.
  Every finding carries what was seen, why it matters, redacted evidence
  with packet numbers, and a fix.
- Reproduction filter: each finding also carries a `tshark filter`
  line (JSON key `tshark_filter`), for example
  `frame.number in {6} && ip.addr == 192.0.2.10 && tcp.port == 21 && ftp`.
  It is built from packet numbers, addresses, and ports only, never
  from payload text, so confirming a finding in Wireshark or tshark
  does not un-redact it. Address and port terms are added only when
  every packet in the finding shares them.
- DNS query inventory (over UDP, and over TCP from the reassembled
  stream, with the two-byte length prefix) with three labelled leads,
  never verdicts:
  - `DNS-SUSPICIOUS-NAME`: labels of 32+ characters, labels of 16+
    characters with entropy at or over 3.7 bits per character, or names
    over 100 characters, aggregated per querying host and parent domain.
  - `DNS-TXT-VOLUME`: at least `--dns-txt-threshold` TXT queries (default
    5) from one host under one parent domain.
  - `DNS-UNIQUE-SUBDOMAINS`: 8+ distinct names under one parent domain
    from one host, at least four of them suspicious by the name rules.
- TLS metadata only: ClientHello SNI values are extracted into the
  timeline. Nothing is decrypted.
- `PERIODIC-FLOW` leads: a directed flow needs at least five packets, a
  median interval of at least 0.5 seconds, interval variation (standard
  deviation over mean) under 0.20, and one dominant frame size in at
  least 80% of packets. Regular timing also matches NTP, monitoring,
  and scheduled jobs, and the report says so.
- Redaction in all output modes: FTP `PASS` lines, SMTP `AUTH` lines,
  `Authorization` and `Proxy-Authorization` headers, `Cookie` and
  `Set-Cookie` headers, bearer tokens, passwords in URL userinfo,
  quoted password fields in JSON bodies, and `password=` / `pwd=` /
  `token=` style fields in queries and bodies, including compound
  names such as `client_secret` and `password_confirmation`.
- Baseline diff (`--baseline OLD.json`): compare a capture against an
  earlier `--json` report from this tool. The report lists findings and
  endpoints that are new, resolved, or unchanged since the baseline.
  Finding identity is per host pair and service port (rule, source IP,
  destination IP and service port; DNS leads key on source host and
  parent domain), so client ephemeral ports, packet numbers, and DNS
  query counts do not create false churn. The exit code still follows
  the current capture. An invalid baseline file is exit 2 with no
  report.
- Human-readable report and `--json`. JSON keys: `tool`, `version`,
  `file`, `protocols`, `endpoints`, `conversations`, `dns` (with
  `queries` and `summary`), `findings` (each with `tshark_filter`),
  `periodicity`, `timeline`, `warnings`, and `baseline_diff` when
  `--baseline` is used.

## Installation

With [pipx](https://pipx.pypa.io/) (recommended for CLI tools):

```bash
pipx install git+https://github.com/kayal-cyber/pcap-whisper-pcap-analyzer
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/pcap-whisper-pcap-analyzer
cd pcap-whisper-pcap-analyzer
pip install .
```

No runtime dependencies beyond the Python 3.11+ standard library.

## Usage

```bash
# Human-readable evidence pack
pcap-whisper capture.pcap

# Machine-readable report (stdout stays pure JSON; notices go to stderr)
pcap-whisper capture.pcapng --json > report.json

# Only look at the first 10,000 packets of a large capture
pcap-whisper big-capture.pcap --max-packets 10000

# Raise the TXT-query lead threshold, or lower it on a quiet segment
pcap-whisper capture.pcap --dns-txt-threshold 10

# Confirm a finding in Wireshark/tshark: copy its "tshark filter" line
# (packet numbers, addresses, ports; no credential text) into the
# display filter box, or pass it to tshark with -Y.

# Did the fix remove the cleartext logins? Diff a later capture
# against the earlier JSON report
pcap-whisper capture.pcapng --json > before.json
pcap-whisper later.pcapng --baseline before.json

pcap-whisper --help
pcap-whisper --version
```

Exit codes:

- `0`: no HIGH or MEDIUM findings. LOW and INFO leads may still be present.
- `1`: at least one HIGH or MEDIUM finding.
- `2`: usage error, unreadable file, or a capture that does not parse.

## Example output

The capture below was built byte by byte by the test factory
(`tests/pcap_factory.py`, function `write_demo_capture`): two DNS queries
(one for a long high-entropy TXT name), one HTTP request and response, an
FTP login, and five same-size UDP packets every ten seconds. All
addresses are documentation ranges and the password is invented.
`PASS [REDACTED]` is the whole of what the tool prints for that line.

```bash
$ pcap-whisper demo.pcap
Verdict: 2 finding(s) need attention (1 HIGH, 1 MEDIUM); 2 lead(s) to check.
pcap-whisper report: demo.pcap
Captures are sensitive: do not commit pcaps or unredacted output to a repository.

FIELD           VALUE
--------------  ------------
Format          pcap 2.4
Linktype        Ethernet (1)
Packets         12
Wire bytes      879
Captured bytes  879
First packet    1700000000.0
Last packet     1700000050.0
Duration (s)    50.0

Protocols (packet counts)
-------------------------
PROTOCOL  PACKETS
--------  -------
DNS       2
HTTP      2
IPv4      12
TCP       5
UDP       7

Endpoints
---------
IP             SENT  RECEIVED  WIRE BYTES  PORTS
-------------  ----  --------  ----------  ---------------------------------
192.0.2.10     9     3         879         49152, 49153, 50000, 53000, 53001
198.51.100.20  3     2         443         21, 80
198.51.100.99  0     5         255         9999
192.0.2.53     0     2         181         53

Findings
--------

[HIGH] FTP-PASSWORD-CLEARTEXT: FTP password sent in cleartext (192.0.2.10:49153 -> 198.51.100.20:21)
  What: A PASS command was sent over an unencrypted FTP session.
  Why: Anyone able to read this traffic segment can recover the password exactly as sent. Captures
       of it should be treated as credential material.
  Evidence:
    - USER analyst
    - PASS [REDACTED]
    - 220 files.example.com ready
  Packets: 6
  tshark filter: frame.number in {6} && ip.addr == 192.0.2.10 && ip.addr == 198.51.100.20 &&
                 tcp.port == 21 && ftp
  Fix: Move file transfer to SFTP or FTPS, disable plain FTP, and rotate the password: traffic in
       this capture was readable.

[MEDIUM] HTTP-CLEARTEXT: Plaintext HTTP traffic (192.0.2.10:49152 -> 198.51.100.20:80)
  What: HTTP requests or responses travelled without TLS.
  Why: Request content, responses, and any session handling on this connection are readable and
       modifiable on path.
  Evidence:
    - GET /index.html HTTP/1.1
    - HTTP/1.1 200 OK
  Packets: 3, 4
  tshark filter: frame.number in {3 4} && ip.addr == 192.0.2.10 && ip.addr == 198.51.100.20 &&
                 tcp.port == 80 && http
  Fix: Move the service to HTTPS, redirect plain HTTP, and enable HSTS once HTTPS is enforced.

[LOW] DNS-SUSPICIOUS-NAME: DNS names from 192.0.2.10 under example.com have long or high-entropy labels (lead)
  What: One or more queried names have over-long or high-entropy labels.
  Why: Long or encoded subdomains are how DNS tunnelling and exfiltration hide in query traffic.
       They are also common in CDNs, anti-virus reputation lookups, and tracking names, so this is a
       lead to check, not a verdict.
  Evidence:
    - a3f9k2m7x8q1w5e9r4t6y0u2i8o3p5abcd.example.com (label 'a3f9k2m7x8q1w5e9r4t6y0u2i8o3p5abcd' is
      34 characters (at least 32), label 'a3f9k2m7x8q1w5e9r4t6y0u2i8o3p5abcd' has high entropy (4.73
      bits/char over 3.7))
  Packets: 2
  tshark filter: frame.number in {2} && ip.addr == 192.0.2.10 && ip.addr == 192.0.2.53 && udp.port
                 == 53 && dns
  Fix: Check the querying host for unknown processes making these queries, and confirm the names
       against the services the host is supposed to use.

[INFO] PERIODIC-FLOW: Regular repeated packets to 198.51.100.99:9999 from 192.0.2.10 (lead)
  What: 5 UDP packets from 192.0.2.10 to 198.51.100.99:9999 repeat at a median interval of 10.0s
        with the same frame size in 100% of cases.
  Why: Clockwork timing to one destination is consistent with beaconing or polling. It is also
       consistent with NTP, monitoring probes, media keepalives, and scheduled jobs, which is why
       this is labelled a lead, not a finding of compromise.
  Evidence:
    - 5 packets, median interval 10.000s, interval variation 0.00
    - dominant frame size 51 bytes (100%)
  Packets: 8, 9, 10, 11, 12
  tshark filter: frame.number in {8 9 10 11 12} && ip.addr == 192.0.2.10 && ip.addr == 198.51.100.99
                 && udp.port == 9999
  Fix: Identify the process on the source host responsible for this destination and confirm it
       matches an expected service or scheduled task.

DNS queries
-----------
Queries: 2  Unique names: 2  TXT: 1
QTYPE  COUNT
-----  -----
A      1
TXT    1

PACKET  FROM        TO          NAME                                            TYPE
------  ----------  ----------  ----------------------------------------------  ----
1       192.0.2.10  192.0.2.53  www.example.com                                 A
2       192.0.2.10  192.0.2.53  a3f9k2m7x8q1w5e9r4t6y0u2i8o3p5abcd.example.com  TXT

Repeated regular flows (leads)
------------------------------
FROM        TO             PORT  PACKETS  MEDIAN INTERVAL (s)  DOMINANT SIZE
----------  -------------  ----  -------  -------------------  -------------
192.0.2.10  198.51.100.99  9999  5        10.0                 51 (100%)
Labelled leads: regular timing and sizes also match monitoring, NTP, and scheduled jobs.
```

## Limitations

- IP and transport checksums are not validated. Captures taken on the
  sending host often carry offload placeholder checksums, so a check
  would mostly flag the capture setup.
- TCP payloads are reassembled per direction in sequence-number order:
  out-of-order segments are sorted, overlapping and retransmitted bytes
  are kept once, and a sequence gap becomes a line break. When a
  retransmission disagrees with the bytes first assembled, the
  conflicting payload is kept as a separate alternative for text
  checks, so a credential in either version is seen. Findings stay at
  one per conversation.
- IP fragments are counted and skipped as transport traffic.
- FTP and SMTP on non-default ports are flagged only when a 220
  greeting and protocol commands are present. The same words inside
  other protocols (for example an HTTP body) are not labelled FTP or
  SMTP.
- pcapng Simple Packet Blocks carry no timestamp; their packets are
  stamped 0.0, so periodicity analysis on SPB-only captures is not
  meaningful.
- DNS is recognised on port 53. DNS-shaped traffic on other ports
  (such as mDNS on 5353) is not inventoried.
- The DNS parent domain is the last two labels. Without a public-suffix
  list, names under domains such as `example.co.uk` group under `co.uk`.
- TLS handling reads the SNI from a ClientHello that starts a TCP
  payload or a reassembled stream. Encrypted ClientHello values, and
  plaintext-then-TLS upgrades where no single segment starts with a
  TLS record, are not identified.
- DNS over TCP is parsed from reassembled streams. A message whose
  segments are missing from the capture is counted as a parse warning.
- Supported link types are Ethernet (1), BSD loopback (0), loopback (108),
  raw IP (12 and 101), Linux SLL (113), and Linux SLL2 (276). Packets on
  other link types are counted as undecodable with a warning.
- The `tshark filter` names a protocol (`ftp`, `http`, and so on) only
  when the finding packets use that service's default port. On a
  non-default port the filter is frame numbers, addresses, and ports
  only, which still pins the exact packets. Filters are built from
  decoded packets in this capture; they do not carry payload text.
- Baseline identity is per host pair and service port. Two separate
  client connections between the same hosts and service count as one
  finding, a rule change (credentials finding downgraded to a plaintext
  session) counts as one resolved plus one new, and findings whose
  titles carry no addresses fall back to exact title matching.

## Development

Tests build every capture byte by byte in `tests/pcap_factory.py`
(Ethernet, IPv4/IPv6, TCP, UDP, and DNS wire formats, classic pcap in
both byte orders, and pcapng blocks). No binary captures are shipped and
no test touches the network. The factory passwords are invented strings
whose absence from output is asserted directly, including in
`tshark_filter` values. Tests also cover the verdict line, tshark
filter shapes (IPv4, IPv6, aggregated DNS), and baseline diffs
(new, resolved, unchanged, and invalid baseline files).

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

## Disclaimer

This tool is provided as is, for authorized security testing and
education only. The author takes no responsibility for misuse or damage
caused by its use. You are responsible for having permission, staying
within your authorized scope, and complying with applicable laws.

## Legal & ethical use

Use this tool only on captures you collected yourself or are explicitly
authorized to analyse, with written permission from the system owner.
Unauthorized interception or testing may be illegal in your jurisdiction
and can cause harm. The authors accept no responsibility for misuse.
Captures and raw tool output from other tools can contain credentials
and personal data: keep them out of version control (this repository
ignores `*.pcap` and `*.pcapng`) and delete them when the engagement
ends.

## License

MIT — see [LICENSE](LICENSE).

---

If pcap-whisper helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/pcap-whisper-pcap-analyzer

Made by [KAYAL](https://github.com/kayal-cyber)
