"""Output rendering: plain-text tables and JSON, standard library only."""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Sequence
from typing import TextIO

__all__ = [
    "format_json",
    "format_table",
    "print_json",
    "print_table",
    "strip_control_chars",
]

# Payload bytes are untrusted: a name or evidence line carrying ESC or
# other C0/C1 controls must not reach a terminal (or a parsed JSON
# value a consumer prints) able to inject escapes or fake lines.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_CONTROL_KEEP_NEWLINE_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\ud800-\udfff]")


def strip_control_chars(text: str, *, keep_newline: bool = False) -> str:
    """Replace C0/C1 control characters (and surrogates) with spaces."""
    pattern = _CONTROL_KEEP_NEWLINE_RE if keep_newline else _CONTROL_RE
    return pattern.sub(" ", text)


def _cell(value: object) -> str:
    if value is None:
        return ""
    return strip_control_chars(str(value))


def format_table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    """Render headers + rows as an aligned plain-text table (no borders)."""
    header_cells = [_cell(header) for header in headers]
    body = [[_cell(value) for value in row] for row in rows]
    widths = [len(header) for header in header_cells]
    for row in body:
        for index, value in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], len(value))

    def render(cells: Sequence[str]) -> str:
        padded = [
            cells[index].ljust(widths[index]) if index < len(widths) else cells[index]
            for index in range(max(len(widths), len(cells)))
        ]
        return "  ".join(padded).rstrip()

    lines = [render(header_cells), "  ".join("-" * width for width in widths)]
    lines.extend(render(row) for row in body)
    return "\n".join(lines)


def _clean_payload(payload: object) -> object:
    if isinstance(payload, str):
        return strip_control_chars(payload)
    if isinstance(payload, dict):
        return {
            strip_control_chars(str(key)): _clean_payload(value)
            for key, value in payload.items()
        }
    if isinstance(payload, (list, tuple)):
        return [_clean_payload(item) for item in payload]
    return payload


def format_json(payload: object) -> str:
    """Render a payload as indented JSON text (ASCII-safe escapes)."""
    return json.dumps(_clean_payload(payload), indent=2, ensure_ascii=True, default=str)


def print_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[object]],
    file: TextIO | None = None,
) -> None:
    print(format_table(headers, rows), file=file or sys.stdout)


def print_json(payload: object, file: TextIO | None = None) -> None:
    print(format_json(payload), file=file or sys.stdout)
