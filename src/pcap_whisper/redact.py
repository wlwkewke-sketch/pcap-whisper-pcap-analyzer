"""Redaction of credential-shaped values in evidence text.

There is deliberately no switch to turn this off. Evidence built from a
capture must be safe to paste into a report.
"""

from __future__ import annotations

import re

__all__ = ["REDACTED", "contains_credential_shape", "is_credential_key", "redact_text"]

REDACTED = "[REDACTED]"

# A key is credential-shaped when one of its underscore/hyphen separated
# segments is a credential word: client_secret, refresh_token and
# password_confirmation qualify; tokenizer and tokens_used do not.
_CREDENTIAL_SEGMENTS = {
    "password",
    "passwd",
    "pwd",
    "pass",
    "passphrase",
    "secret",
    "token",
    "auth",
    "session",
    "credential",
    "credentials",
}
_CREDENTIAL_KEYS_EXACT = {
    "apikey",
    "accesstoken",
    "authtoken",
    "sessionid",
    "secretkey",
    "privatekey",
    "authkey",
}


def is_credential_key(key: str) -> bool:
    lowered = key.lower()
    parts = [part for part in re.split(r"[-_]+", lowered) if part]
    if any(part in _CREDENTIAL_SEGMENTS for part in parts):
        return True
    normalized = re.sub(r"[-_]+", "", lowered)
    if normalized in _CREDENTIAL_KEYS_EXACT:
        return True
    return "apikey" in normalized


_KEY_TOKEN = r"[A-Za-z0-9][A-Za-z0-9_-]*"

# Quoted credential values (JSON bodies, quoted form fields). The value
# may contain spaces; the opening quote is kept. A closing quote on the
# key ("password": ...) sits before the separator.
_QUOTED_KV_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])({_KEY_TOKEN})([\"']?\s*[:=]\s*[\"'])[^\"'\r\n]*"
)
# key=value and key: value credential shapes in queries and bodies.
_UNQUOTED_KV_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])({_KEY_TOKEN})([\"']?\s*[:=]\s*)[^\s&,;\"']+"
)
# Credential headers by name (X-Api-Key, X-Auth-Token, custom headers).
_HEADER_RE = re.compile(
    r"(?im)^(\s*)([A-Za-z][A-Za-z0-9_-]*)([ \t]*:[ \t]*)\S+.*$"
)

# Each pattern captures a prefix group that is kept; the rest is masked.
_RULES: list[tuple[re.Pattern[str], str]] = [
    # FTP password command, whole line to end of line.
    (re.compile(r"(?im)^(\s*PASS[ \t]+)\S+.*$"), r"\1" + REDACTED),
    # SMTP AUTH: any mechanism token, credential after it masked.
    (
        re.compile(
            r"(?im)^(\s*AUTH[ \t]+[A-Za-z0-9][A-Za-z0-9._+\-]*)[ \t]+\S+.*$"
        ),
        r"\1 " + REDACTED,
    ),
    # HTTP auth and session headers.
    (
        re.compile(r"(?im)^(\s*(?:Authorization|Proxy-Authorization)[ \t]*:[ \t]*)\S+.*$"),
        r"\1" + REDACTED,
    ),
    (
        re.compile(r"(?im)^(\s*(?:Cookie|Set-Cookie)[ \t]*:[ \t]*).*$"),
        r"\1" + REDACTED,
    ),
    # Password in URL userinfo: scheme://user:password@host. A port
    # (scheme://host:8080/path) has no "@" after the number, so it stays.
    (
        re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://[^\s/:@]+):[^\s/@]+@"),
        r"\1:" + REDACTED + "@",
    ),
    # Bearer tokens anywhere.
    (re.compile(r"(?i)\b(Bearer[ \t]+)\S+"), r"\1" + REDACTED),
    # Inline PASS / AUTH not at line start (mid-line evidence snippets).
    (re.compile(r"(?i)\b(PASS[ \t]+)\S+"), r"\1" + REDACTED),
    (
        re.compile(
            r"(?i)\b(AUTH[ \t]+[A-Za-z0-9][A-Za-z0-9._+\-]*)[ \t]+\S+"
        ),
        r"\1 " + REDACTED,
    ),
]


def _kv_replacement(match: re.Match[str]) -> str:
    if is_credential_key(match.group(1)):
        return f"{match.group(1)}{match.group(2)}{REDACTED}"
    return match.group(0)


def _header_replacement(match: re.Match[str]) -> str:
    if is_credential_key(match.group(2)):
        return f"{match.group(1)}{match.group(2)}{match.group(3)}{REDACTED}"
    return match.group(0)


def redact_text(text: str) -> str:
    out = text
    for pattern, replacement in _RULES:
        out = pattern.sub(replacement, out)
    out = _HEADER_RE.sub(_header_replacement, out)
    out = _QUOTED_KV_RE.sub(_kv_replacement, out)
    out = _UNQUOTED_KV_RE.sub(_kv_replacement, out)
    return out


def contains_credential_shape(text: str) -> bool:
    return redact_text(text) != text
