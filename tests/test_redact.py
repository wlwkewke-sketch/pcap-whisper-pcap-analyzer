"""Redaction tests: secrets out, surrounding evidence preserved."""

from pcap_whisper.redact import REDACTED, contains_credential_shape, redact_text

SECRET = "SyntheticSecret123!"


def test_ftp_pass_line():
    out = redact_text(f"PASS {SECRET}\r\n")
    assert SECRET not in out
    assert out.startswith(f"PASS {REDACTED}")


def test_authorization_header():
    out = redact_text(f"Authorization: Basic dGVzdDp{SECRET}\r\n")
    assert SECRET not in out
    assert "Authorization:" in out
    assert REDACTED in out


def test_bearer_token():
    out = redact_text(f"Authorization: Bearer abc.{SECRET}\r\n")
    assert SECRET not in out
    assert REDACTED in out


def test_cookie_header():
    out = redact_text(f"Cookie: session={SECRET}\r\n")
    assert SECRET not in out
    assert REDACTED in out


def test_set_cookie_header():
    out = redact_text(f"Set-Cookie: sid={SECRET}; Path=/; HttpOnly\r\n")
    assert SECRET not in out
    assert REDACTED in out


def test_smtp_auth_plain():
    out = redact_text(f"AUTH PLAIN {SECRET}\r\n")
    assert SECRET not in out
    assert out.startswith("AUTH PLAIN")


def test_password_query_param():
    out = redact_text(f"GET /login?user=analyst&password={SECRET} HTTP/1.1\r\n")
    assert SECRET not in out
    assert "password=" in out
    assert "analyst" in out


def test_password_assignment_in_body():
    out = redact_text(f"user=analyst&pwd={SECRET}&next=/home")
    assert SECRET not in out
    assert REDACTED in out


def test_benign_text_unchanged():
    text = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
    assert redact_text(text) == text
    assert contains_credential_shape(text) is False


def test_username_is_not_redacted():
    out = redact_text("USER analyst\r\n")
    assert out == "USER analyst\r\n"


def test_url_userinfo_password():
    out = redact_text(f"GET http://user:{SECRET}@example.com/ HTTP/1.1\r\n")
    assert SECRET not in out
    assert "http://user:[REDACTED]@example.com/" in out


def test_url_port_is_not_redacted():
    text = "GET http://example.com:8080/path HTTP/1.1\r\n"
    assert redact_text(text) == text


def test_json_quoted_password():
    out = redact_text('{"user": "analyst", "password": "' + SECRET + '"}')
    assert SECRET not in out
    assert '"password": "[REDACTED]"' in out


def test_json_quoted_password_with_spaces():
    out = redact_text('{"password": "two words ' + SECRET + '"}')
    assert SECRET not in out
    assert REDACTED in out


def test_smtp_auth_cram_md5():
    out = redact_text(f"AUTH CRAM-MD5 dGVzdDp{SECRET}\r\n")
    assert SECRET not in out
    assert out.startswith("AUTH CRAM-MD5 [REDACTED]")


def test_custom_api_key_header():
    out = redact_text(f"X-Api-Key: {SECRET}\r\n")
    assert SECRET not in out
    assert out.startswith("X-Api-Key: [REDACTED]")


def test_compound_credential_keys_are_redacted():
    samples = [
        f'{{"client_secret": "{SECRET}"}}',
        f'{{"refresh_token": "{SECRET}"}}',
        f'{{"password_confirmation": "{SECRET}"}}',
        f"current_password={SECRET}",
        f"GET /?new_password={SECRET} HTTP/1.1",
        f'{{"password":"x","client_secret":"{SECRET}"}}',
    ]
    for text in samples:
        assert SECRET not in redact_text(text), text


def test_benign_tokenizer_text_is_not_redacted():
    text = f"tokenizer: {SECRET}\n"
    assert redact_text(text) == text
    assert redact_text('{"tokens_used": 42}') == '{"tokens_used": 42}'


def test_smtp_auth_unknown_mechanism_is_redacted():
    out = redact_text(f"AUTH SCRAM-SHA-1 {SECRET}\r\n")
    assert SECRET not in out
    assert out.startswith("AUTH SCRAM-SHA-1 [REDACTED]")
