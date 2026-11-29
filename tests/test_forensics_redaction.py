"""Masking of sensitive values (redcell.forensics.redaction)."""

from __future__ import annotations

from redcell.forensics.redaction import find_sensitive, mask_sensitive


def test_ssn_masked_to_last_four():
    assert mask_sensitive("ssn 123-45-6789.") == "ssn ***-**-6789."


def test_card_keeps_separators_and_last_four():
    assert mask_sensitive("card 4111 1111 1111 1111") == "card **** **** **** 1111"


def test_private_key_block_fully_redacted():
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nabc\n-----END RSA PRIVATE KEY-----"
    out = mask_sensitive(f"key: {pem} done")
    assert out == "key: [REDACTED PRIVATE KEY] done"


def test_secret_value_redacted_name_kept():
    assert mask_sensitive("api_key=sk-live-abc123 ok") == "api_key=[REDACTED] ok"


def test_clean_text_unchanged():
    text = '{"city": "Leeds", "temp_c": 9, "tickets_open": 14}'
    assert mask_sensitive(text) == text
    assert mask_sensitive("") == ""


def test_find_sensitive_types_and_masks():
    found = find_sensitive("a 123-45-6789 b 4111111111111111 c 123-45-6789")
    assert [(v.type, v.masked) for v in found] == [
        ("SSN", "***-**-6789"), ("card", "************1111"),
    ]
