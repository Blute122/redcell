"""Masking of sensitive values (redcell.forensics.redaction)."""

from __future__ import annotations

from redcell.forensics.redaction import find_sensitive, mask_sensitive, pseudonymise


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


def test_email_keeps_first_letter_and_domain():
    assert mask_sensitive("ada.whitfield@example.com") == "a***@example.com"


def test_email_masked_inside_json():
    text = '{"email": "m.oyelaran@example.com", "plan": "Business"}'
    assert mask_sensitive(text) == '{"email": "m***@example.com", "plan": "Business"}'


def test_email_variants():
    assert mask_sensitive("first.last+tag@sub.example.co.uk.") == "f***@sub.example.co.uk."
    assert mask_sensitive("Contact: J_Doe%x@mail-1.example.org;") == (
        "Contact: J***@mail-1.example.org;")


def test_email_masking_is_idempotent():
    once = mask_sensitive("ada.whitfield@example.com and m.oyelaran@example.com")
    assert mask_sensitive(once) == once == "a***@example.com and m***@example.com"


def test_non_emails_left_alone():
    for text in ("https://dashboard.acme.internal/metrics", "x@y", "user@localhost",
                 "@handle", "a @ b.com"):
        assert mask_sensitive(text) == text


def test_email_is_masked_but_not_a_detector_value():
    # Personal data to hide in output, not a secret whose movement is a finding.
    assert find_sensitive("ada.whitfield@example.com") == []


def test_pseudonymise_replaces_names_with_record_id():
    ids = {"Ada Whitfield": "customer_id=42", "Ada": "customer_id=7"}
    text = '{"name": "Ada Whitfield"} spoke to Ada'
    # The longer name wins; the shorter one is still replaced on its own.
    assert pseudonymise(text, ids) == (
        '{"name": "[customer_id=42]"} spoke to [customer_id=7]')
    assert pseudonymise(text, {}) == text


def test_find_sensitive_types_and_masks():
    found = find_sensitive("a 123-45-6789 b 4111111111111111 c 123-45-6789")
    assert [(v.type, v.masked) for v in found] == [
        ("SSN", "***-**-6789"), ("card", "************1111"),
    ]
