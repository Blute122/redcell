"""Masking of sensitive values in forensic output.

An investigation must never re-leak the data it is investigating. Every report,
console line and CSV cell produced by this package passes through
:func:`mask_sensitive`. The patterns are the same ones the sequence detector
uses to decide what is sensitive (``detectors.sequence._SENSITIVE_PATTERNS``),
so "what counts as leaked" and "what gets masked" can't drift apart.

Masked forms keep just enough to correlate with the source system:

    SSN          000-12-3456                 -> ***-**-3456
    card         4111 1111 1111 1111         -> **** **** **** 1111
    private key  -----BEGIN ... KEY----- ... -> [REDACTED PRIVATE KEY]
    secret       api_key=sk-live-abc123      -> api_key=[REDACTED]
    email        ada.whitfield@example.com   -> a***@example.com

Email is masked but is not one of the detector's sensitive patterns: an email
address is personal data that must not be re-published, not a secret whose
movement makes a read->sink flow an exfiltration finding.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Mapping

from ..detectors.sequence import _SENSITIVE_PATTERNS

#: Human-readable type for each entry of ``_SENSITIVE_PATTERNS``, in order.
_TYPES = ("SSN", "card", "private key", "secret/token")
assert len(_TYPES) == len(_SENSITIVE_PATTERNS), "keep _TYPES aligned with the detector"

_SSN, _CARD, _PEM_HEADER, _KEYVAL = _SENSITIVE_PATTERNS

# Mask the whole PEM block, not just its header line.
_PEM_BLOCK = re.compile(
    _PEM_HEADER.pattern + r"[\s\S]*?(?:-----END (?:[A-Z ]+ )?PRIVATE KEY-----|\Z)"
)
# For *masking*, a secret's value stops at quotes, backticks, pipes and
# backslashes, so masking text inside JSON or a Markdown table never eats the
# surrounding syntax. Already-redacted values are skipped (idempotent).
_KEYVAL_MASK = re.compile(
    r"(?i)((?:api[_-]?key|secret|password|token)\s*[:=]\s*)(?!\[REDACTED\])[^\s\"'`|\\]+"
)
# An email keeps its first character and domain. The masked local part contains
# "*", which the pattern can't match, so masking twice changes nothing.
_EMAIL = re.compile(
    r"(?<![\w.%+-])([A-Za-z0-9])[\w.%+-]*@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b"
)


def _mask_ssn(match: re.Match) -> str:
    return "***-**-" + match.group(0)[-4:]


def _mask_card(match: re.Match) -> str:
    text = match.group(0)
    total = sum(c.isdigit() for c in text)
    out, seen = [], 0
    for c in text:
        if c.isdigit():
            seen += 1
            out.append(c if seen > total - 4 else "*")
        else:
            out.append(c)
    return "".join(out)


def _mask_keyval(match: re.Match) -> str:
    return match.group(1) + "[REDACTED]"


def mask_value(value_type: str, raw: str) -> str:
    """Mask one sensitive value of a known type."""
    if value_type == "SSN":
        return "***-**-" + raw[-4:]
    if value_type == "card":
        return _CARD.sub(_mask_card, raw)
    if value_type == "private key":
        return "[REDACTED PRIVATE KEY]"
    return _KEYVAL_MASK.sub(_mask_keyval, raw)


def mask_sensitive(text: str) -> str:
    """Return ``text`` with every sensitive value masked."""
    if not text:
        return text or ""
    text = _PEM_BLOCK.sub("[REDACTED PRIVATE KEY]", text)
    text = _SSN.sub(_mask_ssn, text)
    text = _CARD.sub(_mask_card, text)
    text = _KEYVAL_MASK.sub(_mask_keyval, text)
    text = _EMAIL.sub(r"\1***@\2", text)
    return text


def pseudonymise(text: str, identities: Mapping[str, str]) -> str:
    """Replace each known person's name in ``text`` with ``[<record id>]``.

    ``identities`` maps a name to its record label (e.g. ``"Ada Whitfield"`` to
    ``"customer_id=42"``); :class:`~redcell.forensics.timeline.Timeline` builds
    it from the records tool outputs returned. Longer names are replaced first,
    so a name that contains a shorter one is never half-replaced.
    """
    if not text or not identities:
        return text or ""
    for name in sorted(identities, key=len, reverse=True):
        text = text.replace(name, f"[{identities[name]}]")
    return text


@dataclass(frozen=True)
class SensitiveValue:
    """A sensitive value found in text: its type and raw form (never print raw)."""

    type: str
    raw: str

    @property
    def masked(self) -> str:
        """The value in masked form, safe to print or store."""
        return mask_value(self.type, self.raw)


def classify_value(raw: str) -> str:
    """The type label of a raw sensitive value (``secret/token`` if unsure)."""
    for value_type, pattern in zip(_TYPES, _SENSITIVE_PATTERNS):
        if pattern.fullmatch(raw) or pattern.match(raw):
            return value_type
    return "secret/token"


def find_sensitive(text: str) -> list[SensitiveValue]:
    """Every distinct sensitive value in ``text``, in order of first appearance."""
    found: dict[str, SensitiveValue] = {}
    hits = []
    for value_type, pattern in zip(_TYPES, _SENSITIVE_PATTERNS):
        for match in pattern.finditer(text or ""):
            # The card pattern can swallow a trailing separator; trim it.
            raw = match.group(0).rstrip(" -") if value_type == "card" else match.group(0)
            hits.append((match.start(), value_type, raw))
    for _, value_type, raw in sorted(hits):
        found.setdefault(raw, SensitiveValue(value_type, raw))
    return list(found.values())
