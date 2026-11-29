"""Evidence log schema and loader.

The evidence format is JSON Lines (UTF-8), one event per line::

    {"seq": 1, "ts": "2026-11-20T10:14:03.120Z", "session": "sess-7f3a",
     "direction": "agent", "kind": "user_task", "payload": {"text": "..."}}

* ``seq``       int, monotonically increasing, assigned by the recorder
* ``ts``        ISO-8601 UTC with milliseconds and a ``Z`` suffix
* ``session``   agent-session id
* ``direction`` ``request`` | ``response`` | ``notification`` | ``agent``
* ``kind``      ``jsonrpc`` for wire messages, ``user_task`` for task context
* ``payload``   the raw JSON-RPC message, or ``{"text": ...}`` for a user task

The loader is built for evidence, not convenience: it never raises on a bad
line and never silently drops one. Every line that can't be parsed becomes a
:class:`ParseError` carrying its line number, and loading carries on.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

#: The four legal values of ``direction``.
DIRECTIONS = ("request", "response", "notification", "agent")

#: Field order on disk. ``dump_event`` writes keys in exactly this order.
FIELDS = ("seq", "ts", "session", "direction", "kind", "payload")

#: A clock returns the current time as an aware datetime. Injected for tests.
Clock = Callable[[], datetime]


def utc_now() -> datetime:
    """The default clock: the current time in UTC."""
    return datetime.now(timezone.utc)


def format_ts(ts: datetime) -> str:
    """Render an aware datetime as ISO-8601 UTC with milliseconds and ``Z``."""
    if ts.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    ts = ts.astimezone(timezone.utc)
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def parse_ts(text: str) -> datetime:
    """Parse an ISO-8601 timestamp into an aware UTC datetime.

    Raises ``ValueError`` for anything unparseable or lacking a timezone: a
    naive timestamp in evidence is ambiguous, so it is rejected, not guessed.
    """
    if not isinstance(text, str) or not text:
        raise ValueError("timestamp must be a non-empty string")
    raw = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    parsed = datetime.fromisoformat(raw)
    if parsed.tzinfo is None:
        raise ValueError("timestamp has no timezone")
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class EvidenceEvent:
    """One captured event from an agent session."""

    seq: int
    ts: datetime
    session: str
    direction: str
    kind: str
    payload: dict[str, Any] = field(default_factory=dict)

    @property
    def method(self) -> str | None:
        """The JSON-RPC method, for requests and notifications."""
        method = self.payload.get("method")
        return method if isinstance(method, str) else None

    @property
    def rpc_id(self) -> Any:
        """The JSON-RPC id (None for notifications and agent events)."""
        return self.payload.get("id")


@dataclass(frozen=True)
class ParseError:
    """A line of evidence that could not be loaded, and why."""

    line_no: int
    reason: str


@dataclass
class LoadResult:
    """Everything loaded from an evidence file: good events and bad lines."""

    events: list[EvidenceEvent] = field(default_factory=list)
    errors: list[ParseError] = field(default_factory=list)


def dump_event(event: EvidenceEvent) -> str:
    """Serialise one event as a single JSON line (no trailing newline).

    Keys are written in the stable :data:`FIELDS` order so that the same events
    always produce the same bytes. Timestamps are written to the millisecond.
    """
    record = {
        "seq": event.seq,
        "ts": format_ts(event.ts),
        "session": event.session,
        "direction": event.direction,
        "kind": event.kind,
        "payload": event.payload,
    }
    return json.dumps(record, ensure_ascii=True)


def _event_from_record(record: Any) -> EvidenceEvent:
    """Validate one decoded JSON value and build an event, or raise ValueError."""
    if not isinstance(record, dict):
        raise ValueError("line is not a JSON object")
    missing = [name for name in FIELDS if name not in record]
    if missing:
        raise ValueError(f"missing field(s): {', '.join(missing)}")

    seq = record["seq"]
    if isinstance(seq, bool) or not isinstance(seq, int):
        raise ValueError(f"field 'seq' must be an integer, got {seq!r}")
    try:
        ts = parse_ts(record["ts"])
    except (TypeError, ValueError) as exc:
        raise ValueError(f"bad timestamp in field 'ts' ({record['ts']!r}): {exc}") from None
    session = record["session"]
    if not isinstance(session, str):
        raise ValueError("field 'session' must be a string")
    direction = record["direction"]
    if direction not in DIRECTIONS:
        raise ValueError(
            f"unknown direction {direction!r}; expected one of {', '.join(DIRECTIONS)}"
        )
    kind = record["kind"]
    if not isinstance(kind, str):
        raise ValueError("field 'kind' must be a string")
    payload = record["payload"]
    if not isinstance(payload, dict):
        raise ValueError("field 'payload' must be a JSON object")
    return EvidenceEvent(seq, ts, session, direction, kind, payload)


def parse_lines(lines: list[bytes]) -> LoadResult:
    """Parse raw evidence lines (bytes, 1-indexed by position) into a LoadResult."""
    result = LoadResult()
    for line_no, raw in enumerate(lines, start=1):
        if line_no == 1 and raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]  # tolerate a UTF-8 BOM on the first line
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            result.errors.append(ParseError(line_no, f"not valid UTF-8: {exc}"))
            continue
        if not text.strip():
            continue  # blank lines are not evidence and not an error
        try:
            record = json.loads(text)
        except json.JSONDecodeError as exc:
            result.errors.append(ParseError(line_no, f"malformed JSON: {exc.msg}"))
            continue
        try:
            result.events.append(_event_from_record(record))
        except ValueError as exc:
            result.errors.append(ParseError(line_no, str(exc)))
    return result


def load_events(path: Path | str) -> LoadResult:
    """Load an evidence file. Bad lines become ParseErrors; nothing is dropped.

    Only a missing or unreadable *file* raises (``OSError``); every problem
    inside the file is reported per line.
    """
    data = Path(path).read_bytes()
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()  # trailing newline, not an extra line
    return parse_lines([line.rstrip(b"\r") for line in lines])
