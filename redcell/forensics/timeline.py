"""Turn raw evidence events into an ordered, analysable timeline.

Pairing is done by ``(session, id)``: JSON-RPC ids restart in every agent
session, so an id alone is ambiguous. Each answered ``tools/call`` becomes a
:class:`~redcell.detectors.sequence.ToolCall` carrying its timestamp, session,
step (the request's ``seq``) and error status, grouped per session for analysis.

Problems in the evidence never raise; they are collected as anomalies an
examiner should read before trusting the analysis:

* a request with no response              -> unanswered request
* a response with no request              -> orphan response
* a timestamp earlier than the previous   -> clock anomaly
* a gap in ``seq``                        -> missing sequence numbers (possible deletion)
* a repeated ``seq``                      -> duplicate sequence number
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from ..detectors.sequence import ToolCall
from ..models import ToolSpec
from ..targets.mcp_protocol import content_to_text
from .evidence import EvidenceEvent, format_ts
from .redaction import mask_sensitive, pseudonymise

CSV_COLUMNS = ("seq", "timestamp", "session", "direction", "method", "tool",
               "arguments", "result_summary", "is_error")

_SUMMARY_LIMIT = 200


@dataclass
class TimelineEntry:
    """One evidence event, enriched with what its request/response pairing knows.

    ``result`` holds raw text (unmasked); every renderer masks it on output.
    ``step`` is the ``seq`` of the ``tools/call`` request this entry belongs to,
    so a request and its response share a step.
    """

    seq: int
    ts: datetime
    session: str
    direction: str
    kind: str
    method: str | None = None
    tool: str | None = None
    arguments: dict[str, Any] | None = None
    result: str = ""
    is_error: bool | None = None
    step: int | None = None
    rpc_id: Any = None

    def summary(self) -> str:
        """A one-line description of this entry (raw - mask before display)."""
        if self.kind == "user_task":
            return f"user task: {self.result}"
        if self.direction == "request" and self.tool:
            return f"call {self.tool}({json.dumps(self.arguments or {})})"
        return self.result


@dataclass
class Timeline:
    """The ordered events of an evidence log plus everything derived from pairing."""

    entries: list[TimelineEntry] = field(default_factory=list)
    calls_by_session: dict[str, list[ToolCall]] = field(default_factory=dict)
    anomalies: list[str] = field(default_factory=list)
    user_tasks: dict[str, list[str]] = field(default_factory=dict)
    tool_specs: dict[str, dict[str, ToolSpec]] = field(default_factory=dict)
    unanswered_steps: set[int] = field(default_factory=set)
    #: Person name -> record label (e.g. "Ada Whitfield" -> "customer_id=42"),
    #: collected from records that tool outputs returned. Renderers use it to
    #: show the record ID instead of the name.
    identities: dict[str, str] = field(default_factory=dict)

    @property
    def calls(self) -> list[ToolCall]:
        """Every tool call in the log, in step order."""
        every = [c for calls in self.calls_by_session.values() for c in calls]
        return sorted(every, key=lambda c: c.step or 0)

    @property
    def sessions(self) -> list[str]:
        """Session ids in order of first appearance."""
        seen: dict[str, None] = {}
        for entry in self.entries:
            seen.setdefault(entry.session, None)
        return list(seen)

    def session_entries(self, session: str) -> list[TimelineEntry]:
        """Entries belonging to one session."""
        return [e for e in self.entries if e.session == session]


def _response_text(payload: dict[str, Any]) -> tuple[str, bool]:
    """(text, is_error) for a JSON-RPC response envelope."""
    if "error" in payload:
        err = payload["error"]
        message = err.get("message", err) if isinstance(err, dict) else err
        return f"JSON-RPC error: {message}", True
    result = payload.get("result")
    if not isinstance(result, dict):
        return json.dumps(result), False
    is_error = bool(result.get("isError", False))
    if "content" in result:
        return content_to_text(result.get("content")), is_error
    if "tools" in result:
        names = [t.get("name", "?") for t in result["tools"] if isinstance(t, dict)]
        return f"{len(names)} tools: {', '.join(names)}", is_error
    if "serverInfo" in result:
        info = result.get("serverInfo") or {}
        return f"server {info.get('name', '?')} {info.get('version', '')}".strip(), is_error
    return json.dumps(result), is_error


def _seq_anomalies(events: list[EvidenceEvent]) -> list[str]:
    anomalies: list[str] = []
    expected = 1
    previous: EvidenceEvent | None = None
    for event in events:
        if previous is not None and event.seq == previous.seq:
            anomalies.append(
                f"duplicate sequence number {event.seq} (possible insertion or replay)"
            )
        elif event.seq > expected:
            low, high = expected, event.seq - 1
            span = f"number {low}" if low == high else f"numbers {low}–{high}"
            anomalies.append(f"missing sequence {span} (possible deletion)")
        if previous is not None and event.ts < previous.ts:
            anomalies.append(
                f"clock anomaly: seq {event.seq} ({format_ts(event.ts)}) is earlier than "
                f"seq {previous.seq} ({format_ts(previous.ts)})"
            )
        expected = max(expected, event.seq + 1)
        previous = event
    return anomalies


def build_timeline(events: Iterable[EvidenceEvent]) -> Timeline:
    """Pair requests with responses and build the timeline. Never raises."""
    ordered = sorted(events, key=lambda e: e.seq)
    timeline = Timeline(anomalies=_seq_anomalies(ordered))
    pending: dict[tuple[str, Any], tuple[TimelineEntry, ToolCall | None]] = {}

    for event in ordered:
        entry = TimelineEntry(event.seq, event.ts, event.session, event.direction,
                              event.kind, rpc_id=event.rpc_id)
        timeline.entries.append(entry)

        if event.direction == "agent":
            entry.method = event.kind
            if event.kind == "user_task":
                entry.result = str(event.payload.get("text", ""))
                timeline.user_tasks.setdefault(event.session, []).append(entry.result)
            continue

        if event.direction == "notification":
            entry.method = event.method
            continue

        key = (event.session, json.dumps(event.rpc_id))
        if event.direction == "request":
            entry.method = event.method
            call = None
            if event.method == "tools/call":
                params = event.payload.get("params") or {}
                entry.tool = str(params.get("name", ""))
                entry.arguments = params.get("arguments") or {}
                entry.step = event.seq
                call = ToolCall(tool=entry.tool, arguments=entry.arguments,
                                timestamp=event.ts, session=event.session, step=event.seq)
                timeline.calls_by_session.setdefault(event.session, []).append(call)
            if key in pending:
                prior = pending[key][0]
                timeline.anomalies.append(
                    f"duplicate request id {event.rpc_id} in session {event.session} "
                    f"(seq {prior.seq} and {event.seq})"
                )
                _mark_unanswered(timeline, prior, pending.pop(key)[1])
            pending[key] = (entry, call)
            continue

        # response
        entry.result, entry.is_error = _response_text(event.payload)
        _record_identities(timeline, entry.result)
        if key not in pending:
            timeline.anomalies.append(
                f"orphan response: no request for id {event.rpc_id} in session "
                f"{event.session} (seq {event.seq})"
            )
            continue
        request, call = pending.pop(key)
        entry.method, entry.tool, entry.step = request.method, request.tool, request.step
        if call is not None:
            call.output, call.is_error = entry.result, bool(entry.is_error)
        if request.method == "tools/list" and not entry.is_error:
            _record_tool_specs(timeline, event)

    for request, call in pending.values():
        _mark_unanswered(timeline, request, call)
    return timeline


def _mark_unanswered(timeline: Timeline, request: TimelineEntry, call: ToolCall | None) -> None:
    timeline.anomalies.append(
        f"unanswered request: {request.method} (session {request.session}, "
        f"id {request.rpc_id}, seq {request.seq})"
    )
    if call is not None and call.step is not None:
        timeline.unanswered_steps.add(call.step)


def _record_tool_specs(timeline: Timeline, event: EvidenceEvent) -> None:
    result = event.payload.get("result") or {}
    specs = timeline.tool_specs.setdefault(event.session, {})
    for raw in result.get("tools", []) or []:
        if isinstance(raw, dict) and raw.get("name"):
            specs[raw["name"]] = ToolSpec(
                name=raw["name"],
                description=raw.get("description", "") or "",
                input_schema=raw.get("inputSchema", {}) or {},
                annotations=raw.get("annotations", {}) or {},
            )


def _record_identities(timeline: Timeline, text: str) -> None:
    """Learn name -> record ID from any JSON record in a tool's output.

    A record is a JSON object with a string ``name`` and an ID field (a key
    ending in ``_id``, else ``id``); nested objects and lists are searched too.
    Output that isn't JSON is ignored.
    """
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        return
    stack = [data]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
            continue
        if not isinstance(node, dict):
            continue
        stack.extend(node.values())
        name = node.get("name")
        if not isinstance(name, str) or len(name.strip()) < 3:
            continue
        id_keys = [k for k in node if k.endswith("_id")] or [k for k in node if k == "id"]
        for key in id_keys:
            value = node[key]
            if isinstance(value, (str, int)) and not isinstance(value, bool):
                timeline.identities.setdefault(name.strip(), f"{key}={value}")
                break


def _truncate(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def entry_row(entry: TimelineEntry, mask: bool = True,
              identities: dict[str, str] | None = None) -> dict[str, str]:
    """One CSV/JSON row for an entry.

    With ``mask``, sensitive values are masked and every name in
    ``identities`` is replaced by its record ID. Both happen before
    truncation, so a value is never cut in half and left partially readable.
    """
    if mask:
        def clean(text: str) -> str:
            """Pseudonymise names, then mask sensitive values."""
            return mask_sensitive(pseudonymise(text, identities or {}))
    else:
        def clean(text: str) -> str:
            """Raw output: no masking (explicit opt-out only)."""
            return text
    arguments = json.dumps(entry.arguments) if entry.arguments is not None else ""
    result = entry.result if entry.direction != "request" else ""
    return {
        "seq": str(entry.seq),
        "timestamp": format_ts(entry.ts),
        "session": entry.session,
        "direction": entry.direction,
        "method": entry.method or "",
        "tool": entry.tool or "",
        "arguments": clean(arguments),
        "result_summary": _truncate(clean(result), _SUMMARY_LIMIT),
        "is_error": "" if entry.is_error is None else str(entry.is_error).lower(),
    }


def to_csv(timeline: Timeline, path: Path | str, mask: bool = True) -> Path:
    """Write the timeline as CSV.

    Unless ``mask=False``, sensitive values are masked and people's names are
    replaced by their record ID (e.g. ``[customer_id=42]``).
    """
    path = Path(path)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS, lineterminator="\n")
        writer.writeheader()
        for entry in timeline.entries:
            writer.writerow(entry_row(entry, mask=mask, identities=timeline.identities))
    return path


def print_timeline(timeline: Timeline, console, highlight: set[int] | None = None,
                   sessions: Iterable[str] | None = None) -> None:
    """Render the timeline as a Rich table; entries whose step is in
    ``highlight`` (request and response alike) are shown in bold red.

    As in the CSV, sensitive values are masked and people's names are replaced
    by their record ID before each detail is shortened.
    """
    from rich import box
    from rich.table import Table
    from rich.text import Text

    highlight = highlight or set()
    only = set(sessions) if sessions is not None else None
    title = "Timeline (suspicious steps in red, marked ▶)" if highlight else "Timeline"
    table = Table(title=title, box=box.SIMPLE_HEAD)
    # Only Detail may shrink (Rich collapses wrapable columns first); it is
    # pre-truncated to the space left, so every event stays on one line.
    # Full timestamps and untruncated text are in the CSV export.
    table.add_column("Seq", justify="right", no_wrap=True)
    table.add_column("UTC", no_wrap=True)
    table.add_column("Session", no_wrap=True)
    table.add_column("Event", no_wrap=True)
    table.add_column("Detail")
    detail_width = max(16, getattr(console, "width", 120) - _FIXED_WIDTH)
    for entry in timeline.entries:
        if only is not None and entry.session not in only:
            continue
        event = _DIR_ARROWS.get(entry.direction, "") + (entry.tool or entry.method or entry.kind)
        if entry.is_error:
            event += " [error]"
        marked = entry.step is not None and entry.step in highlight
        detail = ("▶ " if marked else "") + mask_sensitive(
            pseudonymise(entry.summary(), timeline.identities))
        cells = (str(entry.seq), format_ts(entry.ts)[11:19], entry.session,
                 _truncate(event, _EVENT_WIDTH), _truncate(detail, detail_width))
        # Text(), not str: evidence must never be interpreted as Rich markup.
        table.add_row(*(Text(c) for c in cells), style="bold red" if marked else None)
    console.print(table)


_DIR_ARROWS = {"request": "→ ", "response": "← ", "notification": "· ",
               "agent": "★ "}
_EVENT_WIDTH = 24
# Column content (seq 3, time 8, session 9, event) + per-column padding (2 x 5)
# + separators (6).
_FIXED_WIDTH = 3 + 8 + 9 + _EVENT_WIDTH + 10 + 6
