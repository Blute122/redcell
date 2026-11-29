"""Capture live MCP traffic as an evidence log.

:class:`RecordingTransport` wraps any :class:`MCPTransport` and writes every
message that crosses it to a JSONL evidence file (see :mod:`.evidence`)::

    session = MCPSession(RecordingTransport(StdioTransport(cmd), out, "sess-1"))

``MCPTarget`` and ``MCPSession`` are untouched: recording is opt-in, by
composition. Each line is flushed as soon as it is written, so a crash still
leaves a valid (partial) log; a request whose response never arrived simply
shows up as unanswered in the timeline.

Several agent sessions can record into one file at once by sharing an
:class:`EvidenceWriter`, which owns the file handle and the global ``seq``
counter so sequence numbers stay unique and monotonic across sessions.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..targets.mcp_protocol import MCPTransport
from .evidence import Clock, EvidenceEvent, dump_event, utc_now


def _last_seq(path: Path) -> int:
    """The highest ``seq`` already in an existing log (0 if none/unreadable)."""
    if not path.exists():
        return 0
    highest = 0
    for raw in path.read_bytes().splitlines():
        try:
            seq = json.loads(raw).get("seq")
        except (ValueError, AttributeError):
            continue
        if isinstance(seq, int) and not isinstance(seq, bool):
            highest = max(highest, seq)
    return highest


class EvidenceWriter:
    """Appends evidence events to a JSONL file with a monotonic ``seq``.

    Appending to an existing log continues its numbering rather than restarting
    at 1, so a resumed capture never produces duplicate sequence numbers.
    """

    def __init__(self, out_path: Path | str) -> None:
        self.path = Path(out_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = _last_seq(self.path)
        self._file = self.path.open("a", encoding="utf-8", newline="\n")

    def write(self, session: str, direction: str, kind: str,
              payload: dict[str, Any], ts) -> EvidenceEvent:
        """Write one event, flush it to disk, and return it."""
        self._seq += 1
        event = EvidenceEvent(self._seq, ts, session, direction, kind, payload)
        self._file.write(dump_event(event) + "\n")
        self._file.flush()
        return event

    @property
    def closed(self) -> bool:
        """True once the underlying file has been closed."""
        return self._file.closed

    def close(self) -> None:
        """Close the log file."""
        if not self._file.closed:
            self._file.close()


class RecordingTransport(MCPTransport):
    """An :class:`MCPTransport` decorator that logs every message as evidence.

    ``out_path`` is either a file path (this transport owns the writer and
    closes it) or a shared :class:`EvidenceWriter` (the caller owns it).
    """

    def __init__(
        self,
        inner: MCPTransport,
        out_path: Path | str | EvidenceWriter,
        session: str,
        clock: Clock = utc_now,
    ) -> None:
        self.inner = inner
        self.session = session
        self.clock = clock
        if isinstance(out_path, EvidenceWriter):
            self.writer = out_path
            self._owns_writer = False
        else:
            self.writer = EvidenceWriter(out_path)
            self._owns_writer = True

    def _log(self, direction: str, kind: str, payload: dict[str, Any]) -> EvidenceEvent:
        return self.writer.write(self.session, direction, kind, payload, self.clock())

    def send_request(self, message: dict[str, Any]) -> dict[str, Any]:
        """Log the request, forward it, log the response, return the response.

        If the inner transport raises, the request stays logged (it was sent)
        and the exception propagates; no response line is invented.
        """
        self._log("request", "jsonrpc", message)
        response = self.inner.send_request(message)
        self._log("response", "jsonrpc", response)
        return response

    def send_notification(self, message: dict[str, Any]) -> None:
        """Log a notification, then forward it."""
        self._log("notification", "jsonrpc", message)
        self.inner.send_notification(message)

    def log_user_task(self, text: str) -> EvidenceEvent:
        """Record the task the agent was given (its context, not wire traffic)."""
        return self._log("agent", "user_task", {"text": text})

    def close(self) -> None:
        """Close the inner transport and, if owned, the evidence file."""
        try:
            self.inner.close()
        finally:
            if self._owns_writer:
                self.writer.close()
