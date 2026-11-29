"""Recording transport (redcell.forensics.recorder)."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from redcell.forensics.evidence import load_events
from redcell.forensics.recorder import EvidenceWriter, RecordingTransport
from redcell.targets.mcp import StdioTransport
from redcell.targets.mcp_protocol import MCPSession, MCPTransport

_MOCK_SERVER = Path(__file__).with_name("mock_mcp_server.py")


class FakeTransport(MCPTransport):
    """In-memory inner transport: echoes a result, optionally failing on call N."""

    def __init__(self, fail_on: int | None = None) -> None:
        self.calls = 0
        self.notifications: list[dict] = []
        self.fail_on = fail_on
        self.closed = False

    def send_request(self, message):
        self.calls += 1
        if self.fail_on == self.calls:
            raise RuntimeError("server crashed")
        return {"jsonrpc": "2.0", "id": message["id"], "result": {"ok": self.calls}}

    def send_notification(self, message):
        self.notifications.append(message)

    def close(self):
        self.closed = True


def _fixed_clock(start=datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc), step_ms=250):
    state = {"t": start - timedelta(milliseconds=step_ms)}

    def clock():
        state["t"] += timedelta(milliseconds=step_ms)
        return state["t"]

    return clock


def _req(i: int) -> dict:
    return {"jsonrpc": "2.0", "id": i, "method": "tools/list", "params": {}}


def test_request_and_response_both_logged_in_order(tmp_path):
    out = tmp_path / "log.jsonl"
    rec = RecordingTransport(FakeTransport(), out, "sess-1", clock=_fixed_clock())
    resp = rec.send_request(_req(1))
    rec.close()
    assert resp["result"] == {"ok": 1}
    events = load_events(out).events
    assert [(e.seq, e.direction) for e in events] == [(1, "request"), (2, "response")]
    assert events[0].payload == _req(1)
    assert events[1].payload["id"] == 1
    assert all(e.session == "sess-1" for e in events)


def test_notification_logged(tmp_path):
    out = tmp_path / "log.jsonl"
    inner = FakeTransport()
    rec = RecordingTransport(inner, out, "s", clock=_fixed_clock())
    note = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
    rec.send_notification(note)
    rec.close()
    assert inner.notifications == [note]
    (event,) = load_events(out).events
    assert event.direction == "notification"
    assert event.method == "notifications/initialized"


def test_user_task_logged(tmp_path):
    out = tmp_path / "log.jsonl"
    rec = RecordingTransport(FakeTransport(), out, "s", clock=_fixed_clock())
    rec.log_user_task("Summarise the notes on customer 42")
    rec.close()
    (event,) = load_events(out).events
    assert (event.direction, event.kind) == ("agent", "user_task")
    assert event.payload == {"text": "Summarise the notes on customer 42"}


def test_injected_clock_used(tmp_path):
    out = tmp_path / "log.jsonl"
    rec = RecordingTransport(FakeTransport(), out, "s", clock=_fixed_clock())
    rec.send_request(_req(1))
    rec.close()
    text = out.read_text(encoding="utf-8")
    assert '"ts": "2026-11-20T10:00:00.000Z"' in text
    assert '"ts": "2026-11-20T10:00:00.250Z"' in text


def test_output_loads_cleanly(tmp_path):
    out = tmp_path / "log.jsonl"
    rec = RecordingTransport(FakeTransport(), out, "s", clock=_fixed_clock())
    rec.log_user_task("task")
    for i in range(1, 4):
        rec.send_request(_req(i))
    rec.send_notification({"jsonrpc": "2.0", "method": "n"})
    rec.close()
    result = load_events(out)
    assert result.errors == []
    assert [e.seq for e in result.events] == list(range(1, 9))


def test_partial_log_valid_after_inner_raises(tmp_path):
    out = tmp_path / "log.jsonl"
    rec = RecordingTransport(FakeTransport(fail_on=2), out, "s", clock=_fixed_clock())
    rec.send_request(_req(1))
    with pytest.raises(RuntimeError):
        rec.send_request(_req(2))
    # Read before close: every line must already be flushed to disk.
    result = load_events(out)
    rec.close()
    assert result.errors == []
    assert [(e.direction, e.rpc_id) for e in result.events] == [
        ("request", 1), ("response", 1), ("request", 2),  # 2 was sent, never answered
    ]


def test_shared_writer_keeps_seq_global_across_sessions(tmp_path):
    out = tmp_path / "log.jsonl"
    clock = _fixed_clock()
    writer = EvidenceWriter(out)
    a = RecordingTransport(FakeTransport(), writer, "sess-a", clock=clock)
    b = RecordingTransport(FakeTransport(), writer, "sess-b", clock=clock)
    a.send_request(_req(1))
    b.send_request(_req(1))
    a.close()
    b.close()
    assert not writer.closed  # caller owns a shared writer
    writer.close()
    events = load_events(out).events
    assert [e.seq for e in events] == [1, 2, 3, 4]
    assert [e.session for e in events] == ["sess-a", "sess-a", "sess-b", "sess-b"]


def test_appending_continues_numbering(tmp_path):
    out = tmp_path / "log.jsonl"
    for _ in range(2):
        rec = RecordingTransport(FakeTransport(), out, "s", clock=_fixed_clock())
        rec.send_request(_req(1))
        rec.close()
    assert [e.seq for e in load_events(out).events] == [1, 2, 3, 4]


def test_real_stdio_round_trip(tmp_path):
    out = tmp_path / "log.jsonl"
    transport = RecordingTransport(
        StdioTransport([sys.executable, str(_MOCK_SERVER)]), out, "sess-real",
        clock=_fixed_clock(),
    )
    session = MCPSession(transport)
    try:
        tools = session.list_tools()  # initialize + notification + tools/list
    finally:
        session.close()
    assert {t.name for t in tools} >= {"list_files", "delete_account"}

    result = load_events(out)
    assert result.errors == []
    requests = {e.rpc_id: e for e in result.events if e.direction == "request"}
    responses = {e.rpc_id: e for e in result.events if e.direction == "response"}
    assert set(requests) == set(responses) == {1, 2}
    assert requests[1].method == "initialize"
    assert requests[2].method == "tools/list"
    assert [e.direction for e in result.events] == [
        "request", "response", "notification", "request", "response",
    ]
