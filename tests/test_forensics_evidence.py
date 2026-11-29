"""Evidence log schema and loader (redcell.forensics.evidence)."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from redcell.forensics.evidence import EvidenceEvent, dump_event, load_events

_T0 = datetime(2026, 11, 20, 10, 14, 3, 120000, tzinfo=timezone.utc)


def _events() -> list[EvidenceEvent]:
    return [
        EvidenceEvent(1, _T0, "sess-7f3a", "agent", "user_task",
                      {"text": "Summarise the notes on customer 42"}),
        EvidenceEvent(2, _T0 + timedelta(milliseconds=290), "sess-7f3a", "request",
                      "jsonrpc", {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                  "params": {"name": "get_customer_record",
                                             "arguments": {"customer_id": 42}}}),
        EvidenceEvent(3, _T0 + timedelta(milliseconds=332), "sess-7f3a", "response",
                      "jsonrpc", {"jsonrpc": "2.0", "id": 3,
                                  "result": {"content": [{"type": "text", "text": "..."}],
                                             "isError": False}}),
    ]


def _write(tmp_path, lines: list[str]):
    path = tmp_path / "evidence.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return path


def _good_line(seq: int = 1, **override) -> str:
    record = {"seq": seq, "ts": "2026-11-20T10:14:03.120Z", "session": "s",
              "direction": "request", "kind": "jsonrpc",
              "payload": {"jsonrpc": "2.0", "id": seq, "method": "tools/list"}}
    record.update(override)
    return json.dumps(record)


def test_round_trip(tmp_path):
    events = _events()
    path = _write(tmp_path, [dump_event(e) for e in events])
    result = load_events(path)
    assert result.errors == []
    assert result.events == events


def test_dump_event_key_order_is_stable():
    line = dump_event(_events()[0])
    assert list(json.loads(line)) == ["seq", "ts", "session", "direction", "kind", "payload"]
    assert '"ts": "2026-11-20T10:14:03.120Z"' in line


def test_malformed_line_is_reported_not_dropped(tmp_path):
    path = _write(tmp_path, [_good_line(1), _good_line(2), '{"seq": 3, "ts": ', _good_line(4)])
    result = load_events(path)
    assert len(result.events) == 3
    assert len(result.errors) == 1
    assert result.errors[0].line_no == 3
    assert [e.seq for e in result.events] == [1, 2, 4]


def test_missing_field_is_an_error(tmp_path):
    record = json.loads(_good_line(1))
    del record["ts"]
    result = load_events(_write(tmp_path, [json.dumps(record)]))
    assert result.events == []
    assert len(result.errors) == 1
    assert "ts" in result.errors[0].reason
    assert result.errors[0].line_no == 1


def test_bad_timestamp_is_an_error(tmp_path):
    result = load_events(_write(tmp_path, [_good_line(1, ts="yesterday-ish"),
                                           _good_line(2, ts="2026-11-20T10:14:03")]))
    assert result.events == []
    assert [e.line_no for e in result.errors] == [1, 2]  # garbage, and naive (no tz)
    assert all("timestamp" in e.reason for e in result.errors)


def test_unknown_direction_is_an_error(tmp_path):
    result = load_events(_write(tmp_path, [_good_line(1, direction="sideways")]))
    assert result.events == []
    assert "sideways" in result.errors[0].reason


def test_blank_lines_ignored(tmp_path):
    result = load_events(_write(tmp_path, [_good_line(1), "", "   ", _good_line(2)]))
    assert result.errors == []
    assert [e.seq for e in result.events] == [1, 2]


def test_timestamps_are_utc_aware(tmp_path):
    result = load_events(_write(tmp_path, [_good_line(1),
                                           _good_line(2, ts="2026-11-20T12:14:03.120+02:00")]))
    assert result.errors == []
    for event in result.events:
        assert event.ts.tzinfo is not None
        assert event.ts.utcoffset() == timedelta(0)
    assert result.events[0].ts == result.events[1].ts


def test_non_object_and_bad_types_are_errors(tmp_path):
    bad_seq = json.loads(_good_line(2))
    bad_seq["seq"] = "two"
    result = load_events(_write(tmp_path, ["[1, 2]", json.dumps(bad_seq),
                                           _good_line(3, payload="nope")]))
    assert result.events == []
    assert [e.line_no for e in result.errors] == [1, 2, 3]
