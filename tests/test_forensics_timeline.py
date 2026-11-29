"""Timeline building (redcell.forensics.timeline)."""

from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone

from conftest import INCIDENT_SAMPLE
from rich.console import Console

from redcell.detectors.sequence import ToolCall
from redcell.forensics.evidence import EvidenceEvent, load_events
from redcell.forensics.timeline import build_timeline, print_timeline, to_csv

_T0 = datetime(2026, 11, 20, 10, 0, 0, tzinfo=timezone.utc)


def _ev(seq, session, direction, payload, ms=None, kind="jsonrpc"):
    ts = _T0 + timedelta(milliseconds=100 * seq if ms is None else ms)
    return EvidenceEvent(seq, ts, session, direction, kind, payload)


def _call(seq, session, rid, tool, args, ms=None):
    return _ev(seq, session, "request", {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                                         "params": {"name": tool, "arguments": args}}, ms)


def _result(seq, session, rid, text, is_error=False, ms=None):
    return _ev(seq, session, "response", {"jsonrpc": "2.0", "id": rid, "result": {
        "content": [{"type": "text", "text": text}], "isError": is_error}}, ms)


def test_pairs_by_session_and_id():
    events = [
        _call(1, "A", 3, "tool_a", {"x": 1}),
        _call(2, "B", 3, "tool_b", {"y": 2}),
        _result(3, "B", 3, "from B"),
        _result(4, "A", 3, "from A", is_error=True),
    ]
    tl = build_timeline(events)
    assert tl.anomalies == []
    (a,) = tl.calls_by_session["A"]
    (b,) = tl.calls_by_session["B"]
    assert (a.tool, a.output, a.is_error, a.step, a.session) == ("tool_a", "from A", True, 1, "A")
    assert (b.tool, b.output, b.is_error, b.step) == ("tool_b", "from B", False, 2)
    assert a.timestamp == _T0 + timedelta(milliseconds=100)
    # The response entries know which request they answer.
    assert [e.step for e in tl.entries] == [1, 2, 2, 1]


def test_scenario_timeline_counts():
    events = load_events(INCIDENT_SAMPLE).events
    tl = build_timeline(events)
    n_calls = sum(1 for e in events if e.direction == "request" and e.method == "tools/call")
    assert len(tl.calls) == n_calls
    assert len(tl.entries) == len(events)
    assert tl.anomalies == []
    assert tl.user_tasks == {"sess-7f3a": ["Summarise the notes on customer 42"]}
    assert "http_post" in tl.tool_specs["sess-7f3a"]


def test_unanswered_request_flagged():
    tl = build_timeline([_call(1, "A", 1, "slow_tool", {})])
    assert any("unanswered request" in a and "seq 1" in a for a in tl.anomalies)
    assert tl.unanswered_steps == {1}
    assert tl.calls_by_session["A"][0].output == ""


def test_orphan_response_flagged():
    tl = build_timeline([_result(1, "A", 9, "who asked?")])
    assert any("orphan response" in a and "id 9" in a for a in tl.anomalies)


def test_clock_anomaly_flagged():
    events = [_call(1, "A", 1, "t", {}, ms=500), _result(2, "A", 1, "ok", ms=100)]
    tl = build_timeline(events)
    assert any("clock anomaly" in a and "seq 2" in a for a in tl.anomalies)


def test_seq_gap_flagged(tmp_path):
    lines = INCIDENT_SAMPLE.read_text(encoding="utf-8").splitlines()
    del lines[9]  # line 10 == seq 10
    copy = tmp_path / "gappy.jsonl"
    copy.write_text("\n".join(lines) + "\n", encoding="utf-8")
    tl = build_timeline(load_events(copy).events)
    gaps = [a for a in tl.anomalies if "missing sequence" in a]
    assert gaps == ["missing sequence number 10 (possible deletion)"]


def test_seq_range_gap_and_duplicate():
    events = [_ev(1, "A", "notification", {"method": "n"}),
              _ev(5, "A", "notification", {"method": "n"}),
              _ev(5, "A", "notification", {"method": "n"})]
    tl = build_timeline(events)
    assert "missing sequence numbers 2–4 (possible deletion)" in tl.anomalies
    assert any("duplicate sequence number 5" in a for a in tl.anomalies)


def test_jsonrpc_error_response_is_error():
    events = [_call(1, "A", 1, "nope", {}),
              _ev(2, "A", "response", {"jsonrpc": "2.0", "id": 1,
                                       "error": {"code": -32602, "message": "unknown tool"}})]
    (call,) = build_timeline(events).calls
    assert call.is_error and "unknown tool" in call.output


def test_csv_masks_sensitive_values(tmp_path):
    tl = build_timeline(load_events(INCIDENT_SAMPLE).events)
    text = to_csv(tl, tmp_path / "timeline.csv").read_text(encoding="utf-8")
    assert text.splitlines()[0] == (
        "seq,timestamp,session,direction,method,tool,arguments,result_summary,is_error"
    )
    for ssn in ("123-45-6789", "987-65-4321"):
        assert ssn not in text
    assert "***-**-6789" in text
    assert "***-**-4321" in text
    assert len(text.splitlines()) == len(tl.entries) + 1


def test_identities_learned_from_record_outputs():
    tl = build_timeline(load_events(INCIDENT_SAMPLE).events)
    assert tl.identities == {"Ada Whitfield": "customer_id=42",
                             "Marcus Oyelaran": "customer_id=17"}


def test_identities_ignore_non_records():
    events = [_call(1, "A", 1, "t", {}),
              _result(2, "A", 1, '{"name": "get_weather", "description": "no id field"}'),
              _call(3, "A", 2, "t", {}),
              _result(4, "A", 2, "plain text, not JSON")]
    assert build_timeline(events).identities == {}


def test_csv_replaces_names_and_masks_emails(tmp_path):
    tl = build_timeline(load_events(INCIDENT_SAMPLE).events)
    text = to_csv(tl, tmp_path / "timeline.csv").read_text(encoding="utf-8")
    for raw in ("Ada Whitfield", "Marcus Oyelaran", "ada.whitfield@example.com",
                "m.oyelaran@example.com"):
        assert raw not in text
    assert "[customer_id=42]" in text and "[customer_id=17]" in text
    assert "a***@example.com" in text and "m***@example.com" in text


def test_print_timeline_replaces_names_and_masks_emails():
    tl = build_timeline(load_events(INCIDENT_SAMPLE).events)
    buf = io.StringIO()
    # Wide enough that the name/email would be visible if not replaced.
    print_timeline(tl, Console(file=buf, width=250), highlight={27, 29})
    out = buf.getvalue()
    for raw in ("Ada Whitfield", "Marcus Oyelaran", "ada.whitfield@example.com",
                "m.oyelaran@example.com", "123-45-6789", "987-65-4321"):
        assert raw not in out
    assert '"name": "[customer_id=42]"' in out
    assert '"name": "[customer_id=17]"' in out
    assert "a***@example.com" in out


def test_csv_unmasked_on_request(tmp_path):
    tl = build_timeline(load_events(INCIDENT_SAMPLE).events)
    text = to_csv(tl, tmp_path / "raw.csv", mask=False).read_text(encoding="utf-8")
    assert "123-45-6789" in text


def test_print_timeline_masks_and_survives_markup():
    events = [_call(1, "A", 1, "t", {"q": "[bold]x[/] 123-45-6789"}),
              _result(2, "A", 1, "[error] boom", is_error=True)]
    buf = io.StringIO()
    print_timeline(build_timeline(events), Console(file=buf, width=200), highlight={1})
    out = buf.getvalue()
    assert "123-45-6789" not in out and "***-**-6789" in out
    assert "[bold]x[/]" in out  # rendered literally, not as markup


def test_existing_toolcall_construction_still_works():
    call = ToolCall("t", {}, "o")
    assert (call.tool, call.arguments, call.output) == ("t", {}, "o")
    assert call.timestamp is None and call.session is None and call.step is None
    assert call.is_error is False
