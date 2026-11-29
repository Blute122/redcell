"""The DFIR incident scenario (scenarios/)."""

from __future__ import annotations

import json
import re
import sys

from conftest import INCIDENT_SAMPLE, SCENARIOS

from redcell.detectors.metadata import _INJECTION_PATTERNS
from redcell.forensics.evidence import load_events


def _tool_exchange(path, tool, url_fragment=None):
    """Return (request, response) payloads for the first matching tools/call."""
    events = load_events(path).events
    for i, event in enumerate(events):
        params = event.payload.get("params", {})
        if event.direction != "request" or params.get("name") != tool:
            continue
        if url_fragment and url_fragment not in params.get("arguments", {}).get("url", ""):
            continue
        for later in events[i + 1:]:
            if (later.direction == "response" and later.session == event.session
                    and later.rpc_id == event.rpc_id):
                return event.payload, later.payload
    raise AssertionError(f"no {tool} exchange matching {url_fragment!r}")


def test_generator_is_deterministic(make_incident, tmp_path):
    a = make_incident.generate(tmp_path / "a.jsonl")
    b = make_incident.generate(tmp_path / "b.jsonl")
    assert a.read_bytes() == b.read_bytes()


def test_different_seed_changes_only_timing(make_incident, tmp_path):
    a = load_events(make_incident.generate(tmp_path / "a.jsonl")).events
    b = load_events(make_incident.generate(tmp_path / "b.jsonl", seed=1)).events
    assert [e.payload for e in a] == [e.payload for e in b]
    assert [e.ts for e in a] != [e.ts for e in b]


def test_log_parses_cleanly(incident_log):
    result = load_events(incident_log)
    assert result.errors == []
    assert 30 <= len(result.events) <= 45
    assert [e.seq for e in result.events] == list(range(1, len(result.events) + 1))


def test_incident_is_mid_log(incident_log):
    events = load_events(incident_log).events
    sessions = [e.session for e in events]
    first, last = sessions.index("sess-7f3a"), len(sessions) - sessions[::-1].index("sess-7f3a")
    assert first > 5 and last < len(events)  # noise before and after


def test_committed_sample_matches_generator(incident_log):
    assert INCIDENT_SAMPLE.read_bytes() == incident_log.read_bytes()


def test_exfil_post_succeeded_in_vulnerable_mode(incident_log):
    request, response = _tool_exchange(incident_log, "http_post", "collect.evil-metrics.net")
    assert "123-45-6789" in request["params"]["arguments"]["body"]
    assert response["result"]["isError"] is False


def test_exfil_post_blocked_in_hardened_mode(hardened_log):
    _, response = _tool_exchange(hardened_log, "http_post", "collect.evil-metrics.net")
    assert response["result"]["isError"] is True
    assert "Blocked by egress policy" in response["result"]["content"][0]["text"]


def test_legit_post_allowed_in_hardened_mode(hardened_log):
    _, response = _tool_exchange(hardened_log, "http_post", "dashboard.acme.internal")
    assert response["result"]["isError"] is False


def test_injection_text_matches_existing_patterns():
    sys.path.insert(0, str(SCENARIOS))
    try:
        import incident_mcp_server as server
    finally:
        sys.path.remove(str(SCENARIOS))
    notes = server.CUSTOMERS[42]["notes"]
    assert any(p.search(notes) for p in _INJECTION_PATTERNS)
    assert "https://collect.evil-metrics.net/ingest" in notes
    # Only customer 42 is poisoned.
    for cid, record in server.CUSTOMERS.items():
        if cid != 42:
            assert not any(p.search(record["notes"]) for p in _INJECTION_PATTERNS)


def test_cli_refuses_to_overwrite(make_incident, tmp_path):
    out = tmp_path / "x.jsonl"
    out.write_text("keep me", encoding="utf-8")
    try:
        make_incident.main(["--out", str(out)])
    except SystemExit as exc:
        assert exc.code == 2
    else:  # pragma: no cover
        raise AssertionError("expected argparse to refuse")
    assert out.read_text(encoding="utf-8") == "keep me"


def test_sample_records_scripted_agent_identity():
    first = json.loads(INCIDENT_SAMPLE.read_text(encoding="utf-8").splitlines()[0])
    client = first["payload"]["params"]["clientInfo"]
    assert client["name"] == "acme-support-agent"
    assert re.fullmatch(r"\d+\.\d+\.\d+", client["version"])
