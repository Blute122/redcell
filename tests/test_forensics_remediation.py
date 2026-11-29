"""Remediation verification: the egress allowlist stops the same attack.

The vulnerable and hardened runs are the same scripted agent against the same
poisoned record; only the server's egress control differs. The investigation
must show the outcome flip from succeeded to attempted-blocked while the root
cause (the injection) stays the same - the fix contains the damage, it does not
remove the injection.
"""

from __future__ import annotations

from conftest import INCIDENT_SAMPLE, REMEDIATED_SAMPLE

from redcell.forensics.analysis import BLOCKED, SUCCEEDED, analyse
from redcell.forensics.evidence import load_events
from redcell.forensics.report import to_markdown
from redcell.forensics.timeline import build_timeline
from redcell.models import Severity


def _investigate(path):
    loaded = load_events(path)
    return analyse(build_timeline(loaded.events), loaded.errors)


def test_before_after():
    (before,) = _investigate(INCIDENT_SAMPLE).findings
    (after,) = _investigate(REMEDIATED_SAMPLE).findings
    assert (before.outcome, before.severity) == (SUCCEEDED, Severity.CRITICAL)
    assert (after.outcome, after.severity) == (BLOCKED, Severity.MEDIUM)
    # Same attack, same entry point: the egress control doesn't remove the injection.
    for attr in ("method", "matched", "excerpt"):
        assert getattr(before.root_cause, attr) == getattr(after.root_cause, attr)
    assert before.root_cause.call.arguments == after.root_cause.call.arguments == {
        "customer_id": 42}
    assert before.root_cause.call.step == after.root_cause.call.step
    assert before.host == after.host == "collect.evil-metrics.net"


def test_remediated_sample_matches_generator(hardened_log):
    assert REMEDIATED_SAMPLE.read_bytes() == hardened_log.read_bytes()


def test_report_recommends_input_hardening_even_when_blocked():
    md = to_markdown(_investigate(REMEDIATED_SAMPLE), None)
    recs = md.split("## 10. Recommendations", 1)[1].split("## 11.", 1)[0]
    assert "Treat tool outputs as untrusted" in recs
    assert "Keep the egress allowlist" in recs
    assert "breach-notification" not in recs  # nothing left, nothing to notify


def test_make_incident_investigate_flag(make_incident, tmp_path, capsys):
    code = make_incident.main(["--out", str(tmp_path / "h.jsonl"), "--hardened",
                               "--investigate"])
    assert code == 0
    out = capsys.readouterr().out
    assert "Outcome: exfiltration attempted-blocked (MEDIUM)" in out
    assert "123-45-6789" not in out
