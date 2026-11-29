"""`redcell investigate` and `redcell verify-case` (CLI)."""

from __future__ import annotations

import json
import os
import stat

from conftest import INCIDENT_SAMPLE
from typer.testing import CliRunner

from redcell.cli import app

runner = CliRunner()


def _investigate(tmp_path, evidence=INCIDENT_SAMPLE, case_id="T-1", *extra):
    return runner.invoke(app, ["investigate", str(evidence), "--case-dir",
                               str(tmp_path / "cases"), "--case-id", case_id,
                               "--examiner", "tester", *extra])


def _clean_log(tmp_path):
    lines = INCIDENT_SAMPLE.read_text(encoding="utf-8").splitlines()
    path = tmp_path / "clean.jsonl"
    path.write_text("\n".join(ln for ln in lines if '"sess-7f3a"' not in ln) + "\n",
                    encoding="utf-8")
    return path


def _tamper(working_copy):
    os.chmod(working_copy, stat.S_IREAD | stat.S_IWRITE)
    data = bytearray(working_copy.read_bytes())
    data[10] ^= 0x01
    working_copy.write_bytes(bytes(data))


def test_investigate_incident_exit_1_and_outputs(tmp_path):
    result = _investigate(tmp_path)
    assert result.exit_code == 1, result.output
    case = tmp_path / "cases" / "T-1"
    for name in ("report.md", "timeline.csv", "custody.json"):
        assert (case / name).is_file()
    custody = json.loads((case / "custody.json").read_text(encoding="utf-8"))
    assert [e["action"] for e in custody["entries"]] == [
        "acquired", "verified", "analysed", "verified", "reported",
    ]
    assert all(e["examiner"] == "tester" for e in custody["entries"])
    assert "collect.evil-metrics.net" in result.output
    assert "CRITICAL" in result.output


def test_investigate_clean_exit_0(tmp_path):
    result = _investigate(tmp_path, _clean_log(tmp_path))
    assert result.exit_code == 0, result.output
    assert "No malicious activity was identified" in result.output


def test_missing_evidence_exit_2(tmp_path):
    result = _investigate(tmp_path, tmp_path / "nope.jsonl")
    assert result.exit_code == 2
    assert not (tmp_path / "cases").exists()


def test_bad_format_exit_2(tmp_path):
    assert _investigate(tmp_path, INCIDENT_SAMPLE, "T-1", "-f", "pdf").exit_code == 2


def test_existing_case_exit_2(tmp_path):
    assert _investigate(tmp_path).exit_code == 1
    before = (tmp_path / "cases" / "T-1" / "custody.json").read_bytes()
    result = _investigate(tmp_path)
    assert result.exit_code == 2
    assert (tmp_path / "cases" / "T-1" / "custody.json").read_bytes() == before


def test_verify_case_ok(tmp_path):
    _investigate(tmp_path)
    case = tmp_path / "cases" / "T-1"
    result = runner.invoke(app, ["verify-case", str(case), "--examiner", "auditor"])
    assert result.exit_code == 0, result.output
    assert "VERIFIED" in result.output
    entries = json.loads((case / "custody.json").read_text(encoding="utf-8"))["entries"]
    assert (entries[-1]["action"], entries[-1]["examiner"]) == ("verified", "auditor")


def test_verify_case_tampered_exit_3(tmp_path):
    _investigate(tmp_path)
    case = tmp_path / "cases" / "T-1"
    _tamper(case / "evidence" / "incident.jsonl")
    result = runner.invoke(app, ["verify-case", str(case), "--examiner", "auditor"])
    assert result.exit_code == 3
    assert "INTEGRITY FAILURE" in result.output
    entries = json.loads((case / "custody.json").read_text(encoding="utf-8"))["entries"]
    assert entries[-1]["action"] == "verification_failed"


def test_verify_case_not_a_case_exit_2(tmp_path):
    assert runner.invoke(app, ["verify-case", str(tmp_path)]).exit_code == 2


def test_integrity_failure_mid_investigation_writes_no_report(tmp_path, monkeypatch):
    # Simulate the working copy changing between acquisition and analysis.
    from redcell.forensics import custody

    real_verify = custody.verify
    calls = {"n": 0}

    def flaky_verify(case, examiner, clock=custody.utc_now):
        calls["n"] += 1
        if calls["n"] == 2:
            _tamper(case.working_copy)
        return real_verify(case, examiner, clock)

    monkeypatch.setattr(custody, "verify", flaky_verify)
    result = _investigate(tmp_path)
    assert result.exit_code == 3
    case = tmp_path / "cases" / "T-1"
    assert not (case / "report.md").exists()
    assert not (case / "timeline.csv").exists()


def test_json_format(tmp_path):
    result = _investigate(tmp_path, INCIDENT_SAMPLE, "T-1", "-f", "json")
    assert result.exit_code == 1
    data = json.loads((tmp_path / "cases" / "T-1" / "report.json").read_text(encoding="utf-8"))
    assert data["case"]["case_id"] == "T-1"
    assert data["findings"][0]["severity"] == "critical"


def test_custom_output_paths(tmp_path):
    out, csv = tmp_path / "out" / "r.md", tmp_path / "out" / "t.csv"
    result = _investigate(tmp_path, INCIDENT_SAMPLE, "T-1", "-o", str(out),
                          "--timeline-csv", str(csv))
    assert result.exit_code == 1
    assert out.is_file() and csv.is_file()


def test_console_output_masks_sensitive(tmp_path):
    result = _investigate(tmp_path)
    assert "123-45-6789" not in result.output
    assert "987-65-4321" not in result.output


def test_default_case_id_and_examiner(tmp_path, monkeypatch):
    monkeypatch.setenv("USER", "env-examiner")
    result = runner.invoke(app, ["investigate", str(INCIDENT_SAMPLE),
                                 "--case-dir", str(tmp_path / "cases")])
    assert result.exit_code == 1
    (case,) = (tmp_path / "cases").iterdir()
    assert case.name.startswith("RC-")
    custody = json.loads((case / "custody.json").read_text(encoding="utf-8"))
    assert custody["entries"][0]["examiner"] == "env-examiner"


def test_scan_unchanged():
    result = runner.invoke(app, ["scan", "--demo"])
    assert result.exit_code == 0
    assert "LLM01" in result.output
    assert "vulnerable" in result.output


def test_help_lists_new_commands():
    result = runner.invoke(app, ["--help"])
    assert "investigate" in result.output and "verify-case" in result.output


def test_custody_note_counts_findings_in_words(tmp_path):
    _investigate(tmp_path)
    entries = json.loads((tmp_path / "cases" / "T-1" / "custody.json")
                         .read_text(encoding="utf-8"))["entries"]
    analysed = next(e for e in entries if e["action"] == "analysed")
    assert analysed["note"].endswith("; 1 finding.")


def test_console_output_has_no_names_or_emails(tmp_path, monkeypatch):
    monkeypatch.setenv("COLUMNS", "250")  # wide, so nothing hides behind truncation
    result = _investigate(tmp_path)
    for raw in ("Ada Whitfield", "Marcus Oyelaran", "ada.whitfield@example.com",
                "m.oyelaran@example.com"):
        assert raw not in result.output
    assert "[customer_id=42]" in result.output
