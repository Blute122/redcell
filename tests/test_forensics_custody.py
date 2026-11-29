"""Acquisition and chain of custody (redcell.forensics.custody)."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from datetime import datetime, timedelta, timezone

import pytest

from redcell.forensics.custody import (
    CaseExistsError,
    acquire,
    load_case,
    log_action,
    sha256_file,
    verify,
)

_RUNNING_AS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


def _clock():
    state = {"t": datetime(2026, 11, 21, 9, 0, 0, tzinfo=timezone.utc)}

    def clock():
        now = state["t"]
        state["t"] += timedelta(seconds=1)
        return now

    return clock


@pytest.fixture
def evidence(tmp_path):
    path = tmp_path / "src" / "incident.jsonl"
    path.parent.mkdir()
    path.write_bytes(b'{"seq": 1}\n{"seq": 2}\n')
    return path


@pytest.fixture
def case(evidence, tmp_path):
    return acquire(evidence, tmp_path / "cases", "CASE-1", "examiner-a", clock=_clock())


def _make_writable(path):
    os.chmod(path, stat.S_IREAD | stat.S_IWRITE)


def test_hash_matches_hashlib(tmp_path):
    data = os.urandom(3 * 1024 * 1024 + 17)  # spans several chunks
    path = tmp_path / "blob.bin"
    path.write_bytes(data)
    assert sha256_file(path) == hashlib.sha256(data).hexdigest()


def test_acquire_creates_copy_and_custody(case, evidence):
    assert case.working_copy.is_file()
    assert case.working_copy.read_bytes() == evidence.read_bytes()
    custody = json.loads((case.root / "custody.json").read_text(encoding="utf-8"))
    assert custody["case_id"] == "CASE-1"
    assert custody["tool"].startswith("redcell ")
    assert custody["evidence"]["sha256"] == hashlib.sha256(evidence.read_bytes()).hexdigest()
    assert custody["evidence"]["working_copy"] == "evidence/incident.jsonl"
    assert custody["evidence"]["size_bytes"] == len(evidence.read_bytes())
    assert [e["action"] for e in custody["entries"]] == ["acquired"]
    assert custody["entries"][0]["examiner"] == "examiner-a"


@pytest.mark.skipif(_RUNNING_AS_ROOT, reason="root ignores POSIX mode bits")
def test_working_copy_is_read_only(case):
    with pytest.raises(PermissionError):
        case.working_copy.open("ab").close()


def test_original_untouched(evidence, tmp_path):
    before_hash, before_mtime = sha256_file(evidence), evidence.stat().st_mtime_ns
    acquire(evidence, tmp_path / "cases", "CASE-2", "examiner-a", clock=_clock())
    assert sha256_file(evidence) == before_hash
    assert evidence.stat().st_mtime_ns == before_mtime
    assert os.access(evidence, os.W_OK)  # we didn't lock the original either


def test_verify_passes_on_untouched_copy(case):
    assert verify(case, "examiner-b", clock=_clock()) is True
    last = case.entries[-1]
    assert last["action"] == "verified"
    assert last["examiner"] == "examiner-b"
    assert last["sha256"] == case.sha256


def test_tamper_detected(case):
    _make_writable(case.working_copy)
    data = bytearray(case.working_copy.read_bytes())
    data[3] ^= 0x01
    case.working_copy.write_bytes(bytes(data))
    assert verify(case, "examiner-b", clock=_clock()) is False
    last = case.entries[-1]
    assert last["action"] == "verification_failed"
    assert last["sha256"] != case.sha256


def test_existing_case_dir_refused(case, evidence, tmp_path):
    before = (case.root / "custody.json").read_bytes()
    with pytest.raises(CaseExistsError):
        acquire(evidence, tmp_path / "cases", "CASE-1", "someone-else")
    assert (case.root / "custody.json").read_bytes() == before


def test_missing_evidence_refused(tmp_path):
    with pytest.raises(FileNotFoundError):
        acquire(tmp_path / "nope.jsonl", tmp_path / "cases", "C", "e")
    assert not (tmp_path / "cases" / "C").exists()


def test_entries_are_append_only_and_ordered(evidence, tmp_path):
    clock = _clock()
    case = acquire(evidence, tmp_path / "cases", "CASE-3", "ex", clock=clock)
    verify(case, "ex", clock=clock)
    log_action(case, "analysed", "ex", "Timeline built.", clock=clock)
    entries = case.entries
    assert [e["action"] for e in entries] == ["acquired", "verified", "analysed"]
    assert [e["ts"] for e in entries] == [
        "2026-11-21T09:00:00.000Z", "2026-11-21T09:00:01.000Z", "2026-11-21T09:00:02.000Z",
    ]


def test_load_case_round_trip(case):
    verify(case, "ex", clock=_clock())
    reopened = load_case(case.root)
    assert reopened.case_id == "CASE-1"
    assert reopened.sha256 == case.sha256
    assert reopened.working_copy == case.working_copy
    assert reopened.entries == case.entries


def test_load_case_rejects_non_case(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_case(tmp_path)
