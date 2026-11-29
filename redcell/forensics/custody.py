"""Forensic acquisition and chain of custody.

Evidence is handled the way an examiner would handle it:

1. **Acquire** - hash the original, copy it into a new case directory, hash the
   copy, refuse to continue if the two differ, and make the copy read-only.
   The original is only ever read, never written.
2. **Log** - every action on the evidence (acquired, verified, analysed,
   reported) is appended to ``custody.json`` with a timestamp, the examiner and
   the hash at that moment. Entries are append-only.
3. **Verify** - re-hash the working copy at any time; a mismatch is recorded as
   ``verification_failed`` and reported to the caller.

Case layout::

    <case_dir>/<case_id>/
        custody.json
        evidence/<original file name>     (read-only working copy)
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import __version__
from .evidence import Clock, format_ts, utc_now

CUSTODY_FILE = "custody.json"
EVIDENCE_DIR = "evidence"
_CHUNK = 1024 * 1024


class IntegrityError(RuntimeError):
    """The evidence's hash did not match what was expected."""


class CaseExistsError(FileExistsError):
    """A case directory already exists; earlier work is never overwritten."""


def sha256_file(path: Path | str) -> str:
    """SHA-256 of a file, streamed in chunks so large evidence is fine."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass
class Case:
    """A handle on a case directory and its custody record."""

    root: Path

    @property
    def custody_path(self) -> Path:
        """Path of this case's ``custody.json``."""
        return self.root / CUSTODY_FILE

    @property
    def record(self) -> dict[str, Any]:
        """The custody record, read fresh from disk."""
        return json.loads(self.custody_path.read_text(encoding="utf-8"))

    @property
    def case_id(self) -> str:
        """The case identifier."""
        return self.record["case_id"]

    @property
    def working_copy(self) -> Path:
        """Absolute path of the read-only working copy of the evidence."""
        return self.root / self.record["evidence"]["working_copy"]

    @property
    def sha256(self) -> str:
        """The acquisition-time SHA-256 of the evidence."""
        return self.record["evidence"]["sha256"]

    @property
    def entries(self) -> list[dict[str, Any]]:
        """Every custody entry, oldest first."""
        return list(self.record["entries"])

    def _append(self, entry: dict[str, Any]) -> dict[str, Any]:
        record = self.record
        record["entries"].append(entry)
        _write_json(self.custody_path, record)
        return entry


def _write_json(path: Path, data: dict[str, Any]) -> None:
    """Write JSON atomically (temp file + replace), LF line endings."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(data, handle, indent=2)
        handle.write("\n")
    os.replace(tmp, path)


def _entry(action: str, examiner: str, sha256: str, note: str, clock: Clock) -> dict[str, Any]:
    return {"ts": format_ts(clock()), "action": action, "examiner": examiner,
            "sha256": sha256, "note": note}


def make_read_only(path: Path) -> None:
    """Mark a file read-only (portable: also effective on Windows)."""
    os.chmod(path, stat.S_IREAD)


def acquire(evidence: Path | str, case_dir: Path | str, case_id: str, examiner: str,
            clock: Clock = utc_now) -> Case:
    """Acquire evidence into a new case: copy, hash both, lock the copy, log it.

    Raises ``FileNotFoundError`` if the evidence is missing, ``CaseExistsError``
    if the case directory already exists, and ``IntegrityError`` if the copy's
    hash differs from the original's.
    """
    original = Path(evidence)
    if not original.is_file():
        raise FileNotFoundError(f"evidence file not found: {original}")
    root = Path(case_dir) / case_id
    if root.exists():
        raise CaseExistsError(f"case directory already exists: {root}")

    original_hash = sha256_file(original)
    (root / EVIDENCE_DIR).mkdir(parents=True)
    copy = root / EVIDENCE_DIR / original.name
    shutil.copy2(original, copy)
    copy_hash = sha256_file(copy)
    if copy_hash != original_hash:
        raise IntegrityError(
            f"working copy hash {copy_hash} != original hash {original_hash}"
        )
    make_read_only(copy)

    record = {
        "case_id": case_id,
        "tool": f"redcell {__version__}",
        "evidence": {
            "original_path": str(original.resolve()),
            "working_copy": f"{EVIDENCE_DIR}/{original.name}",
            "sha256": original_hash,
            "size_bytes": copy.stat().st_size,
        },
        "entries": [_entry("acquired", examiner, original_hash,
                           "Hashed original, copied to case, hashed copy (match), "
                           "set working copy read-only.", clock)],
    }
    _write_json(root / CUSTODY_FILE, record)
    return Case(root)


def verify(case: Case, examiner: str, clock: Clock = utc_now) -> bool:
    """Re-hash the working copy against the acquisition hash and log the result."""
    expected = case.sha256
    try:
        actual = sha256_file(case.working_copy)
    except OSError as exc:
        case._append(_entry("verification_failed", examiner, "",
                            f"Working copy unreadable: {exc}", clock))
        return False
    if actual == expected:
        case._append(_entry("verified", examiner, actual,
                            "Working copy hash matches acquisition hash.", clock))
        return True
    case._append(_entry("verification_failed", examiner, actual,
                        f"Hash mismatch: expected {expected}, got {actual}.", clock))
    return False


def log_action(case: Case, action: str, examiner: str, note: str,
               clock: Clock = utc_now) -> dict[str, Any]:
    """Append a custody entry for an action taken on the evidence."""
    return case._append(_entry(action, examiner, case.sha256, note, clock))


def load_case(path: Path | str) -> Case:
    """Re-open an existing case directory."""
    root = Path(path)
    if not (root / CUSTODY_FILE).is_file():
        raise FileNotFoundError(f"not a case directory (no {CUSTODY_FILE}): {root}")
    return Case(root)
