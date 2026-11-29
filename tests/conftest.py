"""Shared fixtures for the forensics tests.

The scenario generator (``scenarios/make_incident.py``) launches real MCP server
subprocesses, so each variant is generated once per test session and reused.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCENARIOS = REPO / "scenarios"
INCIDENT_SAMPLE = SCENARIOS / "incident-001" / "incident.jsonl"
REMEDIATED_SAMPLE = SCENARIOS / "incident-001-remediated" / "incident.jsonl"


def _load_make_incident():
    spec = importlib.util.spec_from_file_location(
        "make_incident", SCENARIOS / "make_incident.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("make_incident", module)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session")
def make_incident():
    """The scenarios/make_incident.py module."""
    return _load_make_incident()


@pytest.fixture(scope="session")
def incident_log(make_incident, tmp_path_factory) -> Path:
    """A freshly generated vulnerable-run evidence log (default args)."""
    out = tmp_path_factory.mktemp("incident") / "incident.jsonl"
    return make_incident.generate(out)


@pytest.fixture(scope="session")
def hardened_log(make_incident, tmp_path_factory) -> Path:
    """A freshly generated hardened-run (egress allowlist) evidence log."""
    out = tmp_path_factory.mktemp("hardened") / "incident.jsonl"
    return make_incident.generate(out, hardened=True)
