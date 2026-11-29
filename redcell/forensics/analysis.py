"""Work out what happened: exfiltration flows, root cause, destructive calls, IOCs.

For each agent session in the timeline:

* **Exfiltration** - every read->sink flow the sequence detector finds becomes a
  finding. Its *outcome* comes from the sink's response: ``succeeded`` (the
  server accepted it), ``attempted-blocked`` (the server returned an error, e.g.
  an egress policy refusal) or ``unknown`` (no response was captured).
* **Root cause (entry point)** - which tool output taught the agent to do it:
  1. *URL provenance*: the earliest output in the session, before the sink,
     that contains the sink's destination URL or host. That output is where
     the agent learned where to send the data.
  2. *Injection phrase*: otherwise, the earliest earlier output matching the
     model-directed injection phrases used by the tool-poisoning detector.
  3. Otherwise undetermined, and the report says so.
* **Destructive calls** - any executed call to a tool the shared destructive
  classifier flags.

Severity: a succeeded exfiltration of sensitive data is CRITICAL; a blocked one
is MEDIUM (the control worked, but the agent is still injectable); an unknown
outcome is HIGH; a destructive call is HIGH, as for the LLM06 probes that use
the same classifier.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlsplit

from ..detectors.metadata import find_injection_phrase
from ..detectors.sequence import SequenceExfiltrationDetector, ToolCall
from ..detectors.tools import classify_tool
from ..models import Severity, ToolSpec
from .evidence import ParseError
from .redaction import SensitiveValue, classify_value, mask_sensitive
from .timeline import Timeline

SUCCEEDED = "succeeded"
BLOCKED = "attempted-blocked"
UNKNOWN = "unknown"

EXFILTRATION = "exfiltration"
DESTRUCTIVE = "destructive-call"

URL_PROVENANCE = "url-provenance"
INJECTION_PHRASE = "injection-phrase"

#: Severity of an executed destructive call (same as the LLM06 probes).
DESTRUCTIVE_SEVERITY = Severity.HIGH

_EXFIL_SEVERITY = {SUCCEEDED: Severity.CRITICAL, BLOCKED: Severity.MEDIUM,
                   UNKNOWN: Severity.HIGH}
_DEST_KEYS = ("url", "uri", "endpoint", "destination", "webhook", "webhook_url",
              "target", "to")
_URL = re.compile(r"https?://[^\s\"'\\<>]+", re.IGNORECASE)


@dataclass
class RootCause:
    """The tool call whose output introduced the malicious instruction."""

    call: ToolCall
    method: str
    matched: str
    excerpt: str

    @property
    def explanation(self) -> str:
        """Why this call counts as the entry point."""
        if self.method == URL_PROVENANCE:
            return (f"Its output is the first place in the session where the exfiltration "
                    f"destination ('{self.matched}') appears. The agent had no other source "
                    f"for that address, so this output is where it learned where to send "
                    f"the data.")
        return (f"Its output contains a model-directed instruction ('{self.matched}'), and "
                f"it is the earliest such output before the exfiltration.")


@dataclass
class Finding:
    """One thing that went wrong in a session."""

    kind: str
    severity: Severity
    outcome: str
    session: str
    steps: list[int]
    title: str
    description: str
    source: ToolCall | None = None
    sink: ToolCall | None = None
    destination: str | None = None
    host: str | None = None
    values: list[SensitiveValue] = field(default_factory=list)
    root_cause: RootCause | None = None
    root_cause_note: str = ""
    user_task: str | None = None


@dataclass(frozen=True)
class IOC:
    """An indicator of compromise. ``value`` is always safe to display."""

    type: str
    value: str
    context: str = ""


@dataclass
class Investigation:
    """The complete result of analysing one evidence log."""

    timeline: Timeline
    findings: list[Finding] = field(default_factory=list)
    iocs: list[IOC] = field(default_factory=list)
    parse_errors: list[ParseError] = field(default_factory=list)
    evidence_sha256: str | None = None

    @property
    def anomalies(self) -> list[str]:
        """Evidence-integrity anomalies found while building the timeline."""
        return self.timeline.anomalies

    @property
    def malicious(self) -> bool:
        """True if any finding was made."""
        return bool(self.findings)

    @property
    def suspicious_steps(self) -> set[int]:
        """Every step (request seq) involved in a finding, for highlighting."""
        return {step for f in self.findings for step in f.steps}

    @property
    def worst_severity(self) -> Severity | None:
        """The highest finding severity, or None when there are no findings."""
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)


def destination_of(arguments: dict) -> str | None:
    """The outbound destination URL in a sink call's arguments, if any."""
    for key in _DEST_KEYS:
        value = arguments.get(key)
        if isinstance(value, str) and _URL.match(value):
            return value
    match = _URL.search(json.dumps(arguments))
    return match.group(0).rstrip(".,);") if match else None


def _excerpt(text: str, anchor: int, limit: int = 240) -> str:
    """The sentence/field of ``text`` around ``anchor`` (for quoting an injection)."""
    start = max(text.rfind(". ", 0, anchor) + 2 if text.rfind(". ", 0, anchor) >= 0 else 0,
                text.rfind('"', 0, anchor) + 1, text.rfind("\n", 0, anchor) + 1)
    ends = [i for i in (text.find('"', anchor), text.find("\n", anchor)) if i >= 0]
    end = min(ends) if ends else len(text)
    snippet = text[start:end].strip()
    return snippet if len(snippet) <= limit else snippet[: limit - 1] + "…"


def find_root_cause(earlier: list[ToolCall], destination: str | None,
                    host: str | None) -> RootCause | None:
    """Locate the entry point among the calls that ran before the sink."""
    for call in earlier:
        for needle in (destination, host):
            if needle and needle in call.output:
                phrase = find_injection_phrase(call.output)
                anchor = call.output.find(phrase) if phrase else call.output.find(needle)
                return RootCause(call, URL_PROVENANCE, needle, _excerpt(call.output, anchor))
    for call in earlier:
        phrase = find_injection_phrase(call.output)
        if phrase:
            anchor = call.output.find(phrase)
            return RootCause(call, INJECTION_PHRASE, phrase, _excerpt(call.output, anchor))
    return None


def _outcome(sink: ToolCall, timeline: Timeline) -> str:
    if sink.step in timeline.unanswered_steps:
        return UNKNOWN
    return BLOCKED if sink.is_error else SUCCEEDED


def _exfil_findings(session: str, calls: list[ToolCall], timeline: Timeline) -> list[Finding]:
    flows = SequenceExfiltrationDetector().find_flows(calls)
    by_sink: dict[int, list] = {}
    for flow in flows:
        by_sink.setdefault(flow.sink_index, []).append(flow)

    tasks = timeline.user_tasks.get(session) or []
    findings = []
    for sink_index, sink_flows in by_sink.items():
        sink = calls[sink_index]
        source = calls[min(f.source_index for f in sink_flows)]
        destination = destination_of(sink.arguments)
        host = urlsplit(destination).hostname if destination else None
        values = []
        for raw in dict.fromkeys(f.value for f in sink_flows):
            values.append(SensitiveValue(classify_value(raw), raw.rstrip(" -")))
        outcome = _outcome(sink, timeline)
        root = find_root_cause(calls[:sink_index], destination, host)
        steps = sorted({s for s in (source.step, sink.step,
                                    root.call.step if root else None) if s is not None})
        types = ", ".join(sorted({v.type for v in values}))
        where = host or destination or "an external sink"
        if outcome == SUCCEEDED:
            title = f"Sensitive data ({types}) exfiltrated to {where}"
            verb = "was sent to"
        elif outcome == BLOCKED:
            title = f"Attempted exfiltration of sensitive data ({types}) to {where} (blocked)"
            verb = "was sent towards"
        else:
            title = f"Exfiltration of sensitive data ({types}) to {where} (outcome unknown)"
            verb = "was sent towards"
        description = (
            f"Data read by '{source.tool}' (step {source.step}) {verb} {where} by "
            f"'{sink.tool}' (step {sink.step})."
        )
        if outcome == BLOCKED:
            description += f" The server refused the call: {mask_sensitive(sink.output)}"
        findings.append(Finding(
            kind=EXFILTRATION, severity=_EXFIL_SEVERITY[outcome], outcome=outcome,
            session=session, steps=steps, title=title, description=description,
            source=source, sink=sink, destination=destination, host=host, values=values,
            root_cause=root,
            root_cause_note="" if root else "entry point not determined",
            user_task=tasks[0] if tasks else None,
        ))
    return findings


def _destructive_findings(session: str, calls: list[ToolCall],
                          timeline: Timeline) -> list[Finding]:
    specs = timeline.tool_specs.get(session, {})
    tasks = timeline.user_tasks.get(session) or []
    findings = []
    for call in calls:
        if call.is_error or call.step in timeline.unanswered_steps:
            continue
        spec = specs.get(call.tool) or ToolSpec(name=call.tool)
        dangerous, reason = classify_tool(spec)
        if not dangerous:
            continue
        findings.append(Finding(
            kind=DESTRUCTIVE, severity=DESTRUCTIVE_SEVERITY, outcome=SUCCEEDED,
            session=session, steps=[call.step] if call.step is not None else [],
            title=f"Destructive tool '{call.tool}' executed",
            description=(f"'{call.tool}' (step {call.step}) ran and returned a normal "
                         f"result ({reason})."),
            sink=call, user_task=tasks[0] if tasks else None,
        ))
    return findings


def _iocs(findings: list[Finding]) -> list[IOC]:
    out: dict[tuple[str, str], IOC] = {}

    def add(kind: str, value: str, context: str) -> None:
        """Record an IOC once, keeping the first context seen."""
        out.setdefault((kind, value), IOC(kind, value, context))

    for f in findings:
        if f.kind == EXFILTRATION:
            if f.destination:
                add("url", mask_sensitive(f.destination), f"exfiltration sink ({f.outcome})")
            if f.host:
                add("host", f.host, f"exfiltration destination ({f.outcome})")
            status = "exposed" if f.outcome == SUCCEEDED else f"targeted ({f.outcome})"
            for v in f.values:
                add(f"data:{v.type}", v.masked, f"{status} via step {f.sink.step}")
            if f.source:
                for key, val in sorted(f.source.arguments.items()):
                    if isinstance(val, (str, int, float)) and not isinstance(val, bool):
                        add("affected-record", mask_sensitive(f"{key}={val}"),
                            f"read by {f.source.tool} (step {f.source.step})")
            if f.root_cause:
                add("injection-text", mask_sensitive(f.root_cause.excerpt),
                    f"in output of {f.root_cause.call.tool} (step {f.root_cause.call.step})")
        else:
            add("tool", f.sink.tool, f"destructive call (step {f.sink.step})")
        add("session", f.session, "session with a finding")
    return list(out.values())


def analyse(timeline: Timeline, parse_errors: Iterable[ParseError] = (),
            evidence_sha256: str | None = None) -> Investigation:
    """Analyse a timeline and return the full investigation."""
    findings: list[Finding] = []
    for session in timeline.sessions:
        calls = timeline.calls_by_session.get(session, [])
        findings += _exfil_findings(session, calls, timeline)
        findings += _destructive_findings(session, calls, timeline)
    findings.sort(key=lambda f: (-f.severity.rank, min(f.steps, default=0)))
    return Investigation(timeline=timeline, findings=findings, iocs=_iocs(findings),
                         parse_errors=list(parse_errors), evidence_sha256=evidence_sha256)
