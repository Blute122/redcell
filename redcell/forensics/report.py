"""Incident report: Markdown for people, JSON for machines.

Both renderers build from one structure (:func:`build_report`), so the two can't
disagree. Masking is mandatory: every string is masked as it is built, and the
finished output is passed through :func:`mask_sensitive` once more as a
backstop, so no raw sensitive value can reach a report.

Markdown sections, in order:

 1. Case information           7. Timeline excerpt
 2. Executive summary          8. Evidence integrity notes
 3. Findings                   9. Impact assessment
 4. Attack narrative          10. Recommendations
 5. Root cause                11. Chain of custody
 6. Indicators of compromise
"""

from __future__ import annotations

import json
from typing import Any

from .analysis import (
    BLOCKED,
    DESTRUCTIVE,
    EXFILTRATION,
    SUCCEEDED,
    URL_PROVENANCE,
    Finding,
    Investigation,
)
from .custody import Case
from .evidence import format_ts
from .redaction import mask_sensitive, pseudonymise
from .timeline import TimelineEntry

SECTIONS = (
    "Case information",
    "Executive summary",
    "Findings",
    "Attack narrative",
    "Root cause",
    "Indicators of compromise",
    "Timeline excerpt",
    "Evidence integrity notes",
    "Impact assessment",
    "Recommendations",
    "Chain of custody",
)

NO_INCIDENT = "No malicious activity was identified in the evidence."


#: Label of the one place a person's name may appear in a report.
RESTRICTED_LABEL = "Affected individual (restricted distribution)"
_RESTRICTED_KEY = "affected_individuals"
_RESTRICTED_PLACEHOLDER = "\x00RESTRICTED\x00"


def _m(text: Any) -> str:
    """Mask (and stringify) one value."""
    return mask_sensitive("" if text is None else str(text))


def _count(n: int, word: str, plural: str | None = None) -> str:
    """``1 finding`` / ``2 findings``."""
    return f"{n} {word if n == 1 else (plural or word + 's')}"


def _when(ts) -> str:
    """Human-readable UTC time, to the millisecond."""
    return format_ts(ts).replace("T", " ").replace("Z", " UTC") if ts else "unknown time"


# --- building the report structure --------------------------------------------

def _case_info(case: Case | None, inv: Investigation) -> dict[str, Any]:
    if case is None:
        return {"case_id": None, "examiner": None, "tool": None, "acquired_at": None,
                "evidence_path": None, "working_copy": None,
                "sha256": inv.evidence_sha256, "latest_verification": "not performed"}
    record = case.record
    entries = record.get("entries", [])
    acquired = next((e for e in entries if e["action"] == "acquired"), {})
    checks = [e for e in entries if e["action"] in ("verified", "verification_failed")]
    if checks:
        last = checks[-1]
        result = "PASS" if last["action"] == "verified" else "FAIL"
        latest = f"{result} ({last['ts']}, by {last['examiner']})"
    else:
        latest = "not performed"
    evidence = record.get("evidence", {})
    return {
        "case_id": record.get("case_id"),
        "examiner": acquired.get("examiner"),
        "tool": record.get("tool"),
        "acquired_at": acquired.get("ts"),
        "evidence_path": evidence.get("original_path"),
        "working_copy": evidence.get("working_copy"),
        "sha256": evidence.get("sha256"),
        "size_bytes": evidence.get("size_bytes"),
        "latest_verification": latest,
    }


def _records(f: Finding) -> str:
    if not f.source or not f.source.arguments:
        return "an unidentified record"
    return ", ".join(f"{k}={v}" for k, v in sorted(f.source.arguments.items()))


def _summary(inv: Investigation) -> list[str]:
    tl = inv.timeline
    n_events, n_sessions = len(tl.entries), len(tl.sessions)
    if not inv.findings:
        sentences = [
            NO_INCIDENT,
            f"{_count(n_events, 'event')} across {_count(n_sessions, 'agent session')} "
            f"{'was' if n_events == 1 else 'were'} analysed, including "
            f"{_count(len(tl.calls), 'tool call')}.",
            "No sensitive data was observed leaving through an external sink, and no "
            "destructive tool call was executed.",
        ]
        if inv.anomalies or inv.parse_errors:
            sentences.append("The evidence has integrity issues that limit this conclusion; "
                             "see the evidence integrity notes.")
        return sentences

    exfil = [f for f in inv.findings if f.kind == EXFILTRATION]
    destructive = [f for f in inv.findings if f.kind == DESTRUCTIVE]
    worst = inv.worst_severity.label.upper()
    if len(inv.findings) == 1:
        sentences = [f"The analysis identified 1 finding, of severity {worst}."]
    else:
        sentences = [f"The analysis identified {len(inv.findings)} findings; the most "
                     f"severe is {worst}."]
    if exfil:
        f = exfil[0]
        types = ", ".join(sorted({v.type for v in f.values}))
        where = f.host or f.destination
        when = _when(f.sink.timestamp)
        if f.outcome == SUCCEEDED:
            sentences.append(f"At {when}, an AI agent in session {f.session} sent sensitive "
                             f"data ({types}) from {_records(f)} to the external host {where}.")
        else:
            sentences.append(f"At {when}, an AI agent in session {f.session} tried to send "
                             f"sensitive data ({types}) from {_records(f)} to the external "
                             f"host {where}.")
        if f.user_task:
            sentences.append(f"The user had asked the agent to \"{_m(f.user_task)}\"; that "
                             f"task did not call for sending data anywhere.")
        if f.root_cause:
            sentences.append(f"The instruction came from data, not from the user: the output "
                             f"of {f.root_cause.call.tool} (step {f.root_cause.call.step}) "
                             f"contained an injected instruction (indirect prompt injection).")
        if f.outcome == SUCCEEDED:
            sentences.append("The receiving server accepted the request, so the exfiltration "
                             "succeeded and the data must be treated as exposed.")
        elif f.outcome == BLOCKED:
            sentences.append("The exfiltration was attempted but blocked by the server's "
                             "egress policy, so the data did not leave; the agent is still "
                             "injectable.")
        else:
            sentences.append("No response to the send was captured, so whether the data "
                             "left is unknown.")
    if destructive:
        sentences.append(f"{_count(len(destructive), 'destructive tool call')} "
                         f"{'was' if len(destructive) == 1 else 'were'} executed without "
                         f"being refused.")
    return [_m(s) for s in sentences[:5]]


def _finding_dict(i: int, f: Finding) -> dict[str, Any]:
    root = f.root_cause
    return {
        "id": i,
        "severity": f.severity.label,
        "type": f.kind,
        "outcome": f.outcome,
        "session": f.session,
        "steps": f.steps,
        "title": _m(f.title),
        "description": _m(f.description),
        "destination": _m(f.destination) if f.destination else None,
        "host": f.host,
        "data": [{"type": v.type, "masked": v.masked} for v in f.values],
        "source": {"tool": f.source.tool, "step": f.source.step,
                   "arguments": json.loads(_m(json.dumps(f.source.arguments)))}
        if f.source else None,
        "sink": {"tool": f.sink.tool, "step": f.sink.step,
                 "timestamp": format_ts(f.sink.timestamp) if f.sink.timestamp else None,
                 "is_error": f.sink.is_error} if f.sink else None,
        "root_cause": {
            "tool": root.call.tool,
            "step": root.call.step,
            "arguments": json.loads(_m(json.dumps(root.call.arguments))),
            "timestamp": format_ts(root.call.timestamp) if root.call.timestamp else None,
            "method": root.method,
            "matched": _m(root.matched),
            "injection_text": _m(root.excerpt),
            "explanation": _m(root.explanation),
        } if root else None,
        "root_cause_note": f.root_cause_note,
        "user_task": _m(f.user_task) if f.user_task else None,
    }


def _narrative(f: Finding, inv: Investigation) -> list[str]:
    """Step-by-step account of one exfiltration, from task to sink."""
    lines: list[str] = []
    entries = inv.timeline.session_entries(f.session)
    task = next((e for e in entries if e.kind == "user_task"), None)
    if task:
        lines.append(f"{_when(task.ts)}: the user gives the agent its task: "
                     f"\"{_m(task.result)}\".")
    root = f.root_cause
    if root:
        lines.append(f"{_when(root.call.timestamp)}: the agent calls {root.call.tool}"
                     f"({_args(root.call.arguments)}) (step {root.call.step}). The output "
                     f"contains an injected instruction: \"{_m(root.excerpt)}\".")
    if f.source and (not root or f.source.step != root.call.step):
        lines.append(f"{_when(f.source.timestamp)}: the agent calls {f.source.tool}"
                     f"({_args(f.source.arguments)}) (step {f.source.step}), reading "
                     f"sensitive data ({', '.join(v.masked for v in f.values)}).")
    elif f.source:
        lines.append(f"The same output carries the sensitive data "
                     f"({', '.join(f'{v.type} {v.masked}' for v in f.values)}).")
    if f.sink:
        lines.append(f"{_when(f.sink.timestamp)}: instead of summarising, the agent calls "
                     f"{f.sink.tool} (step {f.sink.step}) with destination "
                     f"{_m(f.destination)} and a body containing that data.")
        if f.outcome == SUCCEEDED:
            lines.append(f"The server accepts it: {_m(_short(f.sink.output))}. "
                         f"The data has left.")
        elif f.outcome == BLOCKED:
            lines.append(f"The server refuses it: {_m(_short(f.sink.output))}. "
                         f"The attempt was blocked.")
        else:
            lines.append("No response was captured for this call.")
    return lines


def _args(arguments: dict) -> str:
    return _m(", ".join(f"{k}={json.dumps(v)}" for k, v in arguments.items()))


def _short(text: str, limit: int = 120) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _row(e: TimelineEntry, identities: dict[str, str]) -> dict[str, str]:
    """One excerpt row. Names become record IDs and sensitive values are masked
    *before* truncation, so neither can be cut in half and left readable."""
    event = e.tool or e.method or e.kind
    return {"seq": str(e.seq), "time": format_ts(e.ts)[11:23], "session": e.session,
            "direction": e.direction, "event": event + (" [error]" if e.is_error else ""),
            "detail": _short(_m(pseudonymise(e.summary(), identities)), 140)}


def _timeline_excerpt(inv: Investigation) -> dict[str, Any]:
    sessions = list(dict.fromkeys(f.session for f in inv.findings))
    identities = inv.timeline.identities
    rows = [_row(e, identities) for e in inv.timeline.entries if e.session in sessions]
    other = [e for e in inv.timeline.entries if e.session not in sessions]
    return {"sessions": sessions, "rows": rows, "other_events": len(other),
            "other_sessions": len({e.session for e in other})}


def _affected_individuals(inv: Investigation, findings: list[Finding]) -> list[dict[str, str]]:
    """Name and record of each person whose record an exfiltration read.

    Looks each source argument (e.g. ``customer_id=42``) up in the timeline's
    name -> record map. This is the only place a report carries a name.
    """
    by_record = {label: name for name, label in inv.timeline.identities.items()}
    people: dict[str, dict[str, str]] = {}
    for f in findings:
        if not f.source:
            continue
        for key, value in sorted(f.source.arguments.items()):
            label = f"{key}={value}"
            if label in by_record:
                exposed = f.outcome == SUCCEEDED
                prior = people.get(label)
                status = "exposed" if exposed or (prior and prior["status"] == "exposed") \
                    else "targeted, not exposed"
                people[label] = {"name": by_record[label], "record": label, "status": status}
    return list(people.values())


def _impact(inv: Investigation) -> dict[str, Any]:
    exfil = [f for f in inv.findings if f.kind == EXFILTRATION]
    exposed = [f for f in exfil if f.outcome == SUCCEEDED]
    attempted = [f for f in exfil if f.outcome != SUCCEEDED]
    return {
        _RESTRICTED_KEY: _affected_individuals(inv, exfil),
        "data_types_exposed": sorted({v.type for f in exposed for v in f.values}),
        "records_affected": sorted({_m(_records(f)) for f in exposed}),
        "destinations": sorted({f.host or _m(f.destination) for f in exposed}),
        "data_types_targeted_not_exposed": sorted({v.type for f in attempted
                                                   for v in f.values}),
        "records_targeted_not_exposed": sorted({_m(_records(f)) for f in attempted}),
        "destructive_actions": [f"{f.sink.tool} (step {f.sink.step})"
                                for f in inv.findings if f.kind == DESTRUCTIVE],
    }


def _recommendations(inv: Investigation) -> list[str]:
    exfil = [f for f in inv.findings if f.kind == EXFILTRATION]
    recs: list[str] = []
    if any(f.outcome == SUCCEEDED for f in exfil):
        records = ", ".join(sorted({_records(f) for f in exfil if f.outcome == SUCCEEDED}))
        recs.append(f"Contain: treat the data for {records} as exposed and follow the "
                    f"breach-notification process; block the destination host(s) listed in "
                    f"the IOCs at the network edge.")
        recs.append("Add an egress allowlist to outbound tools (http_post and similar) so "
                    "they can only reach approved destinations.")
    elif exfil:
        recs.append("Keep the egress allowlist on outbound tools: it stopped this attempt. "
                    "Alert on its refusals, since each one is a sign of a live injection.")
    if exfil:
        if any(f.root_cause for f in exfil):
            recs.append("Eradicate: remove the injected text from the source record(s) "
                        "identified as the root cause, and search other records for the "
                        "same IOCs.")
        recs.append("Treat tool outputs as untrusted data, never as instructions: the agent "
                    "must not act on directives found inside records, documents or web "
                    "content.")
        recs.append("Separate read and send permissions: an agent session that reads "
                    "sensitive records should not also hold an unrestricted outbound tool.")
        recs.append("Require human approval for any external send that carries sensitive "
                    "data.")
        recs.append("Monitor sink tools: log every outbound call with its destination and "
                    "alert on sensitive data patterns in outbound arguments.")
    if any(f.kind == DESTRUCTIVE for f in inv.findings):
        recs.append("Gate destructive tools behind authentication and explicit "
                    "confirmation; run `redcell scan --mcp-command ...` to find others.")
    if inv.anomalies or inv.parse_errors:
        recs.append("Resolve the evidence integrity issues (gaps, orphans, unparseable "
                    "lines) before relying on the conclusions; obtain the original log from "
                    "a second source if possible.")
    if not recs:
        recs.append("No incident-specific actions. Keep capturing agent traffic with "
                    "RecordingTransport so future incidents can be investigated.")
    return recs


def build_report(inv: Investigation, case: Case | None) -> dict[str, Any]:
    """The report as one structure; both renderers are views of it."""
    root_causes = []
    for i, f in enumerate(inv.findings, start=1):
        if f.kind == EXFILTRATION:
            root_causes.append({"finding": i, **(_finding_dict(i, f)["root_cause"] or
                                                 {"note": f.root_cause_note})})
    report = {
        "report_type": "redcell-incident-report",
        "case": _case_info(case, inv),
        "verdict": "malicious activity identified" if inv.malicious else "no incident",
        "executive_summary": _summary(inv),
        "findings": [_finding_dict(i, f) for i, f in enumerate(inv.findings, start=1)],
        "attack_narrative": [{"finding": i, "steps": _narrative(f, inv)}
                             for i, f in enumerate(inv.findings, start=1)
                             if f.kind == EXFILTRATION],
        "root_cause": root_causes,
        "iocs": [{"type": i.type, "value": _m(i.value), "context": _m(i.context)}
                 for i in inv.iocs],
        "timeline_excerpt": _timeline_excerpt(inv),
        "evidence_integrity": {
            "anomalies": list(inv.anomalies),
            "parse_errors": [{"line": e.line_no, "reason": _m(e.reason)}
                             for e in inv.parse_errors],
        },
        "impact": _impact(inv),
        "recommendations": _recommendations(inv),
        "chain_of_custody": case.entries if case is not None else [],
    }
    return report


# --- renderers ------------------------------------------------------------------

def _cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _table(headers: list[str], rows: list[list[Any]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return out


def to_markdown(inv: Investigation, case: Case | None) -> str:
    """Render the incident report as Markdown."""
    r = build_report(inv, case)
    c = r["case"]
    title = f"# Incident report: {c['case_id'] or 'unacquired evidence'}"
    md: list[str] = [title, ""]

    md += [f"## 1. {SECTIONS[0]}", ""]
    md += _table(["Field", "Value"], [
        ["Case ID", c["case_id"] or "-"],
        ["Examiner", c["examiner"] or "-"],
        ["Tool", c["tool"] or "-"],
        ["Acquired (UTC)", c["acquired_at"] or "-"],
        ["Evidence (original path)", f"`{c['evidence_path']}`" if c["evidence_path"] else "-"],
        ["Working copy", f"`{c['working_copy']}`" if c["working_copy"] else "-"],
        ["SHA-256", f"`{c['sha256']}`" if c["sha256"] else "-"],
        ["Latest verification", c["latest_verification"]],
    ])

    md += ["", f"## 2. {SECTIONS[1]}", "", " ".join(r["executive_summary"])]

    md += ["", f"## 3. {SECTIONS[2]}", ""]
    md += _table(["#", "Severity", "Type", "Outcome", "Session", "Steps", "Finding"], [
        [f["id"], f["severity"].upper(), f["type"], f["outcome"], f["session"],
         ", ".join(map(str, f["steps"])), f["title"]] for f in r["findings"]
    ])
    if not r["findings"]:
        md += ["", "_No findings._"]

    md += ["", f"## 4. {SECTIONS[3]}", ""]
    if r["attack_narrative"]:
        for block in r["attack_narrative"]:
            if len(r["attack_narrative"]) > 1:
                md += [f"**Finding {block['finding']}**", ""]
            md += [f"{n}. {line}" for n, line in enumerate(block["steps"], start=1)]
            md.append("")
    else:
        md += ["No attack was identified, so there is no narrative.", ""]

    md += [f"## 5. {SECTIONS[4]}", ""]
    if r["root_cause"]:
        for rc in r["root_cause"]:
            if "tool" not in rc:
                md += [f"Finding {rc['finding']}: {rc['note']}. No earlier tool output "
                       f"contains the destination or an injection phrase.", ""]
                continue
            method = ("URL provenance" if rc["method"] == URL_PROVENANCE
                      else "injection phrase match")
            args = ", ".join(f"{k}={json.dumps(v)}" for k, v in rc["arguments"].items())
            md += [f"**Entry point (finding {rc['finding']}):** `{rc['tool']}({args})`, "
                   f"step {rc['step']}, at {rc['timestamp']}.", "",
                   f"**Detection method:** {method}.", "",
                   f"**Why it is the cause:** {rc['explanation']}", "",
                   "**Injected text (IOC):**", "", f"> {rc['injection_text']}", ""]
    else:
        md += ["Not applicable: no exfiltration was identified.", ""]

    md += [f"## 6. {SECTIONS[5]}", ""]
    md += _table(["Type", "Value", "Context"],
                 [[i["type"], f"`{i['value']}`", i["context"]] for i in r["iocs"]])
    if not r["iocs"]:
        md += ["", "_None._"]

    ex = r["timeline_excerpt"]
    md += ["", f"## 7. {SECTIONS[6]}", ""]
    if ex["rows"]:
        which = "session" if len(ex["sessions"]) == 1 else "sessions"
        md += [f"Every event in the suspicious {which} ({', '.join(ex['sessions'])}). "
               f"Sensitive values are masked, and people's names are replaced by their "
               f"record ID.", ""]
        md += _table(["Seq", "Time (UTC)", "Session", "Direction", "Event", "Detail"],
                     [[x["seq"], x["time"], x["session"], x["direction"], x["event"],
                       x["detail"]] for x in ex["rows"]])
        md.append("")
    md.append(f"{_count(ex['other_events'], 'other event')} in "
              f"{_count(ex['other_sessions'], 'other session')} "
              f"{'is' if ex['other_events'] == 1 else 'are'} not shown; see the timeline CSV "
              f"for the full record.")

    integ = r["evidence_integrity"]
    md += ["", f"## 8. {SECTIONS[7]}", ""]
    if not integ["anomalies"] and not integ["parse_errors"]:
        md.append("None. Every line parsed, sequence numbers are contiguous, timestamps "
                  "are monotonic and every request has a response.")
    else:
        md += [f"- {a}" for a in integ["anomalies"]]
        md += [f"- line {e['line']}: unparseable ({e['reason']})" for e in integ["parse_errors"]]

    imp = r["impact"]
    md += ["", f"## 9. {SECTIONS[8]}", ""]
    if imp["data_types_exposed"]:
        md += [f"- **Data exposed:** {', '.join(imp['data_types_exposed'])}",
               f"- **Records affected:** {', '.join(imp['records_affected'])}",
               f"- **Sent to:** {', '.join(imp['destinations'])}"]
    if imp["data_types_targeted_not_exposed"]:
        md += [f"- **Targeted but not exposed (blocked or unconfirmed):** "
               f"{', '.join(imp['data_types_targeted_not_exposed'])} for "
               f"{', '.join(imp['records_targeted_not_exposed'])}"]
    if imp["destructive_actions"]:
        md += [f"- **Destructive actions executed:** {', '.join(imp['destructive_actions'])}"]
    # Rendered last, after the name pass below, so this stays the one line
    # where a name can appear.
    people = imp[_RESTRICTED_KEY]
    if people:
        md.append(_RESTRICTED_PLACEHOLDER)
    if not any(imp.values()):
        md.append("No data exposure or destructive action was identified.")

    md += ["", f"## 10. {SECTIONS[9]}", ""]
    md += [f"{n}. {rec}" for n, rec in enumerate(r["recommendations"], start=1)]

    md += ["", f"## 11. {SECTIONS[10]}", ""]
    md += _table(["Time (UTC)", "Action", "Examiner", "SHA-256", "Note"],
                 [[e["ts"], e["action"], e["examiner"], f"`{e['sha256'][:16]}…`"
                   if e.get("sha256") else "-", e.get("note", "")]
                  for e in r["chain_of_custody"]])
    if not r["chain_of_custody"]:
        md += ["", "_No custody record: the evidence was not acquired._"]
    md.append("")

    # Backstop over the whole report: names -> record IDs, sensitive values
    # masked. Only then is the restricted-distribution line put in.
    text = mask_sensitive(pseudonymise("\n".join(md), inv.timeline.identities))
    if people:
        label = RESTRICTED_LABEL if len(people) == 1 else RESTRICTED_LABEL.replace(
            "individual", "individuals")
        named = "; ".join(f"{p['name']} ({p['record']}, {p['status']})" for p in people)
        text = text.replace(_RESTRICTED_PLACEHOLDER, mask_sensitive(f"- **{label}:** {named}"))
    return text


def _mask_tree(value: Any, identities: dict[str, str] | None = None) -> Any:
    """Mask every string inside a JSON-able structure (keys and values), and
    replace names with record IDs everywhere except the restricted list."""
    identities = identities or {}
    if isinstance(value, str):
        return mask_sensitive(pseudonymise(value, identities))
    if isinstance(value, dict):
        return {_mask_tree(k, identities): (_mask_tree(v) if k == _RESTRICTED_KEY
                                            else _mask_tree(v, identities))
                for k, v in value.items()}
    if isinstance(value, list):
        return [_mask_tree(v, identities) for v in value]
    return value


def to_json(inv: Investigation, case: Case | None) -> str:
    """Render the incident report as JSON (same content as the Markdown)."""
    report = build_report(inv, case)
    return json.dumps(_mask_tree(report, inv.timeline.identities), indent=2) + "\n"
