"""Post-incident forensics for MCP agents (``redcell investigate``).

RedCell's scanner finds weaknesses *before* an incident. This package works out
*after* one what happened, from a captured MCP agent log (the evidence):

    evidence.py   event schema + JSONL loader (never crashes, never drops lines)
    recorder.py   RecordingTransport: capture live MCP traffic as evidence
    custody.py    hashing, read-only acquisition, chain of custody, verification
    redaction.py  masking of sensitive values in every output
    timeline.py   request/response pairing -> ordered timeline, anomalies, CSV
    analysis.py   exfiltration flows, root cause, destructive calls, IOCs
    report.py     markdown + JSON incident report

Two rules hold throughout: the original evidence file is never modified (work
happens on an acquired, read-only copy), and sensitive values are always masked
in anything this package writes or prints.

This package is neither a probe nor a target, so it imports no network code.
"""
