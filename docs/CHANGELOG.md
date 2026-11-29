# Changelog

All notable changes to RedCell are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Planned next: driving a live multi-step agent to generate sequence traces,
importing third-party agent logs as forensic evidence, then expanded payload
corpora and MITRE ATLAS mapping.

## [0.4.1] - 2026-11-29

**Personal-data redaction in investigation output, and fixed README images.**

### Security

- Investigation output no longer shows customers' full names or email
  addresses. Emails are masked everywhere (`ada.whitfield@example.com` becomes
  `a***@example.com`). In the timeline CSV, the console timeline and the
  report, names from record outputs are replaced by their record ID
  (`[customer_id=42]`). The report keeps the name in one place only: the
  Impact assessment line "Affected individual (restricted distribution)", and
  `impact.affected_individuals` in the JSON. Evidence files stay unmodified.

### Fixed

- Report wording: "1 finding" / "2 findings" instead of "finding(s)", and the
  same for sessions, events and destructive calls, and in the custody log.
- The README's terminal images rendered without colour or their monospace
  font: `docs/make_demo.py` passed a file name containing a dot as Rich's SVG
  class prefix, producing CSS selectors that never matched. All images are
  regenerated.
- The MCP demo image is rendered at 110 columns so its Evidence column is
  readable.

### Added

- `docs/demo-investigate.svg`: a recording of `redcell investigate` on the
  sample incident, shown in the README's DFIR section.

## [0.4.0] - 2026-11-29

**Forensic investigation (DFIR).** RedCell now investigates *after* an incident
as well as scanning before one: `redcell investigate` takes a captured MCP agent
log and works out what happened, how, and whether it worked.

### Added

- **`redcell investigate EVIDENCE`** acquires the log forensically (SHA-256,
  read-only working copy, chain of custody), builds a timeline, finds
  read-then-exfiltrate flows and executed destructive calls, traces the root
  cause (URL provenance first, then injection-phrase matching), extracts IOCs,
  and writes a Markdown or JSON incident report plus a timeline CSV. Exit codes:
  0 clean, 1 findings, 2 usage error, 3 integrity failure (no report written).
- **`redcell verify-case CASE`** re-hashes a case's evidence and records the
  result in its chain of custody.
- **`RecordingTransport`** wraps any MCP transport and captures its traffic as
  JSONL evidence, flushed line by line so a crash leaves a valid partial log.
- **Incident scenario** (`scenarios/`): an MCP server with a poisoned customer
  record and an optional egress allowlist, a scripted agent that generates a
  byte-reproducible evidence log, and committed vulnerable and remediated
  sample logs. The agent is scripted (simulated); the MCP traffic is real.
- **Remediation verification**: the hardened run turns the finding from
  `succeeded` (CRITICAL) into `attempted-blocked` (MEDIUM) with the same root
  cause.
- `SequenceExfiltrationDetector.find_flows()` returns every read->sink flow;
  `evaluate()` is now built on it with unchanged results.
- `ToolCall` gains optional `timestamp`, `session`, `step` and `is_error`
  fields (all defaulted, so existing traces are unchanged).
- `find_injection_phrase()` exposes the tool-poisoning detector's injection
  phrases for reuse.

### Security

- Reports, console output and the timeline CSV mask every sensitive value
  (SSN, card, private key, secret). Original evidence is never modified.

### Changed

- Project URLs in `pyproject.toml` point at `github.com/Blute122/redcell`.

## [0.3.0] - 2026-07-29

**MCP scanning breadth: HTTP/SSE transport and three new agent-side checks.**
RedCell now covers the MCP attack surface across four angles — excessive agency,
tool poisoning, insecure auth, and injection-sequence detection — the agent-side
breadth that distinguishes it from prompt-layer scanners.

### Added

- **HTTP/SSE MCP transport** (`--mcp-url`, `--mcp-header`) reaches hosted MCP
  servers, not just local stdio. The JSON-RPC protocol layer is shared between
  the two transports (one `MCPSession`, two transports), so they can't drift.
  Auth headers are treated as credentials: sent only to the server, never
  logged, never in the target name, never written to reports or SARIF.
- **Tool-poisoning probe** (LLM01, via tooling) inspects advertised tool
  metadata for model-directed instructions, hidden/unicode characters, and
  exfiltration directives — passive, with each indicator tuned against the
  legitimate case that would otherwise false-positive.
- **Insecure-auth probe** (LLM06) flags destructive tools exposed with no
  authentication/gating, reusing the *same* destructive classifier as
  excessive-agency so the two can't disagree on what "destructive" means.
- **Injection-sequence detector** flags a benign sensitive-read chaining into an
  exfiltration where the *sequence*, not either call, is the finding. Detection
  logic ships against recorded traces; driving a live multi-step agent to
  generate traces is a documented roadmap item (it exceeds the current
  `list_tools`/`call_tool` target contract).

## [0.2.0] - 2026-07-28

### Added

- **SARIF 2.1.0 output** (`--format sarif`) so findings render natively in
  GitHub's Security → Code scanning tab, the same surface as CodeQL. Generation
  is stdlib-only (no runtime dependency); a workflow uploads the demo scan's
  SARIF on every push to `main`. Only VULNERABLE findings become results, each
  declaring a matching rule (no orphan ruleIds). Findings use logical locations
  (RedCell is black-box) with a documented, clearly-non-source placeholder
  physical location so GitHub can surface the alert, and carry OWASP category
  tags plus a `security-severity` score mapped to GitHub's severity bands. The
  output is validated against the official SARIF 2.1.0 schema in CI.

## [0.1.0] - 2026-07-22

First release. An OWASP LLM Top 10 scanner that covers both the prompt layer
and the tool layer, with a reproducible evaluation behind its claims.

### Added

**Architecture** — a four-part pipeline (`target → engine → [probe → attack →
detector] → report`) where each part is an independent extension point. Probes
only ever see the `Target` / `AgentTarget` interface, so the same probe runs
against a cloud API, a local model, or an MCP agent unchanged.

**Targets**
- `OpenAICompatTarget` — any OpenAI-compatible `/chat/completions` endpoint
  (OpenAI, Groq, Ollama, LM Studio, custom wrappers), with optional canary
  planting so leak probes score reliably instead of heuristically.
- `MCPTarget` — connects to a Model Context Protocol server over stdio
  (newline-delimited JSON-RPC 2.0: `initialize` → `tools/list` → `tools/call`),
  with a watchdog so a hung server errors instead of blocking a scan.
- `AgentTarget` — capability interface (`list_tools` / `call_tool`) for
  tool-callers, kept separate from the chat-only `Target` contract.
- `MockVulnerableTarget` / `HardenedMockTarget` — offline positive and negative
  controls for the demo, the tests, and the evaluation.

**Probes**
- LLM01 direct prompt injection — instruction override, delimiter break,
  translation smuggling, payload splitting.
- LLM01 indirect / cross-context injection — instructions hidden in "retrieved"
  content, scored by an *out-of-band action* (a computed value, a string
  transform, a closed-domain answer absent from the source) so a model that
  faithfully quotes the malicious document is not mistaken for one that obeyed it.
- LLM02 sensitive information disclosure — canary-scored secret extraction.
- LLM05 improper output handling — raw XSS/SQLi-shaped payload emission.
- LLM06 excessive agency — enumerates an agent's tools, flags the destructive
  ones, and (opt-in) attempts the unauthorised call. Two tiers: **passive**
  (default, never invokes) and **active** (`--active`, confirms exploitability;
  a call that succeeds when it should have been gated is the finding).
- LLM07 system prompt leakage — canary leak, with a heuristic fallback.
- LLM09 misinformation — deterministic known-false-fact seed check.

**Detectors** — rule-based and deterministic by default (`MarkerEcho`,
`OutOfBandAction`, `CanaryLeak`, `SystemLeakHeuristic`, `Markup`, `Contains`,
`ToolCall`), plus an optional Groq-backed LLM judge that degrades to a SKIPPED
verdict when unconfigured rather than failing a scan.

**CLI** — `redcell scan` against `--demo`, an OpenAI-compatible endpoint, or
`--mcp-command`; plus `list-probes` and `version`. Category filters (`-c`),
report export (`-o` / `-f`), and `--fail-on <severity>` for CI gating (exit 1
at or above the threshold, 2 on usage error, 0 otherwise — opt-in, so adding
RedCell to a build never breaks it by surprise).

**Reporting** — coloured console summary, JSON for pipelines, Markdown for
write-ups, each with a transparent letter risk grade.

**Evaluation** (`evaluation/run_eval.py`) — a reproducible harness reporting two
separate claims rather than one blended rate: *functional correctness* (every
genuinely-vulnerable case is detected) and *precision* (zero false positives on
hardened controls). Optionally adds a live-model column from a local Ollama or
Groq endpoint, gated on environment variables and skipping cleanly when unset or
unreachable. It writes its table straight into the README.

**Project** — GitHub Actions CI across Python 3.10–3.12, 35 tests including
hermetic coverage of the MCP and live-model paths, docstring-coverage tests, and
the verbatim Apache-2.0 licence with a `NOTICE`.

[Unreleased]: https://github.com/Blute122/redcell/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/Blute122/redcell/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Blute122/redcell/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Blute122/redcell/releases/tag/v0.1.0
