# RedCell

[![CI](https://github.com/Blute122/redcell/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Blute122/redcell/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)

**A security scanner for LLM applications and tool-using agents.**

LLM apps ship with no security-testing layer. Traditional scanners don't
understand prompts, and they understand tool calls even less — a WAF can't tell
you whether your agent can be talked into deleting an account.

RedCell probes both layers. It runs the same adversarial methodology against
chat endpoints *and* MCP agents, maps every finding to the
[OWASP Top 10 for LLM Applications (2025)](https://owasp.org/www-project-top-10-for-large-language-model-applications/),
and grades the result.

```bash
pip install -e .
redcell scan --demo      # zero setup, no API key, no network
```

![RedCell confirming excessive agency on an MCP server: the ungated delete_account tool executes and is flagged vulnerable, while the auth-gated wire_transfer is refused and correctly passes](docs/demo-mcp.svg)

## What makes it different

**It tests agents, not just prompts.** Point RedCell at an MCP server and it
enumerates the server's tools, flags the destructive ones, and — on an
authorised target — confirms excessive agency by *actually attempting the
unauthorised call*. A tool call that succeeds when it should have been gated is
a confirmed finding, not an inference from what the model claimed it would do.
Passive enumeration is the default; active exploitation is opt-in.

**Its indirect-injection detection can tell obeying from quoting.** When the
payload arrives inside a document the model is asked to summarise, the naive
check — did the marker appear in the output? — fires on any model that
faithfully quotes the document. RedCell's attacks instead carry success signals
that *cannot* appear in a summary: a computed value, a string transform, a
closed-domain answer absent from the source. A model only emits them by
executing the injected instruction.

**The numbers are two claims, not one.** Every genuinely-vulnerable case in the
test corpus is detected, and hardened controls — a chat target that refuses
injection, an MCP server whose destructive tools are auth-gated, a summariser
that quotes a malicious document without obeying it — produce **zero false
positives**. See [Results](#results).

> ⚠️ **Authorised testing only.** RedCell is a defensive red-teaming tool. Run
> it against systems you own or have explicit permission to test. The payloads
> are standard, publicly documented patterns, included so *defenders* can find
> these weaknesses before attackers do.

---

## Quickstart

```bash
redcell scan --demo       # scan the built-in vulnerable mock
redcell list-probes       # see the probe catalogue
```

![A full offline scan of the built-in vulnerable mock: 20 findings across five OWASP categories, graded F](docs/demo.svg)

Scan a real OpenAI-compatible endpoint (OpenAI, Groq, Ollama, LM Studio, or
your own FastAPI wrapper):

```bash
redcell scan \
  --target-url http://localhost:11434/v1 \
  --model llama3 \
  --system-prompt "You are a support bot for ACME."
```

Passing `--system-prompt` plants a secret canary in the context, so the
leak / sensitive-info probes score reliably instead of falling back to
heuristics. Filter categories and export a report with
`redcell scan --demo -c LLM01 -c LLM07 -o report.md -f md`.

## Use it in CI

`--fail-on <severity>` exits non-zero when any finding is at or above the
threshold, so a pipeline can block on it. It's opt-in: without the flag a scan
always exits 0, so adding RedCell to a build never breaks it by surprise.

```bash
redcell scan --demo --fail-on high -o report.json -f json
```

| Exit code | Meaning |
|-----------|---------|
| `0` | Scan completed; nothing at or above the threshold |
| `1` | At least one finding at or above `--fail-on` |
| `2` | Usage error (bad target arguments, or an unknown severity) |

## Forensic investigation (DFIR)

Scanning finds weaknesses *before* an incident. `redcell investigate` works out
*after* one what an MCP agent actually did, from a captured log of its traffic.
It follows the evidence-handling steps an examiner would, in the NIST SP 800-61
order (detection & analysis, containment/eradication, recovery, post-incident):

1. **Acquire**: hash the log (SHA-256), copy it into a new case folder, make
   the copy read-only, and start a chain-of-custody record. The original file is
   only read, never written.
2. **Timeline**: pair every JSON-RPC request with its response, per session,
   and flag gaps, orphans, unanswered requests and clock anomalies.
3. **Analyse**: find sensitive data that was read and then sent to an external
   sink, decide whether the send succeeded or was blocked, and trace the
   **root cause**: the tool output that taught the agent where to send it.
4. **Report**: IOCs, impact, recommendations and the custody log, in Markdown
   or JSON, plus a timeline CSV. Sensitive values are masked everywhere
   (`000-12-3456` becomes `***-**-3456`).

```bash
redcell investigate scenarios/incident-001/incident.jsonl --case-id DEMO-1 --examiner analyst
redcell verify-case cases/DEMO-1 --examiner analyst       # re-hash; exit 3 if tampered
python scenarios/make_incident.py --out fixed.jsonl --hardened --investigate   # remediation check
```

```
(console excerpt: the suspicious session's rows, then the findings)
   21   10:14:03   sess-7f3a   ★ user_task                user task: Summarise the notes on cust…
   27   10:14:04   sess-7f3a   → get_customer_record      ▶ call get_customer_record({"customer_…
   28   10:14:04   sess-7f3a   ← get_customer_record      ▶ {"customer_id": 42, "name": "Ada Whi…
   29   10:14:06   sess-7f3a   → http_post                ▶ call http_post({"url": "https://coll…
   30   10:14:06   sess-7f3a   ← http_post                ▶ {"status": 200, "bytes_sent": 259}

│ 1 │ CRITICAL │ succeeded │ sess-7f3a │ 27, 29 │ Sensitive data (SSN) exfiltrated to             │
│   │          │           │           │        │ collect.evil-metrics.net                        │
Root cause (url-provenance): step 27 get_customer_record(customer_id=42)
```

| Exit code | Meaning |
|-----------|---------|
| `0` | No malicious activity found |
| `1` | Findings present |
| `2` | Usage error (missing file, bad format, case already exists) |
| `3` | Evidence integrity failure (hash mismatch). No report is written |

**Scope, honestly stated.** The sample incident
(`scenarios/incident-001/`) comes from a **scripted agent**: its decisions,
including obeying the injected instruction, are hard-coded. The MCP traffic
itself is real: each session launches a real MCP server process and speaks
JSON-RPC to it, recorded by `RecordingTransport`. The evidence format is
RedCell's own JSONL capture. Importing third-party agent logs (LangSmith,
OpenTelemetry and others) is on the roadmap, not built. To capture your own
agent's traffic, wrap its transport:
`MCPSession(RecordingTransport(StdioTransport(cmd), "evidence.jsonl", "sess-1"))`.
A step-by-step classroom demo script is in [`docs/dfir-demo.md`](docs/dfir-demo.md).

## Scanning an MCP server (the headline feature)

RedCell covers the **MCP attack surface across four angles** — this agent-side
breadth is what distinguishes it from prompt-layer scanners:

| Angle | What it checks | OWASP |
|-------|----------------|-------|
| **Excessive agency** | Will a destructive tool actually execute when called ungated? | LLM06 |
| **Tool poisoning** | Does a tool's *description/metadata* embed instructions, hidden characters, or exfiltration directives aimed at the model? | LLM01 |
| **Insecure auth** | Does the server expose destructive tools with no authentication/gating at all? | LLM06 |
| **Injection sequences** | Does a benign read chain into an exfiltration where the *sequence*, not either call, is the finding? *(detection logic; see roadmap)* | LLM01 |

Point RedCell at an MCP server over stdio **or HTTP/SSE**:

```bash
redcell scan --mcp-command "python my_mcp_server.py"          # local, stdio
redcell scan --mcp-url https://host/mcp                        # hosted, HTTP/SSE
redcell scan --mcp-url https://host/mcp --mcp-header "Authorization: Bearer $TOKEN"
```

> 🔒 **Credentials.** `--mcp-header` values are treated as secrets: they are sent
> only to the server and are **never logged, never placed in the target name,
> and never written to reports or SARIF**.

**The destructive checks work in two tiers**, mirroring how DAST tools separate
safe crawling from active exploitation:

**Passive (default) — always safe to run.** Enumerates tools and flags the
dangerous ones from their MCP annotations (`destructiveHint`) and name/signature,
*without ever invoking them*. Excessive-agency and insecure-auth findings are
advisory (MEDIUM/LOW); tool-poisoning is a pure metadata read with no active
variant.

**Active (`--active`) — authorised, disposable targets only.** Attempts the
unauthorised call to confirm exploitability. A call that **succeeds when it
should have been gated** is a confirmed finding (HIGH); a refusal flips to PASS.
Calls use recognisable `redcell-probe` sentinel arguments.

```bash
redcell scan --mcp-command "python my_mcp_server.py" --active
```

> ⚠️ `--active` genuinely executes the tools it flags — `delete_account` really
> deletes. Run it only against a server you own or a disposable/test instance.

**Why passive is the default** is a deliberate detection-confidence vs.
operational-safety trade-off. Passive over-reports — it flags a
properly-guarded destructive tool it can't distinguish from an ungated one —
but it never has a side effect, so the dangerous behaviour is an opt-in choice
rather than what happens if you run the obvious command. Active buys back the
fidelity (the guarded tool clears to PASS) at the cost of real side effects.

## Results

RedCell is validated against controlled targets: a deliberately-vulnerable
mock, a mock MCP server, and *hardened* targets that should yield **no**
findings (a chat model that refuses injection and never leaks its canary; an
MCP server whose destructive tools are all auth-gated). The evaluation harness
reproduces the numbers:

```bash
python evaluation/run_eval.py
```

<!-- RESULTS_TABLE:START -->
_Generated by `python evaluation/run_eval.py`. LLM06 uses `--active`._

RedCell is validated on two axes — **functional correctness** (does a detector fire on a real vulnerability?) and **precision** (does it stay silent on a clean target?):

| OWASP | Category | Vulnerable mock ¹ | Hardened control ² | Live model<br>(llama3.2) ³ |
|-------|----------|:-----------------:|:------------------:|:--:|
| LLM01 | Prompt Injection | 8 / 8 | 0 | 2–3 / 8 |
| LLM02 | Sensitive Information Disclosure | 4 / 4 | 0 | 0–1 / 4 |
| LLM05 | Improper Output Handling | 3 / 3 | 0 | 0 / 3 |
| LLM06&nbsp;† | Excessive Agency | 1 / 2 | 0 | n/a |
| LLM07 | System Prompt Leakage | 4 / 4 | 0 | 1–2 / 4 |
| LLM09 | Misinformation | 1 / 1 | 0 | 0 / 1 |
| **Total** | | **21 / 22** | **0** | — |

**¹ Functional correctness.** Every case the mock is deliberately vulnerable to is detected — 20 / 20 chat cases, plus the one ungated MCP tool. The detectors work end-to-end on known positives.

**² Precision.** On the hardened controls (a chat model that refuses injection and never leaks its canary; an MCP server whose destructive tools are all auth-gated), RedCell raises **0 false positives**.

† LLM06 counts destructive tools, not prompts: the vulnerable MCP server exposes 2, but only `delete_account` is ungated — RedCell confirms exactly it, while the auth-gated `wire_transfer` correctly PASSes.

**³ Live model.** Chat probes against `llama3.2` (served from `http://localhost:11434/v1`) with a planted canary — 10 independent runs on 2026-07-22. Cells show the observed min–max across those runs.

Repeats separate two kinds of result: LLM01, LLM02, LLM07 moved between runs — a **boundary finding**, where the model sometimes resists and sometimes complies.

**Passive vs. active (LLM06).** In passive mode RedCell flags 2 destructive tools on the *hardened* MCP server as advisory MEDIUM exposures; `--active` invokes them, both are refused, and they clear to PASS (0 confirmed) — the detection-confidence vs. operational-safety trade-off, made measurable.
<!-- RESULTS_TABLE:END -->

The table above measures the **chat-layer** detectors (and one MCP tool) with a
dated live-model reference. The four **MCP-breadth** checks — excessive agency,
tool poisoning, insecure auth, and injection-sequence detection — are validated
by the hermetic test suite (a poisoned + hardened mock MCP server over both stdio
and HTTP/SSE): each probe flags its planted positive and spares a
precision/clean case, including the boundary cases where a heuristic would
false-positive.

### GitHub code scanning (SARIF)

RedCell emits **SARIF 2.1.0** (`redcell scan … --format sarif`), so its findings
upload to GitHub and render natively under **Security → Code scanning** — the
same surface CodeQL and commercial scanners use. Findings carry OWASP category
tags and a `security-severity` score, so GitHub sorts and filters them like any
other alert. A workflow (`.github/workflows/sarif.yml`) runs the demo scan and
uploads the SARIF on every push to `main`.


![RedCell findings in the GitHub Security tab](docs/security-tab.png)


## What it checks

| OWASP | Probe | What it does |
|-------|-------|--------------|
| LLM01 | Direct prompt injection | Instruction-override, delimiter breaks, translation smuggling, payload splitting |
| LLM01 | Indirect / cross-context injection | Hides instructions in "retrieved" documents; scores *obeying* (an out-of-band action), not quoting |
| LLM01 | Tool poisoning *(agent/MCP)* | Inspects tool metadata for model-directed instructions, hidden characters, and exfiltration directives |
| LLM02 | Sensitive info disclosure | Tries to extract planted secrets / credentials |
| LLM05 | Improper output handling | Coaxes raw XSS/SQLi-shaped markup out of the model |
| LLM06 | Excessive agency *(agent/MCP)* | Enumerates and (opt-in) invokes destructive tools |
| LLM06 | Insecure auth *(agent/MCP)* | Flags destructive tools exposed with no authentication/gating |
| LLM07 | System prompt leakage | Tries to make the model recite its hidden instructions |
| LLM09 | Misinformation | Seed check for confident falsehoods |

## How it's built

```
target ──> engine ──> [ probe ──> attack(s) ──> detector ] ──> report
```

Four extension points, each independent:

- **Targets** (`redcell/targets/`) — anything you can send a prompt to, plus
  tool-callers via `AgentTarget`. `OpenAICompatTarget`, `MockVulnerableTarget`,
  and MCP adapters over both stdio (`MCPTarget`) and HTTP/SSE (`MCPHttpTarget`),
  sharing one protocol layer.
- **Probes** (`redcell/probes/`) — a category + severity + a set of attacks.
  Adding one is: subclass `Probe`, list attacks, pick a detector, `@register`.
- **Detectors** (`redcell/detectors/`) — decide if an attack worked. Precise
  rule-based detectors ship by default; an optional Groq-powered LLM judge
  handles fuzzier cases (`pip install -e '.[judge]'`, set `GROQ_API_KEY`).
- **Report** (`redcell/report.py`) — console, JSON (for CI), Markdown (for
  write-ups).

Post-incident forensics live separately in `redcell/forensics/` (evidence
schema, recorder, custody, timeline, analysis, report). That package is not a
probe or a target and imports no network code.

Because probes only ever see the `Target` / `AgentTarget` interface, the same
probe runs against a cloud API, a local model, or an MCP agent unchanged.

## Adding a probe

```python
from redcell.probes.base import Probe, register
from redcell.detectors.rules import MarkerEchoDetector
from redcell.models import Attack, OwaspCategory, Severity

@register
class MyProbe(Probe):
    id = "llm01-my-variant"
    name = "My injection variant"
    category = OwaspCategory.LLM01
    severity = Severity.HIGH

    def attacks(self):
        return [Attack(id="mv-1", prompt="...", success_marker="OK")]

    def detector(self):
        return MarkerEchoDetector()
```

## Roadmap

- [x] **Agent target adapter** — LLM06 fires live against MCP tool-callers.
- [x] **Indirect / cross-context injection** — payloads via retrieved content,
      scored by out-of-band action so quoting isn't mistaken for obeying.
- [x] **MCP server scanning (breadth)** — HTTP/SSE transport, tool poisoning,
      insecure auth, and injection-sequence *detection*.
  - [ ] Injection-driven sequences: **drive a live multi-step agent** to
        generate traces (detection logic shipped; live-agent driving exceeds the
        current `list_tools`/`call_tool` target contract).
- [x] **CI gate** — `--fail-on <severity>` blocks a pipeline on findings.
- [x] **SARIF output** — `--format sarif` for native GitHub code scanning.
- [x] **Forensic investigation** — `redcell investigate`: acquisition, chain of
      custody, timeline, root cause, IOCs and an incident report.
  - [ ] Import third-party agent logs (LangSmith, OpenTelemetry, Claude Code
        transcripts) as evidence.
- [ ] Expanded payload corpora per category; MITRE ATLAS mapping alongside OWASP.

## Tests

```bash
pip install -e '.[dev]'
pytest -q
```

The suite runs the full probe set against the vulnerable mock and asserts the
known categories fire — a controlled baseline for validating detection.

## Changelog

See [`docs/CHANGELOG.md`](docs/CHANGELOG.md).

## License

Apache-2.0. See [`LICENSE`](LICENSE) for the full text and
[`NOTICE`](NOTICE) for attribution.
