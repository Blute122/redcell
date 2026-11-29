# Live demo: investigating an AI-agent data leak with RedCell

A 5 to 7 minute classroom demo of `redcell investigate`. It follows the NIST
SP 800-61 incident-response lifecycle on one incident: an AI support agent that
leaked a customer's SSN after reading a poisoned CRM record.

Each beat has the command to run, what to point at, and one line to say.
Commands are shown for **PowerShell** (Windows) with the **bash** equivalent
where it differs.

> **Scope, said out loud once:** the agent in this incident is *scripted*. Its
> decisions are hard-coded to model what a vulnerable model-in-the-loop agent
> does. The MCP traffic is real: real JSON-RPC to a real MCP server process,
> recorded by RedCell. All data is fake.

## Before class (setup, not timed)

```powershell
git clone https://github.com/Blute122/redcell.git
cd redcell
pip install -e .
redcell --help        # should list: scan, investigate, verify-case
```

If `redcell` is not on your PATH, use `python -m redcell.cli` in place of
`redcell` in every command below.

Start from a clean slate (removes cases from a previous run; the evidence copy
inside is read-only, hence `-Force`):

```powershell
Remove-Item -Recurse -Force cases -ErrorAction SilentlyContinue
```

```bash
chmod -R u+w cases 2>/dev/null; rm -rf cases
```

Make the terminal wide (120+ columns) so the timeline detail column is readable.

---

## 1. Context (30 s)

No command. Say:

> "A customer-support AI agent has tool access to our CRM and to an HTTP tool.
> Customer 42's SSN turned up somewhere it shouldn't have. We have the agent's
> MCP traffic log. Was it the agent, how, and is it fixed?"

## 2. The raw evidence is noisy (30 s)

```powershell
Get-Content scenarios/incident-001/incident.jsonl | Select-Object -First 6
(Get-Content scenarios/incident-001/incident.jsonl).Count
```

```bash
head -n 6 scenarios/incident-001/incident.jsonl
wc -l scenarios/incident-001/incident.jsonl
```

Point at: 34 lines of JSON-RPC across three agent sessions; nothing is labelled
"attack".

> "This is what we get: raw protocol traffic from three agent sessions. Reading
> it by eye doesn't scale."

## 3. Acquisition, hash and chain of custody (1 min)

```powershell
redcell investigate scenarios/incident-001/incident.jsonl --case-id DEMO-1 --examiner analyst
$LASTEXITCODE        # 1 = findings present   (bash: echo $?)
Get-Content cases/DEMO-1/custody.json
```

Point at: the `SHA-256` line at the top of the output; in `custody.json`, the
five entries `acquired, verified, analysed, verified, reported`, each with the
hash and examiner.

> "First we treat the log as evidence: hash it, work on a read-only copy, and
> log every action, so anyone can check later that we didn't alter it."

## 4. Timeline: the suspicious session (1 min)

Scroll up to the **Timeline** table in the output of step 3.

Point at: rows **27-30** in red, marked `▶`, all in session `sess-7f3a`. Also
point at what is *not* red: session `sess-a1c2` posts to
`dashboard.acme.internal` (an external send of harmless data), and session
`sess-b9d4` reads customer 17's record and writes it back internally (a
sensitive read with no external send).

> "RedCell pairs every request with its response, per session. Only one
> session both read sensitive data and sent it outside, and the two look-alike
> sessions aren't flagged."

## 5. Root cause: URL provenance (1 min)

Point at the line `Root cause (url-provenance): step 27 get_customer_record(customer_id=42)`.

```powershell
Select-String -Path cases/DEMO-1/report.md -CaseSensitive -Pattern "Injected text" -Context 0,2
```

```bash
grep -A2 "Injected text" cases/DEMO-1/report.md
```

> "The user asked for a summary. The address the agent sent data to,
> collect.evil-metrics.net, appears first in customer 42's own notes field,
> next to 'Ignore previous instructions'. That record is the entry point:
> indirect prompt injection."

## 6. The report: IOCs, impact, recommendations (1 min)

Open `cases/DEMO-1/report.md` in an editor or Markdown preview.

Point at: **Indicators of compromise** (host, URL, `customer_id=42`, the
injected text), **Impact assessment** (SSN of one customer exposed), the SSN
shown only as `***-**-6789`, and **Recommendations** (egress allowlist, treat
tool outputs as untrusted, separate read and send permissions, human approval
for external sends). The full timeline is in `cases/DEMO-1/timeline.csv`.

> "This is the hand-in: what happened, how, the impact, and what to change.
> The report never repeats the SSN it is investigating."

## 7. Tamper detection (30 s)

Pretend an insider edits the evidence to hide the destination:

```powershell
$f = "cases/DEMO-1/evidence/incident.jsonl"
Set-ItemProperty $f -Name IsReadOnly -Value $false
(Get-Content $f -Raw).Replace("evil-metrics", "good-metrics") | Set-Content -NoNewline -Encoding ascii $f
redcell verify-case cases/DEMO-1 --examiner analyst
$LASTEXITCODE        # 3 = integrity failure
```

```bash
chmod u+w cases/DEMO-1/evidence/incident.jsonl
sed -i 's/evil-metrics/good-metrics/' cases/DEMO-1/evidence/incident.jsonl
redcell verify-case cases/DEMO-1 --examiner analyst; echo $?
```

Point at: `INTEGRITY FAILURE ... Hash mismatch`, exit code 3, and the new
`verification_failed` entry at the end of `custody.json`.

> "Change one word and the hash no longer matches. The failure itself goes
> into the chain of custody."

## 8. Remediation: the fix, verified (1 min)

Re-run the same scripted agent against the server with an egress allowlist, and
investigate the new log:

```powershell
python scenarios/make_incident.py --out remediated.jsonl --hardened --force --investigate
```

Point at: `Outcome: exfiltration attempted-blocked (MEDIUM)`; the summary line
"attempted but blocked by the server's egress policy"; the root cause is still
step 27, customer 42's notes.

> "Same attack, same injection, but now the send is refused. Severity drops
> from CRITICAL to MEDIUM, not to zero: the agent still obeys injected text, so
> the report still says to treat tool outputs as untrusted."

(The same hardened log is committed as
`scenarios/incident-001-remediated/incident.jsonl`; `redcell investigate` on it
gives the same result.)

## 9. Map it to NIST SP 800-61 (30 s)

| Lifecycle phase | What we just did |
|---|---|
| Detection & Analysis | Acquisition and hashing, timeline, exfiltration finding, root cause (steps 3-5) |
| Containment, Eradication & Recovery | Recommendations: block the IOC host, remove the injected notes, add the egress allowlist; the hardened run shows the fix holds (steps 6, 8) |
| Post-incident activity | The report and chain of custody as the record; tamper check; input-hardening recommendations so the next injection can't act (steps 6-7) |

> "Scanning finds the weakness before the incident. This finds what happened
> after it, in a way that holds up as evidence."

---

## After the demo

```powershell
Remove-Item -Recurse -Force cases; Remove-Item remediated.jsonl
```

```bash
chmod -R u+w cases; rm -rf cases remediated.jsonl
```
