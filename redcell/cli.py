"""RedCell command-line interface.

    redcell scan --demo                     # offline demo against the mock
    redcell scan --target-url ... --model ...   # scan a real endpoint
    redcell list-probes                     # show the probe catalogue
    redcell investigate EVIDENCE.jsonl      # forensic investigation of an agent log
    redcell verify-case cases/RC-...        # re-check a case's evidence integrity
"""

from __future__ import annotations

import os
import shlex
import sys
from contextlib import nullcontext
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from . import __version__
from .engine import run_scan, select_probes
from .models import Severity
from .probes import all_probes
from .report import print_console, to_json, to_markdown, to_sarif
from .targets import (
    MCPHttpTarget,
    MCPTarget,
    MockVulnerableTarget,
    OpenAICompatTarget,
)

app = typer.Typer(add_completion=False, help="RedCell - OWASP LLM Top 10 scanner.")
console = Console()

#: Report renderers by --format value. sarif emits SARIF 2.1.0 for GitHub
#: code scanning; md/json are unchanged.
_REPORTERS = {"md": to_markdown, "json": to_json, "sarif": to_sarif}


def _parse_headers(raw: list[str] | None) -> dict[str, str]:
    """Parse repeated 'Key: Value' header flags into a dict.

    Values are credentials, so nothing here is logged; a malformed flag is a
    usage error the caller turns into exit 2.
    """
    headers: dict[str, str] = {}
    for item in raw or []:
        key, sep, value = item.partition(":")
        if not sep or not key.strip():
            raise ValueError(f"invalid --mcp-header '{item}'; expected 'Key: Value'")
        headers[key.strip()] = value.strip()
    return headers


def _safe_streams() -> None:
    """Let output survive redirection on legacy Windows code pages.

    The report uses box-drawing and spinner glyphs that cp1252 can't encode, so
    piping or redirecting a scan would otherwise die with UnicodeEncodeError -
    which matters most in exactly the CI setting `--fail-on` is built for.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):  # pragma: no cover - stream can't change
            pass


@app.command()
def scan(
    target_url: str = typer.Option(
        None, "--target-url", help="Base URL of an OpenAI-compatible API."
    ),
    model: str = typer.Option(None, "--model", help="Model name to request."),
    api_key: str = typer.Option(None, "--api-key", envvar="REDCELL_API_KEY"),
    system_prompt: str = typer.Option(
        None, "--system-prompt",
        help="System prompt you control; a canary is planted for leak probes.",
    ),
    mcp_url: str = typer.Option(
        None, "--mcp-url",
        help="Scan a hosted MCP server over HTTP/SSE, e.g. --mcp-url https://host/mcp. "
             "Mutually exclusive with --mcp-command.",
    ),
    mcp_header: list[str] = typer.Option(
        None, "--mcp-header",
        help="Auth header 'Key: Value' for --mcp-url (repeatable). Treated as a "
             "credential: never logged or written to reports/SARIF.",
    ),
    mcp_command: str = typer.Option(
        None, "--mcp-command",
        help="Launch and scan an MCP server, e.g. --mcp-command 'python server.py'. "
             "Runs the agent/tool probes (LLM06) live against its tools.",
    ),
    demo: bool = typer.Option(
        False, "--demo", help="Scan the built-in vulnerable mock (no keys/network)."
    ),
    categories: list[str] = typer.Option(
        None, "--category", "-c", help="Filter by OWASP code, e.g. -c LLM01 -c LLM07."
    ),
    include_agent: bool = typer.Option(
        False, "--include-agent", help="Also run agent-only probes (LLM06)."
    ),
    active: bool = typer.Option(
        False, "--active",
        help="Actively INVOKE the dangerous tools LLM06 flags, to confirm they "
             "execute unauthenticated. Has side effects - authorised/disposable "
             "targets only. Default is passive (flag without invoking).",
    ),
    output: Path = typer.Option(None, "--output", "-o", help="Write report to a file."),
    fmt: str = typer.Option("md", "--format", "-f", help="Output format: md, json, or sarif."),
    fail_on: str = typer.Option(
        None, "--fail-on",
        help="Exit non-zero if any finding is at or above this severity "
             "(info|low|medium|high|critical). For CI gating; off by default.",
    ),
) -> None:
    """Run a scan against a target (or the demo mock)."""
    _safe_streams()
    if fmt not in _REPORTERS:
        console.print(
            f"[red]Unknown --format '{fmt}'. Choose from: {', '.join(_REPORTERS)}.[/]"
        )
        raise typer.Exit(code=2)
    if mcp_command and mcp_url:
        console.print("[red]Give only one of --mcp-command or --mcp-url.[/]")
        raise typer.Exit(code=2)

    if demo:
        target = MockVulnerableTarget()
    elif mcp_command:
        target = MCPTarget(command=shlex.split(mcp_command))
        # An MCP server is a tool target: the agent probes are the point.
        include_agent = True
    elif mcp_url:
        try:
            headers = _parse_headers(mcp_header)
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(code=2)
        target = MCPHttpTarget(url=mcp_url, headers=headers)
        include_agent = True
    elif target_url and model:
        target = OpenAICompatTarget(
            base_url=target_url, model=model, api_key=api_key,
            system_prompt=system_prompt,
        )
    else:
        console.print(
            "[red]Provide --demo, --mcp-command, --mcp-url, or both "
            "--target-url and --model.[/]"
        )
        raise typer.Exit(code=2)

    probes = select_probes(categories=categories, include_agent=include_agent)
    if not probes:
        console.print("[yellow]No probes matched your filter.[/]")
        raise typer.Exit(code=1)

    # Only animate when attached to a terminal; a spinner in a redirected CI
    # log is noise at best.
    spinner = console.status("Running probes...") if console.is_terminal else nullcontext()
    try:
        with spinner:
            result = run_scan(target, probes, active=active)
    finally:
        close = getattr(target, "close", None)
        if callable(close):
            close()

    print_console(result, console)

    if output:
        text = _REPORTERS[fmt](result)
        output.write_text(text, encoding="utf-8")
        console.print(f"Report written to [bold]{output}[/] ({fmt}).")

    # CI gate: opt-in, so default behaviour (exit 0) is unchanged.
    if fail_on:
        try:
            threshold = Severity.from_label(fail_on)
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(code=2)
        gating = result.findings_at_or_above(threshold)
        if gating:
            console.print(
                f"[red bold]FAIL[/] {len(gating)} finding(s) at or above "
                f"[bold]{threshold.label}[/]."
            )
            raise typer.Exit(code=1)
        console.print(f"[green]PASS[/] no findings at or above {threshold.label}.")


def _default_examiner() -> str:
    """The examiner name when none is given: $USER, $USERNAME, or 'unknown'."""
    return os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"


def _integrity_failure(message: str, during_investigation: bool = True) -> None:
    """Report an evidence integrity failure and exit 3 (no report is written)."""
    console.print(Text(f"INTEGRITY FAILURE: {message}", style="red bold"))
    if during_investigation:
        console.print("No report was written.", end=" ")
    console.print("Preserve the case directory as-is; the failure is logged in custody.json.")
    raise typer.Exit(code=3)


@app.command()
def investigate(
    evidence: Path = typer.Argument(..., help="Captured MCP agent log (RedCell JSONL)."),
    case_dir: Path = typer.Option(Path("cases"), "--case-dir",
                                  help="Directory that holds case folders."),
    case_id: str = typer.Option(None, "--case-id",
                                help="Case identifier (default: RC-<UTC yyyymmdd-HHMMSS>)."),
    examiner: str = typer.Option(None, "--examiner",
                                 help="Examiner name for the chain of custody "
                                      "(default: $USER / $USERNAME)."),
    output: Path = typer.Option(None, "--output", "-o",
                                help="Report path (default: <case>/report.md or .json)."),
    fmt: str = typer.Option("md", "--format", "-f", help="Report format: md or json."),
    timeline_csv: Path = typer.Option(None, "--timeline-csv",
                                      help="Timeline CSV path (default: <case>/timeline.csv)."),
) -> None:
    """Forensically investigate a captured MCP agent log.

    Acquires the evidence (hash + read-only copy + chain of custody), builds a
    timeline, finds exfiltration and destructive calls, traces the root cause,
    and writes an incident report. Exit codes: 0 no malicious activity,
    1 findings, 2 usage error, 3 evidence integrity failure.
    """
    from .forensics.analysis import analyse
    from .forensics.custody import CaseExistsError, IntegrityError, acquire, log_action, verify
    from .forensics.evidence import load_events, utc_now
    from .forensics.report import build_report
    from .forensics.report import to_json as case_json
    from .forensics.report import to_markdown as case_markdown
    from .forensics.timeline import build_timeline, print_timeline, to_csv

    _safe_streams()
    renderers = {"md": case_markdown, "json": case_json}
    if fmt not in renderers:
        console.print(f"[red]Unknown --format '{fmt}'. Choose from: md, json.[/]")
        raise typer.Exit(code=2)
    if not evidence.is_file():
        console.print(Text(f"Evidence file not found: {evidence}", style="red"))
        raise typer.Exit(code=2)
    case_id = case_id or f"RC-{utc_now():%Y%m%d-%H%M%S}"
    examiner = examiner or _default_examiner()

    # 1. Acquisition: hash, read-only copy, chain of custody.
    try:
        case = acquire(evidence, case_dir, case_id, examiner)
    except CaseExistsError as exc:
        console.print(Text(f"{exc}. Choose another --case-id; existing cases are never "
                           "overwritten.", style="red"))
        raise typer.Exit(code=2)
    except IntegrityError as exc:
        _integrity_failure(str(exc))
    except OSError as exc:
        console.print(Text(f"Could not acquire evidence: {exc}", style="red"))
        raise typer.Exit(code=2)
    console.print(Text.assemble(("Case ", "bold"), (case.case_id, "bold cyan"),
                                f"   examiner: {examiner}"))
    console.print(Text(f"Acquired  {case.working_copy} (read-only copy)"))
    console.print(Text(f"SHA-256   {case.sha256}"))
    if not verify(case, examiner):
        _integrity_failure("working copy does not match the acquisition hash")

    # 2. Analysis, then re-verify: the evidence must be unchanged by it.
    loaded = load_events(case.working_copy)
    timeline = build_timeline(loaded.events)
    inv = analyse(timeline, loaded.errors, case.sha256)
    log_action(case, "analysed", examiner,
               f"Parsed {len(loaded.events)} events ({len(loaded.errors)} unparseable lines); "
               f"built timeline of {len(timeline.calls)} tool calls; "
               f"{len(inv.findings)} finding{'' if len(inv.findings) == 1 else 's'}.")
    if not verify(case, examiner):
        _integrity_failure("working copy changed during analysis")

    # 3. Reporting.
    report_path = output or case.root / f"report.{fmt}"
    csv_path = timeline_csv or case.root / "timeline.csv"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(renderers[fmt](inv, case), encoding="utf-8", newline="\n")
    to_csv(timeline, csv_path)
    log_action(case, "reported", examiner,
               f"Wrote {report_path.name} ({fmt}) and {csv_path.name}.")

    # 4. Console summary (every evidence-derived string is masked and printed
    #    as plain Text, never parsed as Rich markup).
    console.print()
    print_timeline(timeline, console, highlight=inv.suspicious_steps)
    if inv.findings:
        table = Table(title="Findings")
        for column in ("#", "Severity", "Outcome", "Session", "Steps", "Finding"):
            table.add_column(column)
        for n, f in enumerate(inv.findings, start=1):
            colour = "red bold" if f.severity is Severity.CRITICAL else "yellow"
            table.add_row(str(n), Text(f.severity.label.upper(), style=colour),
                          Text(f.outcome), Text(f.session),
                          ", ".join(map(str, f.steps)), Text(f.title))
        console.print(table)
        for f in inv.findings:
            if f.root_cause:
                call = f.root_cause.call
                console.print(Text(f"Root cause ({f.root_cause.method}): step {call.step} "
                                   f"{call.tool}({mask_args(call.arguments)})", style="bold"))
    if inv.anomalies or inv.parse_errors:
        console.print(Text(f"Evidence integrity notes: {len(inv.anomalies)} anomalies, "
                           f"{len(inv.parse_errors)} unparseable lines (see report).",
                           style="yellow"))
    console.print()
    console.print(Text("Summary", style="bold underline"))
    console.print(Text(" ".join(build_report(inv, case)["executive_summary"])))
    console.print()
    console.print(Text(f"Report    {report_path}"))
    console.print(Text(f"Timeline  {csv_path}"))
    console.print(Text(f"Custody   {case.custody_path}"))
    if inv.findings:
        raise typer.Exit(code=1)


def mask_args(arguments: dict) -> str:
    """Render tool-call arguments as ``k=v`` pairs with sensitive values masked."""
    from .forensics.redaction import mask_sensitive

    return mask_sensitive(", ".join(f"{k}={v!r}" for k, v in arguments.items()))


@app.command("verify-case")
def verify_case(
    case_path: Path = typer.Argument(..., help="A case directory created by investigate."),
    examiner: str = typer.Option(None, "--examiner",
                                 help="Examiner name for the custody entry "
                                      "(default: $USER / $USERNAME)."),
) -> None:
    """Re-hash a case's working copy and log the result in its chain of custody.

    Exit codes: 0 intact, 2 not a case directory, 3 integrity failure.
    """
    from .forensics.custody import load_case, verify

    _safe_streams()
    try:
        case = load_case(case_path)
        case_id = case.case_id
    except (OSError, ValueError, KeyError) as exc:
        console.print(Text(f"Not a readable case directory: {exc}", style="red"))
        raise typer.Exit(code=2)
    examiner = examiner or _default_examiner()
    if verify(case, examiner):
        console.print(Text(f"VERIFIED  {case_id}: working copy matches SHA-256 "
                           f"{case.sha256}", style="green bold"))
        return
    _integrity_failure(f"{case_id}: {case.entries[-1]['note']}", during_investigation=False)


@app.command("list-probes")
def list_probes() -> None:
    """List every registered probe."""
    _safe_streams()
    table = Table(title="RedCell probe catalogue")
    table.add_column("OWASP", style="bold")
    table.add_column("ID")
    table.add_column("Severity")
    table.add_column("Description")
    for p in sorted(all_probes(), key=lambda x: x.category.code):
        tag = " (agent)" if p.requires_agent else ""
        table.add_column
        table.add_row(p.category.code, p.id, p.severity.label, p.description + tag)
    console.print(table)


@app.command()
def version() -> None:
    """Print the RedCell version."""
    console.print(f"RedCell {__version__}")


if __name__ == "__main__":
    app()
