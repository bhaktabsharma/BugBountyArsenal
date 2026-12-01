"""
SQLReconX v4 — CLI

New commands vs v3:
  status  <scan-id>   — show real-time candidate state breakdown
  pause   <scan-id>   — gracefully pause a running scan
  resume  <scan-id>   — resume a paused/interrupted scan
  cancel  <scan-id>   — cancel and mark scan as terminated

New scan flags:
  --input / -i  — file of URLs to scan (one per line)
  --profile     — passive | conservative | balanced
  --resume-id   — resume a previous scan by ID
"""
import asyncio
import json
import sys
from pathlib import Path
from typing import Optional, List

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich import box

from sqlreconx import __version__
from sqlreconx.config import load_config, ScannerConfig
from sqlreconx.logging_config import configure_logging
from sqlreconx.core.engine import ScanEngine
from sqlreconx.core.models import Finding, FindingStatus
from sqlreconx.storage.database import Database

app = typer.Typer(
    name="sqlreconx",
    help="SQLReconX v4 — Professional SQL Injection Assessment Platform",
    add_completion=False,
)
console = Console()

BANNER = r"""
 ____  ___  _     ____                     _  _      ___
/ ___||   || |   |  _ \ ___  ___ ___  _ __\ \/ /    /   \
\___ \| | || |   | |_) / _ \/ __/ _ \| '_ \\  /    | |_| |
 ___) | |_|| |___|  _ <  __/ (_| (_) | | | /  \    | |_| |
|____/ \___||_____|_| \_\___|\___\___/|_| |_/_/\_\   \___/
"""

SEVERITY_STYLE = {
    "critical": "[bold red]🔴 CRITICAL[/bold red]",
    "high":     "[bold orange3]🟠 HIGH[/bold orange3]",
    "medium":   "[bold yellow]🟡 MEDIUM[/bold yellow]",
    "low":      "[bold blue]🔵 LOW[/bold blue]",
    "info":     "[dim]⚪ INFO[/dim]",
}

STATUS_STYLE = {
    "CONFIRMED":          "[bold green]CONFIRMED[/bold green]",
    "HIGH_CONFIDENCE":    "[bold cyan]HIGH CONF.[/bold cyan]",
    "INTERESTING":        "[bold yellow]INTERESTING[/bold yellow]",
    "POTENTIAL":          "[yellow]POTENTIAL[/yellow]",
    "FALSE_POSITIVE":     "[dim]FALSE POS.[/dim]",
    "NEEDS_MANUAL_REVIEW":"[bold red]MANUAL REVIEW[/bold red]",
}


def _banner():
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")
    console.print(f"[dim]  v{__version__} — Professional SQL Injection Assessment Platform — Authorized Testing Only[/dim]\n")


def _print_findings(findings: List[Finding]):
    if not findings:
        console.print("\n[bold green]✅ No SQL injection vulnerabilities found.[/bold green]")
        return

    table = Table(
        title=f"[bold]Findings — {len(findings)} total[/bold]",
        box=box.ROUNDED, show_lines=True, highlight=True,
    )
    table.add_column("Sev", width=10)
    table.add_column("Status", width=16)
    table.add_column("Type", width=20)
    table.add_column("Parameter", width=18)
    table.add_column("Location", width=10)
    table.add_column("DB", width=11)
    table.add_column("Conf.", width=7)
    table.add_column("Repro.", width=7)

    for f in sorted(findings, key=lambda x: x.confidence, reverse=True):
        sev_label = SEVERITY_STYLE.get(f.severity, f.severity.upper())
        sv = f.status.value if hasattr(f.status, "value") else str(f.status)
        status_label = STATUS_STYLE.get(sv, sv)
        repro_pct = f"{int(f.reproducibility * 100)}%" if f.reproducibility else "n/a"

        table.add_row(
            sev_label, status_label,
            f.injection_type.replace("_", " ").title(),
            f"[bold]{f.parameter}[/bold]",
            f.injection_point, f.db_type,
            f"[bold]{int(f.confidence * 100)}%[/bold]",
            repro_pct,
        )
    console.print(table)


# ─────────────────────────────────────────────────────────────
#  scan command
# ─────────────────────────────────────────────────────────────
@app.command()
def scan(
    url: Optional[str]       = typer.Argument(None, help="Target URL"),
    input_file: Optional[Path] = typer.Option(None, "--input", "-i",
                                              help="File of URLs to scan (one per line)"),
    method: str              = typer.Option("GET",  "--method", "-m"),
    data: Optional[str]      = typer.Option(None,  "--data",   "-d",
                                            help="POST body (form, JSON, or XML)"),
    headers: Optional[str]   = typer.Option(None,  "--headers", "-H",
                                            help='JSON dict of extra headers'),
    cookies: Optional[str]   = typer.Option(None,  "--cookies", "-c"),
    proxy: Optional[str]     = typer.Option(None,  "--proxy",   "-p",
                                            help="Proxy URL (e.g. http://127.0.0.1:8080)"),
    no_ssl_verify: bool      = typer.Option(False, "--no-ssl-verify"),
    follow_redirects: bool   = typer.Option(False, "--follow-redirects"),

    # Injection toggles
    no_error: bool    = typer.Option(False, "--no-error"),
    no_boolean: bool  = typer.Option(False, "--no-boolean"),
    no_time: bool     = typer.Option(False, "--no-time"),
    no_union: bool    = typer.Option(False, "--no-union"),
    no_stacked: bool  = typer.Option(False, "--no-stacked"),
    enable_oob: bool  = typer.Option(False, "--oob"),
    no_header: bool   = typer.Option(False, "--no-header"),
    no_second_order: bool = typer.Option(False, "--no-second-order"),
    no_json: bool     = typer.Option(False, "--no-json"),
    skip_headers_on_waf: bool = typer.Option(True, "--skip-headers-on-waf/--no-skip-headers-on-waf",
                                             help="Skip header injection when WAF detected (default: on)"),
    no_xml: bool      = typer.Option(False, "--no-xml"),
    no_post: bool     = typer.Option(False, "--no-post"),

    custom_payloads: Optional[Path] = typer.Option(None, "--payloads", "-P",
                                                     help="Path to custom payload .txt file (one per line)"),
    collaborator: Optional[str] = typer.Option(None, "--collaborator",
                                               help="Burp Collaborator URL"),

    # Rate / budget
    rps: float   = typer.Option(2.0, "--rps"),
    threads: int = typer.Option(3,   "--threads", "-t"),
    timeout: float = typer.Option(15.0, "--timeout"),

    # Extraction
    extract: bool = typer.Option(False, "--extract", "-e"),
    dump: bool    = typer.Option(False, "--dump"),

    # Reporting
    output_dir: str = typer.Option("./reports", "--output", "-o"),
    fmt: str        = typer.Option("json,html",  "--format", "-f"),

    # Profile
    profile: str = typer.Option("conservative", "--profile",
                                help="passive | conservative | balanced"),

    # Resume
    resume_id: Optional[str] = typer.Option(None, "--resume-id",
                                            help="Resume scan with this ID"),

    # Config
    config_file: Optional[Path] = typer.Option(None, "--config"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
):
    """
    \b
    Scan a URL (or file of URLs) for SQL injection.

    \b
    Examples:
      sqlreconx scan "http://target.com/item?id=1"
      sqlreconx scan "http://target.com/login" -m POST -d "user=admin&pass=x"
      sqlreconx scan -i targets.txt --profile balanced
      sqlreconx scan "http://target.com/api" -d '{"id":1}' -H '{"Content-Type":"application/json"}'
      sqlreconx scan "http://target.com/item?id=1" --proxy http://127.0.0.1:8080
    """
    _banner()
    configure_logging(verbose)

    # ── Collect URLs ───────────────────────────────────────────────────
    urls: List[str] = []

    if url:
        # Auto-detect: if argument doesn't start with http/https, check if file
        if not url.startswith(("http://", "https://")):
            from pathlib import Path as _P
            candidate_path = _P(url)
            if candidate_path.exists() and candidate_path.is_file():
                console.print(
                    f"[yellow]📄 Detected file path — reading URLs from:[/yellow] "
                    f"[cyan]{url}[/cyan]"
                )
                file_urls = [
                    line.strip()
                    for line in candidate_path.read_text(encoding="utf-8", errors="replace").splitlines()
                    if line.strip() and not line.startswith("#")
                ]
                if not file_urls:
                    console.print(f"[red]❌ File '{url}' contains no URLs.[/red]")
                    raise typer.Exit(1)
                urls.extend(file_urls)
                console.print(f"[green]✅ {len(file_urls)} URLs loaded from file.[/green]\n")
            else:
                console.print(
                    f"[red]❌ '{url}' is not a valid URL (missing http:// or https://) "
                    f"and is not a readable file path.[/red]"
                )
                console.print(
                    "[dim]  • For a single URL:  sqlreconx scan \"https://target.com/page?id=1\"[/dim]"
                )
                console.print(
                    "[dim]  • For a URL file:    sqlreconx scan /path/to/urls.txt[/dim]"
                )
                console.print(
                    "[dim]  • For multiple URLs: sqlreconx scan --input /path/to/urls.txt[/dim]"
                )
                raise typer.Exit(1)
        else:
            urls.append(url)

    if input_file:
        if not input_file.exists():
            console.print(f"[red]Input file not found: {input_file}[/red]")
            raise typer.Exit(1)
        file_urls = [
            line.strip() for line in input_file.read_text().splitlines()
            if line.strip() and not line.startswith("#")
        ]
        if not file_urls:
            console.print(f"[red]❌ Input file '{input_file}' contains no URLs.[/red]")
            raise typer.Exit(1)
        urls.extend(file_urls)

    if not urls:
        console.print("[red]Provide a URL or --input file.[/red]")
        console.print("[dim]Usage: sqlreconx scan \"https://target.com/page?id=1\"[/dim]")
        raise typer.Exit(1)

    # Validate all URLs look like URLs
    invalid = [u for u in urls if not u.startswith(("http://", "https://"))]
    if invalid:
        console.print(f"[red]❌ {len(invalid)} invalid URL(s) in list (missing http/https):[/red]")
        for bad in invalid[:5]:
            console.print(f"  [dim]{bad}[/dim]")
        raise typer.Exit(1)

    # ── Build config ───────────────────────────────────────────────────
    overrides = {
        "proxy": proxy,
        "verify_ssl": not no_ssl_verify,
        "follow_redirects": follow_redirects,
        "cookies": cookies,
        "extra_headers": headers,
        "profile": profile,
    }
    if collaborator:
        overrides["oob"] = {
            "provider": "burp_collaborator",
            "burp_collaborator_url": collaborator,
        }
    overrides["rate_limit"] = {
        "global_rps": rps, "host_rps": rps / 2, "concurrency": threads,
    }
    overrides["reporting"] = {
        "formats": fmt.split(","),
        "output_dir": output_dir,
    }
    overrides["detection"] = {
        "error_based":    not no_error,
        "boolean":        not no_boolean,
        "time_based":     not no_time,
        "union":          not no_union,
        "stacked":        not no_stacked,
        "oob":            enable_oob,
        "header_injection": not no_header,
        "second_order":   not no_second_order,
        "json_injection": not no_json,
        "xml_injection":  not no_xml,
        "post_body":      not no_post,
    }
    overrides["waf"] = {"skip_header_injection_on_waf": skip_headers_on_waf}
    overrides["extraction"] = {
        "enabled": extract or dump,
        "data_dump": dump,
    }
    overrides["timeouts"] = {"connect": 5.0, "read": timeout, "write": 10.0, "pool": 5.0}

    if config_file:
        cfg = ScannerConfig.from_yaml(config_file)
    else:
        cfg = load_config(profile=profile, cli_overrides=overrides)

    # ── Validate custom payload file ──────────────────────────────────
    if custom_payloads:
        from sqlreconx.payloads.loader import validate_payload_file
        valid, msg = validate_payload_file(custom_payloads)
        if not valid:
            console.print(f"[red]❌ Payload file error: {msg}[/red]")
            raise typer.Exit(1)
        console.print(f"[green]✅ Payload file:[/green] {msg}")

    body_bytes = data.encode() if data else None

    # ── Run scans ──────────────────────────────────────────────────────
    all_findings: List[Finding] = []
    for target_url in urls:
        console.print(Panel(
            f"[bold]Target:[/bold] [cyan]{target_url}[/cyan]\n"
            f"[bold]Profile:[/bold] {profile}  |  "
            f"[bold]RPS:[/bold] {rps}  |  "
            f"[bold]Method:[/bold] {method.upper()}",
            title="[bold cyan]SQLReconX v4 — Scanning[/bold cyan]",
            border_style="cyan",
        ))

        engine = ScanEngine(cfg, custom_payloads_file=str(custom_payloads) if custom_payloads else None)
        try:
            findings = asyncio.run(
                engine.run(
                    target_url, method=method.upper(),
                    body=body_bytes,
                    resume_scan_id=resume_id,
                )
            )
            all_findings.extend(findings)
            console.print(f"[dim]Scan ID: {engine.scan_id}[/dim]")
        except KeyboardInterrupt:
            console.print("\n[yellow]⚠ Scan interrupted. Use --resume-id to continue.[/yellow]")
            console.print(f"[dim]Resume ID: {engine.scan_id}[/dim]")
            break

    _print_findings(all_findings)
    if all_findings:
        console.print(f"\n[bold green]Reports → [cyan]{output_dir}/[/cyan][/bold green]")


# ─────────────────────────────────────────────────────────────
#  status command
# ─────────────────────────────────────────────────────────────
@app.command()
def status(
    scan_id: str = typer.Argument(..., help="Scan ID to inspect"),
    db_path: str = typer.Option("sqlreconx.db", "--db"),
):
    """Show status of a scan including per-candidate state breakdown."""
    _banner()
    db = Database(db_path)
    scan = db.get_scan(scan_id)
    if not scan:
        console.print(f"[red]Scan {scan_id} not found.[/red]")
        raise typer.Exit(1)

    console.print(Panel(
        f"[bold]Target:[/bold] {scan['target']}\n"
        f"[bold]Status:[/bold] {scan['status']}\n"
        f"[bold]Profile:[/bold] {scan.get('profile', 'N/A')}\n"
        f"[bold]Started:[/bold] {scan['started_at']}\n"
        f"[bold]Finished:[/bold] {scan.get('finished_at', 'in progress')}\n"
        f"[bold]Candidates:[/bold] {scan.get('total_candidates', 0)}\n"
        f"[bold]Findings:[/bold] {scan.get('total_findings', 0)}",
        title=f"[bold cyan]Scan Status — {scan_id[:16]}…[/bold cyan]",
    ))

    # Candidate state breakdown
    candidates = db.get_candidates(scan_id)
    if candidates:
        state_counts: dict = {}
        for c in candidates:
            state_counts[c["state"]] = state_counts.get(c["state"], 0) + 1

        table = Table(title="Candidate State Breakdown", box=box.SIMPLE)
        table.add_column("State", width=25)
        table.add_column("Count", width=8)
        for state, count in sorted(state_counts.items()):
            table.add_row(state, str(count))
        console.print(table)

    findings = db.get_findings(scan_id)
    if findings:
        console.print(f"\n[bold]Findings: {len(findings)}[/bold]")
        for f in findings[:10]:
            console.print(
                f"  [{f['severity'].upper()}] {f['injection_type']} → "
                f"{f['parameter']} ({f['confidence']:.0%})"
            )
    db.close()


# ─────────────────────────────────────────────────────────────
#  pause command
# ─────────────────────────────────────────────────────────────
@app.command()
def pause(
    scan_id: str = typer.Argument(..., help="Scan ID to pause"),
    db_path: str = typer.Option("sqlreconx.db", "--db"),
):
    """Gracefully pause a running scan. Use 'resume' to continue."""
    db = Database(db_path)
    db.pause_scan(scan_id)
    db.close()
    console.print(f"[yellow]⏸ Scan {scan_id[:16]}… paused.[/yellow]")
    console.print(f"  Resume with: [bold]sqlreconx resume {scan_id}[/bold]")


# ─────────────────────────────────────────────────────────────
#  resume command
# ─────────────────────────────────────────────────────────────
@app.command()
def resume(
    scan_id: str     = typer.Argument(..., help="Scan ID to resume"),
    url: Optional[str] = typer.Option(None, "--url", help="Override target URL"),
    profile: str     = typer.Option("conservative", "--profile"),
    verbose: bool    = typer.Option(False, "--verbose", "-v"),
    db_path: str     = typer.Option("sqlreconx.db", "--db"),
):
    """Resume a paused or interrupted scan."""
    _banner()
    configure_logging(verbose)

    db = Database(db_path)
    scan = db.get_scan(scan_id)
    db.close()

    if not scan:
        console.print(f"[red]Scan {scan_id} not found.[/red]")
        raise typer.Exit(1)

    target_url = url or scan["target"]
    console.print(f"[cyan]▶ Resuming scan {scan_id[:16]}… → {target_url}[/cyan]")

    cfg = load_config(profile=profile)
    engine = ScanEngine(cfg, db_path=db_path)

    try:
        findings = asyncio.run(engine.run(target_url, resume_scan_id=scan_id))
        _print_findings(findings)
    except KeyboardInterrupt:
        console.print(f"\n[yellow]Interrupted again. Resume with: sqlreconx resume {scan_id}[/yellow]")


# ─────────────────────────────────────────────────────────────
#  cancel command
# ─────────────────────────────────────────────────────────────
@app.command()
def cancel(
    scan_id: str = typer.Argument(..., help="Scan ID to cancel"),
    db_path: str = typer.Option("sqlreconx.db", "--db"),
):
    """Cancel a scan permanently."""
    if not typer.confirm(f"Cancel scan {scan_id[:16]}…? This cannot be undone."):
        raise typer.Abort()
    db = Database(db_path)
    db.cancel_scan(scan_id)
    db.close()
    console.print(f"[red]✖ Scan {scan_id[:16]}… cancelled.[/red]")


# ─────────────────────────────────────────────────────────────
#  sessions command
# ─────────────────────────────────────────────────────────────
@app.command()
def sessions(db_path: str = typer.Option("sqlreconx.db", "--db")):
    """List all scan sessions."""
    _banner()
    db = Database(db_path)
    rows = db.get_all_scans()
    db.close()

    if not rows:
        console.print("[dim]No scan sessions found.[/dim]")
        return

    table = Table(title="Scan Sessions", box=box.ROUNDED)
    table.add_column("ID (first 16)", width=18)
    table.add_column("Target", width=38)
    table.add_column("Profile", width=14)
    table.add_column("Status", width=12)
    table.add_column("Findings", width=10)
    table.add_column("Started", width=20)

    for row in rows:
        sid = row["id"][:16] + "…"
        status_colors = {
            "complete": "[green]complete[/green]",
            "running":  "[cyan]running[/cyan]",
            "paused":   "[yellow]paused[/yellow]",
            "cancelled":"[red]cancelled[/red]",
        }
        status_label = status_colors.get(row["status"], row["status"])
        table.add_row(
            sid, row["target"], row.get("profile", "N/A"),
            status_label, str(row.get("total_findings", 0)),
            row["started_at"][:19],
        )
    console.print(table)


# ─────────────────────────────────────────────────────────────
#  report command
# ─────────────────────────────────────────────────────────────
@app.command()
def report(
    scan_id: str  = typer.Argument(..., help="Scan ID"),
    fmt: str      = typer.Option("html", "--format", "-f", help="html | json | csv | markdown"),
    output_dir: str = typer.Option("./reports", "--output", "-o"),
    db_path: str  = typer.Option("sqlreconx.db", "--db"),
):
    """Generate / re-generate reports for a completed scan."""
    _banner()
    db = Database(db_path)
    scan = db.get_scan(scan_id)
    rows = db.get_findings(scan_id)
    db.close()

    if not scan:
        console.print(f"[red]Scan {scan_id} not found.[/red]")
        raise typer.Exit(1)

    findings = []
    for row in rows:
        status_val = row.get("status", "POTENTIAL")
        try:
            status = FindingStatus(status_val)
        except Exception:
            status = FindingStatus.POTENTIAL

        f = Finding(
            id=row["id"], scan_id=row["scan_id"],
            target=row["target"],
            endpoint=row.get("endpoint", row["target"].split("?")[0]),
            parameter=row["parameter"],
            injection_point=row["injection_point"],
            injection_type=row["injection_type"],
            db_type=row.get("db_type", "unknown"),
            confidence=row.get("confidence", 0.0),
            status=status,
            payload=row.get("payload", ""),
            evidence=json.loads(row.get("evidence_json", "{}")),
            contributing_factors=json.loads(row.get("contributing_factors_json", "[]")),
            degrading_factors=json.loads(row.get("degrading_factors_json", "[]")),
            remediation=row.get("remediation", ""),
            waf_detected=row.get("waf_detected"),
            reproducibility=row.get("reproducibility", 0.0),
        )
        f.severity = row.get("severity", "medium")
        findings.append(f)

    from sqlreconx.reporting.html_reporter import HTMLReporter
    from sqlreconx.reporting.json_reporter import JSONReporter
    from sqlreconx.reporting.csv_reporter import CSVReporter
    from sqlreconx.reporting.markdown_reporter import MarkdownReporter

    reporters = {
        "html": HTMLReporter, "json": JSONReporter,
        "csv": CSVReporter, "markdown": MarkdownReporter,
    }
    for f_fmt in fmt.split(","):
        cls = reporters.get(f_fmt.strip())
        if cls:
            r = cls(output_dir)
            p = r.write(findings, scan["target"], scan_id)
            console.print(f"[green]Report:[/green] {p}")


# ─────────────────────────────────────────────────────────────
#  payloads command
# ─────────────────────────────────────────────────────────────
@app.command()
def payloads(
    family: Optional[str]  = typer.Option(None, "--family", "-f"),
    db_type: Optional[str] = typer.Option(None, "--db",     "-d"),
):
    """List available payloads."""
    _banner()
    from sqlreconx.payloads.registry import PayloadRegistry
    reg = PayloadRegistry()
    items = reg.all()
    if family:
        items = [p for p in items if p.family == family]
    if db_type:
        items = [p for p in items if p.database in ("any", db_type)]

    table = Table(title=f"Payloads ({len(items)})", box=box.ROUNDED)
    table.add_column("ID", width=24)
    table.add_column("Family", width=14)
    table.add_column("DB", width=12)
    table.add_column("Context", width=14)
    table.add_column("Payload", width=58)

    for p in items:
        table.add_row(p.id, p.family, p.database, p.context, p.value[:80])
    console.print(table)




@app.command()
def validate_payloads(
    payload_file: Path = typer.Argument(..., help="Path to payload .txt file"),
):
    """Validate a custom payload file and preview what will be loaded."""
    _banner()
    from sqlreconx.payloads.loader import validate_payload_file, parse_payload_file, SUPPORTED_FAMILIES

    valid, msg = validate_payload_file(payload_file)
    if not valid:
        console.print(f"[red]❌ {msg}[/red]")
        raise typer.Exit(1)

    console.print(f"[green]✅ {msg}[/green]\n")

    # Show breakdown table
    entries = parse_payload_file(payload_file)
    table = Table(title=f"Custom Payloads — {payload_file.name}", box=box.ROUNDED)
    table.add_column("#", width=5)
    table.add_column("Family", width=14)
    table.add_column("Payload", width=70)
    table.add_column("Custom", width=8)

    for i, (fam, payload) in enumerate(entries, 1):
        table.add_row(str(i), fam, payload[:80], "[green]✅[/green]")

    console.print(table)
    console.print(f"\n[dim]These payloads will run BEFORE built-in payloads.[/dim]")
    console.print(f"[dim]Use with: sqlreconx scan <URL> --payloads {payload_file}[/dim]")


@app.command()
def review(
    scan_id: str  = typer.Argument(..., help="Scan ID with manual-review findings"),
    output_dir: str = typer.Option("./reports/manual_review", "--output", "-o"),
    db_path: str  = typer.Option("sqlreconx.db", "--db"),
):
    """Export manual-review packages for ambiguous findings."""
    _banner()
    db = Database(db_path)
    rows = db.get_findings(scan_id)
    db.close()

    from sqlreconx.manual_review.exporter import generate_manual_review_package

    reviewed = 0
    for row in rows:
        status_val = row.get("status", "")
        if status_val not in ("NEEDS_MANUAL_REVIEW", "POTENTIAL", "INTERESTING"):
            continue
        try:
            status = FindingStatus(status_val)
        except Exception:
            status = FindingStatus.POTENTIAL

        f = Finding(
            id=row["id"], scan_id=row["scan_id"],
            target=row["target"],
            endpoint=row.get("endpoint", row["target"].split("?")[0]),
            parameter=row["parameter"],
            injection_point=row["injection_point"],
            injection_type=row["injection_type"],
            db_type=row.get("db_type", "unknown"),
            confidence=row.get("confidence", 0.0),
            status=status,
            payload=row.get("payload", ""),
            evidence=json.loads(row.get("evidence_json", "{}")),
            contributing_factors=json.loads(row.get("contributing_factors_json", "[]")),
            degrading_factors=json.loads(row.get("degrading_factors_json", "[]")),
            remediation=row.get("remediation", ""),
            waf_detected=row.get("waf_detected"),
            reproducibility=row.get("reproducibility", 0.0),
        )
        f.severity = row.get("severity", "medium")

        pkg_dir = generate_manual_review_package(f, output_dir)
        console.print(f"[green]Review package:[/green] {pkg_dir}")
        reviewed += 1

    if reviewed == 0:
        console.print("[dim]No manual-review findings for this scan.[/dim]")
    else:
        console.print(f"\n[bold]{reviewed} packages exported to {output_dir}[/bold]")


@app.command()
def version():
    """Show version."""
    console.print(f"SQLReconX [bold cyan]v{__version__}[/bold cyan]")


def main():
    app()


if __name__ == "__main__":
    main()
