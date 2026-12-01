"""
cli/scan_commands.py – PathSift v4 CLI.
Fixes: report generation isolated from scan, --format all never crashes scan,
       version from version.py, proper --analytics flag.
"""
import asyncio, click, sys
from version import VERSION, APP_NAME
from core.engine import ScanEngine
from display.console import init_display, Verbosity
from logging_pkg.structured import setup_logging


def _verbosity(quiet, verbose_count, debug) -> Verbosity:
    if quiet:   return Verbosity.QUIET
    if debug:   return Verbosity.DEBUG
    return {0:Verbosity.NORMAL,1:Verbosity.VERBOSE,
            2:Verbosity.VVERBOSE}.get(min(verbose_count,2), Verbosity.DEBUG)


@click.command("scan")
@click.option("--url",      "-u", default=None, help="Single target URL.")
@click.option("--url-file", "-U", default=None,
    help="Large URL file (streamed, supports millions of URLs).")
@click.option("--request",  "-r", default=None, help="Raw HTTP request file (Burp format).")
@click.option("--scope",    "-s", default=None, help="Scope file — one URL per line.")
@click.option("--payloads", "-P", default=None,
    help="Custom payloads file (one per line). Merged with built-ins.")
@click.option("--no-default-payloads", is_flag=True,
    help="Use ONLY --payloads; skip all 967 built-in payloads.")
@click.option("--profile",  "-p",
    type=click.Choice(["passive","fast","balanced","thorough","strict","stealth","enterprise"]),
    default="balanced", show_default=True)
@click.option("--proxy",          default=None,  help="HTTP proxy (e.g. http://127.0.0.1:8080).")
@click.option("--rate-limit",     default=None,  type=float, help="Requests per second.")
@click.option("--concurrency",    default=None,  type=int,   help="Max concurrent workers.")
@click.option("--timeout",        default=None,  type=int,   help="Per-request timeout (seconds).")
@click.option("--max-requests",   default=None,  type=int,   help="Global request budget cap.")
@click.option("--output",  "-o",  default=None,  help="Output file base path.")
@click.option("--format",  "-f",  "fmt",
    type=click.Choice(["html","json","csv","markdown","all"]),
    default="html", show_default=True, help="Report format (all = HTML+JSON+CSV+MD).")
@click.option("--header",  "-H",  multiple=True, help="Extra header (Name: Value). Repeatable.")
@click.option("--cookie",  "-C",  multiple=True, help="Cookie (name=value). Repeatable.")
@click.option("--user-agent",     default=None,  help="Custom User-Agent string.")
@click.option("--checkpoint-dir", default=None,
    help="Checkpoint directory for crash recovery (large scans).")
# Verbosity
@click.option("-q","quiet",       is_flag=True,  help="Quiet: confirmed findings only.")
@click.option("-v","verbose",     count=True,
    help="Verbose: -v payloads, -vv detector decisions, -vvv developer mode.")
@click.option("--debug",          is_flag=True,  help="Developer debug mode (= -vvv).")
# Logging
@click.option("--json-logs",      is_flag=True,  help="JSON log output.")
@click.option("--log-file",       default=None,  help="Write logs to file.")
@click.option("--analytics",      is_flag=True,  help="Print analytics table after scan.")
def scan(url, url_file, request, scope, payloads, no_default_payloads, profile,
         proxy, rate_limit, concurrency, timeout, max_requests, output, fmt,
         header, cookie, user_agent, checkpoint_dir,
         quiet, verbose, debug, json_logs, log_file, analytics):
    """
    Run an LFI & Path Traversal scan — every parameter tested independently.

    \b
    EXAMPLES
      # Single URL
      pathsift scan -u "http://target.com/view?file=index.txt"

      # Show every payload (verbose)
      pathsift scan -u "http://target.com/" -v

      # Full developer trace
      pathsift scan -u "http://target.com/" -vvv

      # Large URL file (streamed, never loaded into RAM)
      pathsift scan --url-file scope.txt --profile balanced --format all

      # Custom payloads + Burp proxy
      pathsift scan -u "http://target.com/" -P custom.txt --proxy http://127.0.0.1:8080

      # CI/pipeline quiet mode
      pathsift scan -u "http://target.com/" -q

    \b
    VERBOSITY
      (none)   Summary per candidate
      -v       Each payload tested, stage details
      -vv      Detector decisions, confidence, FP reasons
      -vvv     Request/response dumps, internals (= --debug)
    """
    verbosity = _verbosity(quiet, verbose, debug)
    init_display(verbosity)
    setup_logging(verbose=(verbosity >= Verbosity.VVERBOSE),
                  json_output=json_logs, log_file=log_file)

    if not url and not url_file and not request and not scope:
        raise click.UsageError("Provide --url, --url-file, --request, or --scope")

    extra_headers = {}
    for h in header:
        if ":" in h:
            k,_,v = h.partition(":"); extra_headers[k.strip()] = v.strip()
    auth_cookies = {}
    for c in cookie:
        if "=" in c:
            k,_,v = c.partition("="); auth_cookies[k.strip()] = v.strip()

    kw = dict(profile=profile, proxy=proxy, user_agent=user_agent,
              extra_headers=extra_headers, auth_cookies=auth_cookies,
              custom_payloads_file=payloads, no_default_payloads=no_default_payloads,
              checkpoint_dir=checkpoint_dir)
    if rate_limit:   kw["rate_limit"]   = rate_limit
    if concurrency:  kw["concurrency"]  = concurrency
    if max_requests: kw["max_requests"] = max_requests

    engine = ScanEngine(**kw)

    if not quiet:
        click.echo(f"\n🔍 {APP_NAME} v{VERSION}")
        click.echo(f"   Profile : {profile}")
        if url_file:
            import os
            sz = os.path.getsize(url_file) if os.path.exists(url_file) else 0
            click.echo(f"   URL file: {url_file} ({sz/1024/1024:.1f} MB)")
        if payloads:
            click.echo(f"   Payloads: {payloads}")
        click.echo(f"   Format  : {fmt}\n")

    try:
        if url_file:  scan_id = asyncio.run(engine.start_from_url_file(url_file))
        elif url:     scan_id = asyncio.run(engine.start_from_url(url))
        elif request: scan_id = asyncio.run(engine.start_from_request_file(request))
        else:         scan_id = asyncio.run(engine.start_from_scope_file(scope))
    except KeyboardInterrupt:
        click.echo("\n⚠  Interrupted.", err=True); sys.exit(1)

    if not quiet:
        click.echo(f"✅ Scan complete — ID: {scan_id}")

    if analytics and engine.metrics:
        click.echo("\n" + _analytics_table(engine.metrics.snapshot()))

    # ── Report generation — ISOLATED from scan ────────────────────────────────
    # A report failure never marks the scan as failed.
    _generate_reports(scan_id, output, fmt, quiet)


def _analytics_table(snap: dict) -> str:
    lines = ["┌" + "─"*56 + "┐", "│  SCAN ANALYTICS" + " "*39 + "│",
             "├" + "─"*56 + "┤"]
    def row(label, value):
        lines.append(f"│  {label:<28} {str(value):>24}  │")
    p = snap.get("progress",{}); r = snap.get("requests",{})
    perf = snap.get("performance",{}); f = snap.get("findings",{})
    row("Duration (s)",          snap.get("elapsed_seconds","?"))
    row("Candidates tested",     f"{p.get('candidates_tested',0):,}")
    row("Payloads executed",     f"{p.get('payloads_executed',0):,}")
    row("Requests sent",         f"{r.get('total',0):,}")
    row("Requests/sec",          f"{r.get('per_second',0):.1f}")
    row("Avg latency (ms)",      f"{r.get('avg_latency_ms',0):.0f}")
    row("429 / rate-limited",    r.get("rate_limited",0))
    row("Timeouts",              r.get("timeouts",0))
    row("Payload efficiency",    f"{perf.get('payload_efficiency',0):.2%}")
    row("Req per finding",       f"{perf.get('requests_per_finding',0):.0f}")
    row("FP suppressed",         perf.get("fp_suppressed",0))
    row("Observations",         perf.get("observations",0))
    lines.append("├" + "─"*56 + "┤")
    row("Confirmed",             f["by_status"].get("confirmed",0))
    row("High confidence",       f["by_status"].get("high_confidence",0))
    row("Potential",             f["by_status"].get("potential",0))
    row("Manual review",         f["by_status"].get("needs_manual_review",0))
    row("Total findings",        f.get("total",0))
    lines.append("└" + "─"*56 + "┘")
    return "\n".join(lines)


def _generate_reports(scan_id: str, output_path, fmt: str, quiet: bool):
    """
    Generate reports — completely isolated from scan state.
    If one format fails, others still succeed.
    Scan is never marked failed due to report errors.
    """
    import asyncio
    from storage.database import init_db, get_session
    from storage.repositories.scan_repo import ScanRepository
    from storage.repositories.candidate_repo import CandidateRepository
    from storage.repositories.finding_repo import FindingRepository
    from reporting.generators import safe_generate

    async def _run():
        await init_db()
        async with get_session() as session:
            scan       = await ScanRepository(session).get(scan_id)
            if not scan:
                click.echo(f"❌ Scan {scan_id} not found", err=True); return
            candidates = await CandidateRepository(session).list_for_scan(scan_id)
            findings   = await FindingRepository(session).list_for_scan(scan_id)

        formats  = ["html","json","csv","markdown"] if fmt == "all" else [fmt]
        ext_map  = {"html":".html","json":".json","csv":".csv","markdown":".md"}
        results  = {}

        for f_fmt in formats:
            content, error = safe_generate(f_fmt, scan, findings, candidates)
            if error:
                click.echo(f"⚠  {f_fmt.upper()} report failed: {error[:80]}", err=True)
                results[f_fmt] = "FAILED"
                continue
            base = output_path or f"pathsift_{scan_id[:8]}"
            path = (f"{base}{ext_map[f_fmt]}"
                    if (fmt == "all" or not output_path) else output_path)
            try:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(content)
                results[f_fmt] = f"✓ {path}"
                if not quiet:
                    click.echo(f"📄 {f_fmt.upper()}: {path}")
            except OSError as exc:
                click.echo(f"⚠  Could not write {path}: {exc}", err=True)
                results[f_fmt] = "WRITE_ERROR"

        # Final report status line (always shown)
        if fmt == "all" and not quiet:
            click.echo("")
            for f_fmt, status in results.items():
                icon = "✓" if status.startswith("✓") else "✗"
                click.echo(f"  {icon} {f_fmt.upper()}: {status}")

        if not quiet:
            confirmed  = sum(1 for f in findings if f.status == "confirmed")
            high_conf  = sum(1 for f in findings if f.status == "high_confidence")
            potential  = sum(1 for f in findings if f.status == "potential")
            manual_rev = sum(1 for f in findings if f.status == "needs_manual_review")
            click.echo("\n" + "═"*52)
            click.echo(f"  {APP_NAME} FINDINGS SUMMARY")
            click.echo("═"*52)
            click.echo(f"  🔴 Confirmed         : {confirmed}")
            click.echo(f"  🟠 High Confidence   : {high_conf}")
            click.echo(f"  🟡 Potential         : {potential}")
            click.echo(f"  🔵 Manual Review     : {manual_rev}")
            click.echo(f"  📊 Total             : {len(findings)}")
            click.echo("═"*52)
        elif findings:
            for f in findings:
                if f.status in ("confirmed","high_confidence"):
                    click.echo(
                        f"{f.status.upper()} [{f.severity.upper()}] "
                        f"{f.vulnerability_type} "
                        f"{f.param_name}@{f.target_url} "
                        f"payload={f.test_payload!r} "
                        f"conf={f.confidence:.2f}"
                    )

    asyncio.run(_run())
