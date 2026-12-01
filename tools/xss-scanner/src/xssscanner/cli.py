import argparse
import asyncio
import logging
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console

from . import __version__
from .config import load_config, AppConfig
from .core.models import Target, ParamLocation, ScanState
from .core.engine import ScanEngine
from .reporting import html_report, markdown_report, json_report, terminal_report, csv_report

console = Console()

_SUBCOMMANDS = {"scan", "status", "pause", "resume", "cancel", "report", "export"}


def _parse_kv_list(pairs: list[str] | None) -> dict:
    """Parses ['Key: Value', 'Other: Thing'] or ['key=value'] into a dict."""
    out = {}
    for pair in pairs or []:
        if ":" in pair:
            k, v = pair.split(":", 1)
        elif "=" in pair:
            k, v = pair.split("=", 1)
        else:
            continue
        out[k.strip()] = v.strip()
    return out


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="xss-scanner",
        description="Context-aware reflected XSS scanner for authorized security testing.",
    )
    p.add_argument("--version", action="version", version=f"xss-scanner {__version__}")
    sub = p.add_subparsers(dest="command")

    # --- scan --------------------------------------------------------
    scan_p = sub.add_parser("scan", help="Run a new scan (or continue implicitly — 'xss-scanner <url>' still works)")
    scan_p.add_argument("url", nargs="?", help="Target URL, e.g. 'https://target.example/search?q=test'")
    scan_p.add_argument("--targets-file", "-l", help="Path to a file with one target URL per line "
                         "(e.g. output from gau/waybackurls/httpx). Blank lines and '#' comments are skipped.")
    scan_p.add_argument("--param", "-p", action="append", dest="params",
                         help="Specific parameter(s) to test. Repeatable. Default: all query params in the URL.")
    scan_p.add_argument("--method", default="GET", help="HTTP method (default: GET)")
    scan_p.add_argument("--location", choices=["query", "form", "json_body"], default="query",
                         help="Where the tested parameter lives (default: query)")
    scan_p.add_argument("--body", action="append", dest="body_kv",
                         help="Base body field for form/json_body targets, as key=value. Repeatable.")
    scan_p.add_argument("--header", "-H", action="append", dest="headers",
                         help="Custom header, 'Key: Value'. Repeatable.")
    scan_p.add_argument("--cookie", "-c", action="append", dest="cookies",
                         help="Cookie, 'name=value'. Repeatable.")
    scan_p.add_argument("--proxy", help="Route requests through a proxy, e.g. http://127.0.0.1:8080 (Burp/ZAP)")
    scan_p.add_argument("--config", help="Path to a YAML config file (see configs/default.yaml)")
    scan_p.add_argument("--no-browser", action="store_true", help="Skip Playwright browser validation")
    scan_p.add_argument("--waf-evasion", action="store_true", help="Prefer filter/WAF-evasion payload variants")
    scan_p.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification")
    scan_p.add_argument("--concurrency", type=int, help="Override rate_limit.concurrency from config")
    scan_p.add_argument("--rps", type=float, help="Override rate_limit.global_rps from config")
    scan_p.add_argument("--format", choices=["json", "html", "markdown", "all"], default="all",
                         help="Report format(s) to write (default: all)")
    scan_p.add_argument("--output-dir", "-o", default=None, help="Directory to write reports into")
    scan_p.add_argument("--db", default="sqlite+aiosqlite:///scan_results.db", help="SQLite DB path for persistence")
    scan_p.add_argument("--scan-id", help="Explicit scan ID (default: auto-generated)")
    scan_p.add_argument("--payloads", metavar="FILE",
                         help="Path to a plain-text payload file (one payload per line). "
                              "When supplied, ONLY the payloads in this file are tested — the built-in "
                              "library is bypassed for the payload phase. "
                              "Blank lines and lines starting with '#' are ignored. "
                              "Example: --payloads my_payloads.txt. "
                              "Without this flag the built-in ~90-payload context-aware library is used.")
    scan_p.add_argument("-v", "--verbose", action="count", default=0, help="Increase log verbosity (-v, -vv)")

    # --- status / pause / resume / cancel -----------------------------
    for name, help_text in [
        ("status", "Show progress/state for a scan (works while it's still running, from another terminal)"),
        ("pause", "Request a running scan to pause after in-flight candidates finish"),
        ("cancel", "Request a running scan to stop and mark itself cancelled"),
    ]:
        sp = sub.add_parser(name, help=help_text)
        sp.add_argument("--scan-id", required=True)
        sp.add_argument("--db", default="sqlite+aiosqlite:///scan_results.db")

    resume_p = sub.add_parser("resume", help="Continue a paused scan from where it left off")
    resume_p.add_argument("--scan-id", required=True)
    resume_p.add_argument("--db", default="sqlite+aiosqlite:///scan_results.db")
    resume_p.add_argument("--config", help="Override the config used for the original scan")
    resume_p.add_argument("--no-browser", action="store_true")
    resume_p.add_argument("--format", choices=["json", "html", "markdown", "all"], default="all")
    resume_p.add_argument("--output-dir", "-o", default=None)
    resume_p.add_argument("-v", "--verbose", action="count", default=0)

    # --- report / export -----------------------------------------------
    report_p = sub.add_parser("report", help="Generate a report for a scan that has already run")
    report_p.add_argument("--scan-id", required=True)
    report_p.add_argument("--db", default="sqlite+aiosqlite:///scan_results.db")
    report_p.add_argument("--format", choices=["json", "html", "markdown", "all"], default="html")
    report_p.add_argument("--output-dir", "-o", default="reports")

    export_p = sub.add_parser("export", help="Export raw findings for a scan (machine-readable)")
    export_p.add_argument("--scan-id", required=True)
    export_p.add_argument("--db", default="sqlite+aiosqlite:///scan_results.db")
    export_p.add_argument("--format", choices=["json", "csv"], default="json")
    export_p.add_argument("--output-dir", "-o", default="reports")

    return p


def _configure_logging(verbosity: int):
    level = logging.WARNING
    if verbosity == 1:
        level = logging.INFO
    elif verbosity >= 2:
        level = logging.DEBUG
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
                         datefmt="%H:%M:%S")
    if verbosity < 2:
        logging.getLogger("httpx").setLevel(logging.WARNING)


def _build_target(args, url: str | None = None) -> Target:
    location = ParamLocation(args.location)
    body_template = _parse_kv_list(args.body_kv) if args.body_kv else None
    method = args.method
    if location in (ParamLocation.FORM, ParamLocation.JSON_BODY) and method == "GET":
        method = "POST"
    return Target(
        url=url or args.url,
        method=method,
        headers=_parse_kv_list(args.headers),
        cookies=_parse_kv_list(args.cookies),
        body_template=body_template,
        parameters=args.params or [],
        location=location,
    )


def _parse_dt(value: str | None, default_now: bool = False) -> datetime | None:
    """SQLite (via SQLAlchemy's default DateTime type) doesn't preserve
    timezone info on the round trip — a value stored as tz-aware UTC comes
    back naive. Parsing it back with fromisoformat() and then subtracting
    it from a fresh tz-aware datetime.now(timezone.utc) (as the report
    generators do to compute scan duration) raises `TypeError: can't
    subtract offset-naive and offset-aware datetimes`. Every timestamp
    pulled from scan status is normalized back to UTC-aware here."""
    if not value:
        return datetime.now(timezone.utc) if default_now else None
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _is_file_path(value: str) -> bool:
    """Return True when the argument is clearly a file path, not a URL.

    Triggers when:
      - The file actually exists on disk  (most reliable signal)
      - OR the value doesn't start with http:// or https:// and contains a
        path separator (e.g. /home/user/urls.txt or ./targets.txt)

    This lets the user write either:
        xss-scanner scan urls.txt
        xss-scanner scan /home/user/hunt/targets.txt
        xss-scanner scan                              # still errors out helpfully
    without being forced to type --targets-file every time.
    """
    if not value:
        return False
    p = Path(value)
    if p.exists() and p.is_file():
        return True
    # Looks like a path (contains separator, doesn't look like a URL)
    if not value.startswith(("http://", "https://")) and ("/" in value or "\\" in value):
        return True
    return False


def _load_and_validate_targets_file(path: str) -> tuple[list[str], list[str]]:
    """Read a targets file and return (valid_urls, error_lines).

    Accepts:
      - One URL per line
      - Blank lines and lines starting with '#' are silently skipped
      - Lines that don't start with http:// or https:// are reported as
        errors rather than being passed to httpx (which produces the exact
        confusing error the user hit: "Request URL is missing an 'http://'")
    """
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        return [], [f"File not found: {path}"]
    except PermissionError:
        return [], [f"Permission denied reading: {path}"]
    valid: list[str] = []
    errors: list[str] = []

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not stripped.startswith(("http://", "https://")):
            errors.append(f"  Line {i}: {stripped!r} — skipped (missing http:// or https://)")
        else:
            valid.append(stripped)

    return valid, errors


def _write_reports(test_cases, scan_id, started_at, finished_at, output_dir: str, fmt: str):
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    wrote = []

    if fmt in ("json", "all"):
        import json as _json
        path = out / f"{scan_id}.json"
        path.write_text(_json.dumps(json_report.generate(test_cases, scan_id, started_at, finished_at), indent=2, default=str))
        wrote.append(path)
    if fmt in ("html", "all"):
        path = out / f"{scan_id}.html"
        path.write_text(html_report.generate(test_cases, scan_id, started_at, finished_at))
        wrote.append(path)
    if fmt in ("markdown", "all"):
        path = out / f"{scan_id}.md"
        path.write_text(markdown_report.generate(test_cases, scan_id, started_at, finished_at))
        wrote.append(path)
    if fmt == "csv":
        path = out / f"{scan_id}.csv"
        path.write_text(csv_report.generate(test_cases, scan_id))
        wrote.append(path)

    if wrote:
        console.print("\n[bold]Reports written:[/bold]")
        for p in wrote:
            console.print(f"  - {p}")


# ---- subcommand handlers ------------------------------------------------

async def _cmd_scan(args) -> int:
    # ---- input resolution ------------------------------------------------
    # Auto-detect when the positional argument is a file path, not a URL.
    # Root cause of the user bug: `xss-scanner scan /path/to/urls.txt`
    # treated the file path as a literal URL and tried to HTTP-GET it,
    # printing "Request URL is missing an 'http://'" for every line attempt.
    # Now: if the positional arg looks like an existing file, treat it as
    # --targets-file automatically — no flag required.
    if args.url and _is_file_path(args.url):
        if args.targets_file:
            console.print(
                f"[red]Error:[/red] '{args.url}' looks like a file. "
                "Don't pass both a file path and --targets-file."
            )
            return 2
        args.targets_file = args.url
        args.url = None

    if not args.url and not args.targets_file:
        console.print(
            "[red]Error:[/red] provide a target URL or a file of URLs.\n"
            "\n"
            "  Single URL:    xss-scanner scan \'https://target.example/search?q=test\'\n"
            "  URL list file: xss-scanner scan /path/to/urls.txt\n"
            "  Explicit flag: xss-scanner scan --targets-file /path/to/urls.txt\n"
        )
        return 2
    if args.url and args.targets_file:
        console.print("[red]Error:[/red] pass either a URL or a targets file, not both.")
        return 2

    # ---- config ----------------------------------------------------------
    config = load_config(args.config)
    if args.no_browser:
        config.browser.enabled = False
    if args.waf_evasion:
        config.waf_evasion = True
    if args.proxy:
        config.scanner.proxy = args.proxy
    if args.insecure:
        config.scanner.verify_tls = False
    if args.concurrency:
        config.rate_limit.concurrency = args.concurrency
    if args.rps:
        config.rate_limit.global_rps = args.rps
    if args.output_dir:
        config.reporting.output_dir = args.output_dir

    # ---- target loading --------------------------------------------------
    if args.targets_file:
        urls, skipped = _load_and_validate_targets_file(args.targets_file)

        # File-not-found is in skipped[0] — surface it clearly before the rest
        if skipped and "not found" in skipped[0].lower():
            console.print(f"[red]Error:[/red] {skipped[0].strip()}")
            return 2

        if skipped:
            console.print(
                f"[yellow]Warning:[/yellow] {len(skipped)} line(s) in "
                f"'{args.targets_file}' are not valid URLs and will be skipped:"
            )
            for msg in skipped[:15]:
                console.print(msg)
            if len(skipped) > 15:
                console.print(f"  ... and {len(skipped) - 15} more.")

        if not urls:
            console.print(
                f"\n[red]Error:[/red] no valid URLs found in '{args.targets_file}'.\n"
                "\n"
                "  Each line must start with http:// or https://, e.g.:\n"
                "    https://target.example/search?q=test\n"
                "    https://target.example/page?ref=home\n"
                "\n"
                "  Blank lines and lines starting with '#' are skipped.\n"
            )
            return 2

        console.print(
            f"[cyan]Loaded[/cyan] [bold]{len(urls)}[/bold] URL(s) from "
            f"[bold]{args.targets_file}[/bold]"
            + (f" ([yellow]{len(skipped)} skipped[/yellow])" if skipped else "")
        )
        targets = [_build_target(args, url=u) for u in urls]
    else:
        # Single URL — validate scheme before passing to httpx
        if not args.url.startswith(("http://", "https://")):
            console.print(
                f"[red]Error:[/red] '{args.url}' is not a valid URL — "
                "must start with http:// or https://"
            )
            return 2
        targets = [_build_target(args)]

    # ---- custom payloads -------------------------------------------------
    scan_id = args.scan_id or f"scan-{uuid.uuid4().hex[:10]}"
    started_at = datetime.now(timezone.utc)

    custom_payloads = None
    custom_payloads_file = None
    if getattr(args, "payloads", None):
        from .payloads.loader import load_payload_file
        try:
            custom_payloads = load_payload_file(args.payloads)
            custom_payloads_file = args.payloads
        except FileNotFoundError:
            console.print(f"[red]Error:[/red] payload file not found: {args.payloads}")
            return 2
        if not custom_payloads:
            console.print(
                f"[red]Error:[/red] payload file is empty or all lines are comments: {args.payloads}"
            )
            return 2
        console.print(
            f"[cyan]Custom payloads:[/cyan] [bold]{len(custom_payloads)}[/bold] payloads "
            f"from [bold]{args.payloads}[/bold] — built-in library bypassed"
        )

    # ---- run -------------------------------------------------------------
    label = (f"{len(targets)} URL(s) from '{args.targets_file}'"
             if args.targets_file else targets[0].url)
    console.print(f"\n[cyan]Starting scan[/cyan] [bold]{scan_id}[/bold] against [bold]{label}[/bold]")
    console.print(f"[dim]Pause/cancel: xss-scanner pause --scan-id {scan_id} --db {args.db}[/dim]")

    engine = ScanEngine(config, db_path=args.db,
                        custom_payloads=custom_payloads, custom_payloads_file=custom_payloads_file)

    # Live progress display
    total_candidates = sum(
        len(engine._expand_parameters(t)) for t in targets
    )
    console.print(
        f"[dim]Testing [bold]{total_candidates}[/bold] parameter(s) across "
        f"[bold]{len(targets)}[/bold] URL(s)[/dim]"
    )

    try:
        from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn, TimeElapsedColumn
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=console, transient=True,
        ) as progress:
            task = progress.add_task("[cyan]Scanning...", total=total_candidates)

            # Patch the engine's _run_pipeline to advance the progress bar
            original_run_pipeline = engine._run_pipeline
            async def _tracked_run_pipeline(tc):
                result = await original_run_pipeline(tc)
                state = tc.state.value
                color = {
                    "confirmed": "red", "browser_validated": "red",
                    "potential_xss": "yellow", "blocked": "magenta",
                }.get(state, "green")
                progress.advance(task)
                progress.print(
                    f"  [dim]{tc.target.url}[/dim] "
                    f"[cyan]{tc.parameter}[/cyan] → "
                    f"[{color}]{state}[/{color}]"
                    + (f" [dim]({len(tc.payloads_tried)} payloads)[/dim]" if tc.payloads_tried else "")
                )
                return result
            engine._run_pipeline = _tracked_run_pipeline  # type: ignore[method-assign]

            test_cases = await engine.run_targets(targets, scan_id)
    except ImportError:
        # Rich Progress not available (shouldn't happen since rich is a dep)
        test_cases = await engine.run_targets(targets, scan_id)
    finally:
        await engine.db.close()

    return await _report_and_summarize(
        test_cases, scan_id, started_at, config.reporting.output_dir, args.format
    )


async def _cmd_resume(args) -> int:
    from .storage.database import Database
    db = Database(args.db)
    try:
        config_dict = await db.get_scan_config(args.scan_id)
        status = await db.get_scan_status(args.scan_id)
    finally:
        await db.close()

    if status is None:
        console.print(f"[red]Error:[/red] no scan found with id '{args.scan_id}' in {args.db}")
        return 2
    if status["state"] not in (ScanState.PAUSED.value, ScanState.RUNNING.value, ScanState.CREATED.value):
        console.print(f"[yellow]Scan {args.scan_id} is '{status['state']}' — nothing to resume.[/yellow]")
        return 0

    config = AppConfig(**config_dict) if config_dict else AppConfig()
    if args.config:
        config = load_config(args.config)
    if args.no_browser:
        config.browser.enabled = False

    # Reload custom payloads if the original scan used them, unless the operator
    # explicitly overrides with a new --payloads file on the resume command.
    custom_payloads = None
    custom_payloads_file = None
    stored_file = (config_dict or {}).get("_custom_payloads_file")
    if stored_file:
        try:
            from .payloads.loader import load_payload_file
            custom_payloads = load_payload_file(stored_file)
            custom_payloads_file = stored_file
            console.print(f"[cyan]Custom payloads:[/cyan] reloading {len(custom_payloads)} payloads "
                          f"from [bold]{stored_file}[/bold] (used in original scan)")
        except FileNotFoundError:
            console.print(f"[yellow]Warning:[/yellow] original payload file '{stored_file}' not found — "
                          "using built-in library for resumed candidates")

    console.print(f"[cyan]Resuming scan[/cyan] {args.scan_id} — {status['test_cases_pending']} of "
                  f"{status['candidates_total']} candidates still pending")

    engine = ScanEngine(config, db_path=args.db,
                        custom_payloads=custom_payloads, custom_payloads_file=custom_payloads_file)
    try:
        await engine.resume_scan(args.scan_id)
    finally:
        await engine.db.close()

    db = Database(args.db)
    try:
        all_test_cases = await db.load_test_cases_for_scan(args.scan_id)
    finally:
        await db.close()

    started_at = _parse_dt(status["started_at"], default_now=True)
    return await _report_and_summarize(all_test_cases, args.scan_id, started_at,
                                        args.output_dir or "reports", args.format)


async def _cmd_status(args) -> int:
    from .storage.database import Database
    db = Database(args.db)
    try:
        status = await db.get_scan_status(args.scan_id)
    finally:
        await db.close()
    if status is None:
        console.print(f"[red]Error:[/red] no scan found with id '{args.scan_id}' in {args.db}")
        return 2
    console.print(f"[bold]Scan:[/bold] {status['scan_id']}")
    console.print(f"[bold]State:[/bold] {status['state']}")
    console.print(f"[bold]Started:[/bold] {status['started_at']}")
    if status["finished_at"]:
        console.print(f"[bold]Finished:[/bold] {status['finished_at']}")
    if status["paused_at"]:
        console.print(f"[bold]Paused at:[/bold] {status['paused_at']}")
    console.print(f"[bold]Progress:[/bold] {status['test_cases_completed']}/{status['candidates_total']} "
                  f"candidates tested ({status['test_cases_pending']} pending)")
    if status["state_breakdown"]:
        console.print("[bold]State breakdown:[/bold]")
        for state, count in sorted(status["state_breakdown"].items(), key=lambda x: -x[1]):
            console.print(f"  {state}: {count}")
    return 0


async def _cmd_pause(args) -> int:
    from .storage.database import Database
    db = Database(args.db)
    try:
        ok = await db.request_pause(args.scan_id)
    finally:
        await db.close()
    if ok:
        console.print(f"[yellow]Pause requested[/yellow] for {args.scan_id} — it will stop after in-flight "
                       f"candidates finish. Check progress with 'xss-scanner status'.")
        return 0
    console.print(f"[red]Could not request pause[/red] — scan '{args.scan_id}' not found or already finished.")
    return 1


async def _cmd_cancel(args) -> int:
    from .storage.database import Database
    db = Database(args.db)
    try:
        ok = await db.request_cancel(args.scan_id)
    finally:
        await db.close()
    if ok:
        console.print(f"[yellow]Cancel requested[/yellow] for {args.scan_id}.")
        return 0
    console.print(f"[red]Could not cancel[/red] — scan '{args.scan_id}' not found or already finished.")
    return 1


async def _cmd_report(args) -> int:
    from .storage.database import Database
    db = Database(args.db)
    try:
        status = await db.get_scan_status(args.scan_id)
        if status is None:
            console.print(f"[red]Error:[/red] no scan found with id '{args.scan_id}' in {args.db}")
            return 2
        test_cases = await db.load_test_cases_for_scan(args.scan_id)
    finally:
        await db.close()

    started_at = _parse_dt(status["started_at"], default_now=True)
    finished_at = _parse_dt(status["finished_at"])
    terminal_report.render(test_cases, args.scan_id, console=console)
    _write_reports(test_cases, args.scan_id, started_at, finished_at, args.output_dir, args.format)
    return 0


async def _cmd_export(args) -> int:
    from .storage.database import Database
    db = Database(args.db)
    try:
        status = await db.get_scan_status(args.scan_id)
        if status is None:
            console.print(f"[red]Error:[/red] no scan found with id '{args.scan_id}' in {args.db}")
            return 2
        test_cases = await db.load_test_cases_for_scan(args.scan_id)
    finally:
        await db.close()

    started_at = _parse_dt(status["started_at"], default_now=True)
    finished_at = _parse_dt(status["finished_at"])
    _write_reports(test_cases, args.scan_id, started_at, finished_at, args.output_dir, args.format)
    return 0


async def _report_and_summarize(test_cases, scan_id, started_at, output_dir, fmt) -> int:
    finished_at = datetime.now(timezone.utc)
    terminal_report.render(test_cases, scan_id, console=console)
    _write_reports(test_cases, scan_id, started_at, finished_at, output_dir, fmt)
    return 0


def main():
    parser = build_arg_parser()

    # Backward compatibility: `xss-scanner <url> [flags...]` (no subcommand
    # named) is treated as `xss-scanner scan <url> [flags...]`.
    argv = sys.argv[1:]
    if argv and argv[0] not in _SUBCOMMANDS and argv[0] not in ("-h", "--help", "--version"):
        argv = ["scan"] + argv

    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        sys.exit(0)

    if args.command == "scan":
        _configure_logging(args.verbose)
    elif args.command == "resume":
        _configure_logging(args.verbose)
    else:
        logging.basicConfig(level=logging.WARNING)

    handlers = {
        "scan": _cmd_scan, "resume": _cmd_resume, "status": _cmd_status,
        "pause": _cmd_pause, "cancel": _cmd_cancel, "report": _cmd_report, "export": _cmd_export,
    }

    # --- SIGTERM / SIGINT checkpoint handling ---
    # When the user presses Ctrl+C (SIGINT) or the process receives SIGTERM
    # (e.g. from a process manager), we want to save the scan state cleanly
    # rather than hard-killing the process mid-request and losing all progress.
    # The approach: set a flag on first signal, let the engine's pause_checker
    # (which is polled before every pipeline step) notice it and stop after the
    # currently in-flight candidate finishes. A second Ctrl+C force-exits.
    _signal_count = {"n": 0}
    _active_scan_id: list[str] = []  # set by _cmd_scan before the engine runs

    import signal as _signal

    def _handle_signal(signum, frame):
        _signal_count["n"] += 1
        if _signal_count["n"] == 1:
            sid = _active_scan_id[0] if _active_scan_id else None
            if sid:
                console.print(
                    f"\n[yellow]⚡ Interrupt received — requesting clean pause for scan {sid}...[/yellow]\n"
                    f"[dim]In-flight candidates will finish before stopping. "
                    f"Press Ctrl+C again to force-quit (progress may be lost).[/dim]\n"
                    f"[dim]Resume later with: xss-scanner resume --scan-id {sid}[/dim]"
                )
                # Write the pause flag to the DB synchronously so the engine's
                # async pause_checker will see it on the next poll.
                import asyncio as _asyncio
                from .storage.database import Database as _DB
                db_path = getattr(args, "db", "sqlite+aiosqlite:///scan_results.db")
                async def _request_pause():
                    db = _DB(db_path)
                    await db.request_pause(sid)
                    await db.close()
                try:
                    _asyncio.run(_request_pause())
                except Exception:
                    pass  # best-effort; the keyboard interrupt will still propagate
            else:
                console.print("\n[yellow]Interrupted.[/yellow]")
        else:
            console.print("\n[red]Force-quit.[/red]")
            sys.exit(130)

    _signal.signal(_signal.SIGINT, _handle_signal)
    _signal.signal(_signal.SIGTERM, _handle_signal)

    # Monkey-patch _cmd_scan to capture the scan_id before the engine runs
    original_cmd_scan = handlers["scan"]
    async def _cmd_scan_with_checkpoint(args):
        # Intercept the scan_id — we need it for the signal handler
        if not args.scan_id:
            args.scan_id = f"scan-{uuid.uuid4().hex[:10]}"
        _active_scan_id.append(args.scan_id)
        return await original_cmd_scan(args)
    handlers["scan"] = _cmd_scan_with_checkpoint

    try:
        exit_code = asyncio.run(handlers[args.command](args))
    except KeyboardInterrupt:
        # Second Ctrl+C already printed a message and called sys.exit(130)
        # above — this catches the first one if the signal handler didn't
        # manage to request a pause in time.
        console.print("\n[yellow]Interrupted.[/yellow]")
        exit_code = 130
    except Exception as e:
        logging.getLogger(__name__).exception(f"'{args.command}' failed")
        console.print(f"[red]Error:[/red] {e}")
        exit_code = 1
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
