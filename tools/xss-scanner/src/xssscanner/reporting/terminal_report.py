"""Terminal summary output upgraded with param_role, payloads count,
WAF/CSP indicators, and a per-finding confidence breakdown."""
from typing import List
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from ..core.models import TestCase, FindingState

_STATE_COLOR = {
    FindingState.CONFIRMED.value: "bold red",
    FindingState.BROWSER_VALIDATED.value: "bold red",
    FindingState.POTENTIAL_XSS.value: "bold yellow",
    FindingState.NEEDS_MANUAL_REVIEW.value: "yellow",
    FindingState.BLOCKED.value: "magenta",
    FindingState.UNSTABLE.value: "dim",
    FindingState.FALSE_POSITIVE.value: "green",
}

_REPORTABLE = (
    FindingState.CONFIRMED, FindingState.BROWSER_VALIDATED, FindingState.POTENTIAL_XSS,
    FindingState.NEEDS_MANUAL_REVIEW, FindingState.BLOCKED,
)

_ROLE_ICON = {
    "redirect_url": "🔗",
    "callback": "📞",
    "search_query": "🔍",
    "content_field": "📝",
    "template": "🧩",
    "identifier": "🆔",
    "pagination": "📄",
    "unknown": "  ",
}


def render(test_cases: List[TestCase], scan_id: str, console: Console | None = None) -> None:
    console = console or Console()

    total = len(test_cases)
    urls = len({tc.target.url for tc in test_cases})
    counts: dict[str, int] = {}
    for tc in test_cases:
        counts[tc.state.value] = counts.get(tc.state.value, 0) + 1

    confirmed = (counts.get(FindingState.CONFIRMED.value, 0)
                 + counts.get(FindingState.BROWSER_VALIDATED.value, 0))
    potential = counts.get(FindingState.POTENTIAL_XSS.value, 0)
    review = counts.get(FindingState.NEEDS_MANUAL_REVIEW.value, 0)
    blocked = counts.get(FindingState.BLOCKED.value, 0)
    clean = counts.get(FindingState.FALSE_POSITIVE.value, 0)

    # Stats about the scan quality
    total_payloads = sum(len(tc.payloads_tried) for tc in test_cases)
    total_delivered = sum(tc.evidence.get("payloads_delivered_count", 0) for tc in test_cases)
    waf_seen = any(tc.evidence.get("waf_detected") for tc in test_cases)
    csp_seen = any(tc.evidence.get("csp_present") for tc in test_cases)

    summary_lines = [
        f"[bold]Scan ID:[/bold] {scan_id}",
        f"[bold]URLs:[/bold] {urls}  [bold]Parameters:[/bold] {total}  "
        f"[bold]Payloads fired:[/bold] {total_payloads}  [bold]Delivered:[/bold] {total_delivered}",
        f"[bold red]Confirmed:[/bold red] {confirmed}   "
        f"[bold yellow]Potential:[/bold yellow] {potential}   "
        f"[yellow]Review:[/yellow] {review}   "
        f"[magenta]Blocked:[/magenta] {blocked}   "
        f"[green]Clean:[/green] {clean}",
    ]
    if waf_seen:
        summary_lines.append("[magenta]⚠ WAF/blocking control detected during scan[/magenta]")
    if csp_seen:
        summary_lines.append("[cyan]ℹ CSP headers observed — check finding details for exploitability notes[/cyan]")

    console.print(Panel(
        "\n".join(summary_lines),
        title="[bold]XSS Scan Summary[/bold]",
        border_style="cyan", box=box.ROUNDED,
    ))

    reportable = [tc for tc in test_cases if tc.state in _REPORTABLE]
    if not reportable:
        console.print("[green]✓ No reportable findings — all tested parameters came back clean.[/green]")
        return

    table = Table(box=box.SIMPLE_HEAVY, show_lines=True)
    table.add_column("State", no_wrap=True)
    table.add_column("Conf", justify="right", no_wrap=True)
    table.add_column("URL", overflow="fold", max_width=45)
    table.add_column("Param", no_wrap=True)
    table.add_column("Role", no_wrap=True)
    table.add_column("Context", no_wrap=True)
    table.add_column("Tried/Del", justify="right", no_wrap=True)
    table.add_column("Best Payload", overflow="fold", max_width=40)

    reportable.sort(key=lambda tc: tc.confidence_score, reverse=True)
    for tc in reportable:
        color = _STATE_COLOR.get(tc.state.value, "white")
        payload_display = (tc.payload_used or "").strip()
        if len(payload_display) > 38:
            payload_display = payload_display[:35] + "..."

        tried = len(tc.payloads_tried)
        delivered = tc.evidence.get("payloads_delivered_count", 0)
        role = tc.param_role or "unknown"
        role_icon = _ROLE_ICON.get(role, "  ")

        # Extra flags
        flags = []
        if tc.evidence.get("waf_detected"):
            flags.append("[magenta]WAF[/magenta]")
        if tc.evidence.get("csp_present"):
            flags.append("[cyan]CSP[/cyan]")
        if tc.evidence.get("browser_execution"):
            flags.append("[red]EXEC[/red]")
        if tc.evidence.get("reproducible"):
            flags.append("[green]REPRO[/green]")
        state_display = f"[{color}]{tc.state.value}[/{color}]"
        if flags:
            state_display += " " + " ".join(flags)

        table.add_row(
            state_display,
            f"[{color}]{tc.confidence_score}[/{color}]",
            tc.target.url,
            tc.parameter,
            f"{role_icon} {role}",
            tc.context or "-",
            f"{tried}/{delivered}",
            payload_display or "-",
        )
    console.print(table)

    # Confidence breakdown for the top finding
    top = reportable[0]
    if top.evidence:
        _print_confidence_breakdown(top, console)


def _print_confidence_breakdown(tc: TestCase, console: Console) -> None:
    from ..intelligence.scoring import ConfidenceScorer
    scorer = ConfidenceScorer()
    rows = scorer.explain(tc)
    if not rows:
        return

    lines = [f"\n[bold]Confidence breakdown for top finding[/bold] (param=[cyan]{tc.parameter}[/cyan]):"]
    for row in rows:
        w = row["weight"]
        sign = "+" if w > 0 else ""
        col = "green" if w > 0 else "red"
        lines.append(f"  [{col}]{sign}{w:3d}[/{col}]  {row['evidence']}")
    lines.append(f"       ── Total: [bold]{tc.confidence_score}/100[/bold]")

    # Transformation summary
    ts = tc.context_detail.get("transformation_summary", "")
    if ts:
        lines.append(f"\n  [dim]Transforms: {ts}[/dim]")

    # CSP note
    csp_note = tc.evidence.get("csp_note", "")
    if csp_note:
        lines.append(f"  [dim]CSP: {csp_note[:120]}[/dim]")

    console.print("\n".join(lines))

