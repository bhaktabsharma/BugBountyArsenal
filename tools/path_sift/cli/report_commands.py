"""
cli/report_commands.py – Generate or re-generate reports from an existing scan.
"""
import asyncio
import click


@click.command("report")
@click.argument("scan_id")
@click.option(
    "--format", "-f", "fmt",
    type=click.Choice(["html", "json", "csv", "markdown", "all"]),
    default="html", show_default=True,
)
@click.option("--output", "-o", default=None, help="Output file or base path.")
def report(scan_id, fmt, output):
    """
    Generate a report for an existing scan.

      pathsift report <SCAN_ID> --format html
      pathsift report <SCAN_ID> --format all --output pentest_report
    """
    from storage.database import init_db, get_session
    from storage.repositories.scan_repo import ScanRepository
    from storage.repositories.candidate_repo import CandidateRepository
    from storage.repositories.finding_repo import FindingRepository
    from reporting.generators import generate_html, generate_json, generate_csv, generate_markdown

    async def _run():
        await init_db()
        async with get_session() as session:
            scan = await ScanRepository(session).get(scan_id)
            if not scan:
                click.echo(f"❌ Scan {scan_id} not found.", err=True)
                return
            candidates = await CandidateRepository(session).list_for_scan(scan_id)
            findings   = await FindingRepository(session).list_for_scan(scan_id)

        formats = ["html", "json", "csv", "markdown"] if fmt == "all" else [fmt]
        ext_map = {"html": ".html", "json": ".json", "csv": ".csv", "markdown": ".md"}

        for f_fmt in formats:
            content = {
                "html":     lambda: generate_html(scan, findings, candidates),
                "json":     lambda: generate_json(scan, findings, candidates),
                "csv":      lambda: generate_csv(findings),
                "markdown": lambda: generate_markdown(scan, findings, candidates),
            }[f_fmt]()

            base = output or f"pathsift_{scan_id[:8]}"
            path = f"{base}{ext_map[f_fmt]}" if fmt == "all" else (output or f"{base}{ext_map[f_fmt]}")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(content)
            click.echo(f"📄 {f_fmt.upper()} report: {path}")

    asyncio.run(_run())
