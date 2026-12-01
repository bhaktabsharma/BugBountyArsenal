"""
cli/resume_commands.py – Resume, pause, cancel, and status commands.
"""
import asyncio
import click
import json


@click.group("scan-control")
def resume_group():
    """Scan lifecycle management (resume / pause / cancel / status)."""
    pass


@resume_group.command("resume")
@click.argument("scan_id")
def resume_cmd(scan_id):
    """Resume an interrupted scan by SCAN_ID."""
    from core.engine import ScanEngine
    click.echo(f"▶  Resuming scan {scan_id} ...")
    engine = ScanEngine()
    try:
        final_id = asyncio.run(engine.resume_scan(scan_id))
        click.echo(f"✅ Scan {final_id} completed.")
    except ValueError as exc:
        click.echo(f"❌ {exc}", err=True)


@resume_group.command("pause")
@click.argument("scan_id")
def pause_cmd(scan_id):
    """
    Mark a scan as paused in the database.

    Note: The scan must be resumed via the 'resume' command.
    In a long-running process this happens in real-time;
    here it updates the database state so a future resume knows where to start.
    """
    async def _pause():
        from storage.database import init_db, get_session
        from storage.repositories.scan_repo import ScanRepository
        await init_db()
        async with get_session() as session:
            repo = ScanRepository(session)
            scan = await repo.get(scan_id)
            if not scan:
                click.echo(f"❌ Scan {scan_id} not found.", err=True)
                return
            await repo.update_state(scan, "paused")
        click.echo(f"⏸  Scan {scan_id} marked as paused.")

    asyncio.run(_pause())


@resume_group.command("cancel")
@click.argument("scan_id")
def cancel_cmd(scan_id):
    """Cancel a scan by SCAN_ID."""
    async def _cancel():
        from storage.database import init_db, get_session
        from storage.repositories.scan_repo import ScanRepository
        await init_db()
        async with get_session() as session:
            repo = ScanRepository(session)
            scan = await repo.get(scan_id)
            if not scan:
                click.echo(f"❌ Scan {scan_id} not found.", err=True)
                return
            await repo.update_state(scan, "cancelled")
        click.echo(f"🛑 Scan {scan_id} cancelled.")

    asyncio.run(_cancel())


@resume_group.command("status")
@click.argument("scan_id")
@click.option("--json-output", is_flag=True, help="Output as JSON.")
def status_cmd(scan_id, json_output):
    """Show status and statistics for a scan."""
    from core.engine import get_scan_status

    async def _status():
        from storage.database import init_db
        await init_db()
        return await get_scan_status(scan_id)

    data = asyncio.run(_status())

    if json_output:
        click.echo(json.dumps(data, indent=2))
    else:
        click.echo(f"\n  Scan ID  : {data.get('scan_id')}")
        click.echo(f"  State    : {data.get('state')}")
        click.echo(f"  Requests : {data.get('requests_used')}")
        click.echo(f"  Candidates: {data.get('total_candidates')}")
        click.echo(f"  Findings : {data.get('total_findings')}")
        click.echo(f"\n  Candidate States:")
        for state, count in (data.get("candidate_states") or {}).items():
            click.echo(f"    {state}: {count}")
        click.echo(f"\n  Finding Statuses:")
        for status, count in (data.get("findings") or {}).items():
            click.echo(f"    {status}: {count}")
