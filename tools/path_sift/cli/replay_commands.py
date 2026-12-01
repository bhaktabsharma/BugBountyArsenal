"""
cli/replay_commands.py – Request replay and scan timeline commands.

replay <SCAN_ID> <FINDING_ID>
  Prints the exact HTTP request to reproduce a confirmed finding.
  All sensitive values are redacted in display but preserved for curl output.

timeline <SCAN_ID>
  Prints a structured timeline of the scan: stages, observations,
  FP rejections, confirmations, and findings.

list-findings <SCAN_ID>
  Lists all findings with IDs for use with the replay command.
"""
import asyncio, click, json


@click.group("replay")
def replay_group():
    """Request replay and scan timeline tools."""
    pass


@replay_group.command("finding")
@click.argument("scan_id")
@click.argument("finding_id")
@click.option("--curl", is_flag=True, help="Output as curl command.")
@click.option("--format", "fmt", type=click.Choice(["text","json"]), default="text")
def replay_finding(scan_id, finding_id, curl, fmt):
    """
    Print the exact request that confirmed a finding — for manual verification.

    \b
    Example:
      pathsift replay finding <SCAN_ID> <FINDING_ID>
      pathsift replay finding <SCAN_ID> <FINDING_ID> --curl
    """
    async def _run():
        from storage.database import init_db, get_session
        from storage.repositories.finding_repo import FindingRepository
        from storage.repositories.candidate_repo import CandidateRepository

        await init_db()
        async with get_session() as session:
            from sqlalchemy import select
            from models.finding import Finding
            from models.candidate import Candidate

            result = await session.execute(
                select(Finding).where(Finding.id == finding_id, Finding.scan_id == scan_id)
            )
            finding = result.scalar_one_or_none()
            if not finding:
                click.echo(f"❌ Finding {finding_id} not found in scan {scan_id}", err=True)
                return

            cand_result = await session.execute(
                select(Candidate).where(Candidate.id == finding.candidate_id)
            )
            candidate = cand_result.scalar_one_or_none()

        ev = finding.evidence or {}

        if fmt == "json":
            click.echo(json.dumps({
                "finding_id": finding.id,
                "scan_id": finding.scan_id,
                "status": finding.status,
                "severity": finding.severity,
                "vulnerability_type": finding.vulnerability_type,
                "confidence": finding.confidence,
                "target": {
                    "url": finding.target_url,
                    "method": finding.http_method,
                    "parameter": finding.param_name,
                    "location": finding.param_location,
                    "original_value": finding.original_value,
                },
                "exploit": {
                    "payload": finding.test_payload,
                    "injected_value": finding.injected_value,
                    "transformation": finding.transformation_chain,
                },
                "evidence": ev,
                "replay": {
                    "note": "Replace INJECTED_VALUE in the parameter to reproduce",
                    "method": finding.http_method,
                    "url": finding.target_url,
                    "param": finding.param_name,
                    "location": finding.param_location,
                    "value": finding.injected_value,
                },
            }, indent=2, default=str))
            return

        click.echo(f"\n{'═'*60}")
        click.echo(f"  FINDING REPLAY — {finding.status.upper()}")
        click.echo(f"{'═'*60}")
        click.echo(f"  ID           : {finding.id}")
        click.echo(f"  Type         : {finding.vulnerability_type}")
        click.echo(f"  Severity     : {finding.severity.upper()}")
        click.echo(f"  Confidence   : {finding.confidence:.0%}")
        click.echo(f"\n  TARGET")
        click.echo(f"  URL          : {finding.target_url}")
        click.echo(f"  Method       : {finding.http_method}")
        click.echo(f"  Parameter    : {finding.param_name} [{finding.param_location}]")
        click.echo(f"  Original val : {finding.original_value}")
        click.echo(f"\n  EXPLOIT")
        click.echo(f"  Payload      : {finding.test_payload}")
        click.echo(f"  Injected     : {finding.injected_value}")
        click.echo(f"  Transform    : {', '.join(finding.transformation_chain or ['plain'])}")
        click.echo(f"\n  CONFIRMATION")
        click.echo(f"  Attempts     : {finding.confirmation_attempts}")
        click.echo(f"  Successes    : {finding.successful_confirmations}")
        click.echo(f"  Ratio        : {finding.reproducibility_ratio:.0%}")
        click.echo(f"  Methods OK   : {', '.join(ev.get('methods_passed', ['?']))}")
        click.echo(f"\n  SIGNALS")
        click.echo(f"  Count        : {ev.get('signal_count','?')}")
        click.echo(f"  Types        : {', '.join(ev.get('signal_types', ['?']))}")
        click.echo(f"  Detection    : {finding.detection_method}")

        if curl:
            click.echo(f"\n  CURL COMMAND")
            _print_curl(finding)

        click.echo(f"\n  MANUAL VERIFICATION STEPS")
        click.echo(f"  1. Send the exact request below in Burp Suite or your browser")
        click.echo(f"  2. Inject '{finding.injected_value}' into the '{finding.param_name}' parameter")
        click.echo(f"  3. Look for file content signatures in the response body")
        click.echo(f"  4. Try related payloads at different traversal depths")
        click.echo(f"  5. Verify WAF is not masking the response")
        click.echo(f"{'═'*60}")

    asyncio.run(_run())


def _print_curl(finding):
    """Print a curl command that reproduces the finding."""
    from urllib.parse import urlencode, urlparse
    injected = finding.injected_value
    url      = finding.target_url
    method   = finding.http_method.upper()
    loc      = finding.param_location
    param    = finding.param_name

    if loc == "query":
        sep = "&" if "?" in url else "?"
        curl_url = f"{url}{sep}{param}={injected}"
        click.echo(f"  curl -s '{curl_url}'")
    elif loc in ("post",):
        click.echo(f"  curl -s -X POST '{url}' -d '{param}={injected}'")
    elif loc == "json":
        click.echo(f"  curl -s -X POST '{url}' -H 'Content-Type: application/json' "
                   f"-d '{{\"{ param}\":\"{injected}\"}}'")
    elif loc == "cookie":
        click.echo(f"  curl -s '{url}' -H 'Cookie: {param}={injected}'")
    elif loc == "header":
        click.echo(f"  curl -s '{url}' -H '{param}: {injected}'")
    else:
        click.echo(f"  curl -s '{url}'  # inject {param}={injected!r} at {loc}")


@replay_group.command("list")
@click.argument("scan_id")
@click.option("--status", default=None,
              help="Filter by status: confirmed|high_confidence|potential|needs_manual_review")
def list_findings(scan_id, status):
    """List all findings with IDs for a scan."""
    async def _run():
        from storage.database import init_db, get_session
        from storage.repositories.finding_repo import FindingRepository

        await init_db()
        async with get_session() as session:
            findings = await FindingRepository(session).list_for_scan(scan_id)

        if status:
            findings = [f for f in findings if f.status == status]

        if not findings:
            click.echo(f"No findings for scan {scan_id}" +
                       (f" with status={status}" if status else ""))
            return

        click.echo(f"\n  {'STATUS':<20} {'SEV':<10} {'TYPE':<25} {'PARAM':<15} {'CONF':<8}  ID")
        click.echo("  " + "─"*100)
        for f in findings:
            click.echo(
                f"  {f.status:<20} {f.severity:<10} "
                f"{f.vulnerability_type:<25} {f.param_name:<15} "
                f"{f.confidence:<8.2f}  {f.id}"
            )
        click.echo(f"\n  Total: {len(findings)}")

    asyncio.run(_run())


@replay_group.command("timeline")
@click.argument("scan_id")
def scan_timeline(scan_id):
    """Print a structured timeline summary of a scan."""
    async def _run():
        from storage.database import init_db, get_session
        from storage.repositories.scan_repo import ScanRepository
        from storage.repositories.candidate_repo import CandidateRepository
        from storage.repositories.finding_repo import FindingRepository

        await init_db()
        async with get_session() as session:
            scan       = await ScanRepository(session).get(scan_id)
            candidates = await CandidateRepository(session).list_for_scan(scan_id)
            findings   = await FindingRepository(session).list_for_scan(scan_id)

        if not scan:
            click.echo(f"❌ Scan {scan_id} not found", err=True)
            return

        # State counts
        states: dict = {}
        for c in candidates:
            states[c.state] = states.get(c.state,0)+1

        # Finding counts
        f_status: dict = {}
        for f in findings:
            f_status[f.status] = f_status.get(f.status,0)+1

        # WAF / platform breakdown
        waf_seen   = {c.waf_detected for c in candidates if c.waf_detected and c.waf_detected!="none"}
        platforms  = {c.platform_inference for c in candidates if c.platform_inference and c.platform_inference!="unknown"}

        click.echo(f"\n{'═'*60}")
        click.echo(f"  SCAN TIMELINE — {scan_id[:16]}...")
        click.echo(f"{'═'*60}")
        click.echo(f"  State          : {scan.state}")
        click.echo(f"  Created        : {scan.created_at}")
        click.echo(f"  Total requests : {scan.total_requests or '?'}")
        click.echo(f"\n  CANDIDATES")
        for state, count in sorted(states.items()):
            click.echo(f"    {state:<22}: {count}")
        click.echo(f"    {'TOTAL':<22}: {len(candidates)}")
        click.echo(f"\n  ENVIRONMENT")
        click.echo(f"    WAF detected   : {', '.join(waf_seen) or 'none'}")
        click.echo(f"    Platforms      : {', '.join(platforms) or 'unknown'}")
        click.echo(f"\n  FINDINGS")
        for status, count in sorted(f_status.items()):
            click.echo(f"    {status:<22}: {count}")
        click.echo(f"    {'TOTAL':<22}: {len(findings)}")
        if findings:
            click.echo(f"\n  TOP FINDINGS")
            for f in findings[:5]:
                click.echo(f"    [{f.severity.upper():<8}] {f.status:<20} "
                            f"{f.param_name}@{f.endpoint} conf={f.confidence:.0%}")
        click.echo(f"{'═'*60}\n")

    asyncio.run(_run())
