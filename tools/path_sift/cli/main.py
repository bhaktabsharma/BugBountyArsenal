"""cli/main.py – PathSift v4 entry point."""
import click
from version import VERSION, APP_NAME
from cli.scan_commands   import scan
from cli.resume_commands import resume_group
from cli.config_commands import config_group
from cli.report_commands import report
from cli.replay_commands import replay_group

@click.group()
@click.version_option(version=VERSION, prog_name=APP_NAME)
def cli():
    f"""
    {APP_NAME} v{VERSION} — Professional LFI & Path Traversal Scanner.
    Authorized penetration testing and bug bounty programs only.
    """
    pass

cli.add_command(scan)
cli.add_command(resume_group,  name="scan-control")
cli.add_command(config_group,  name="config")
cli.add_command(report)
cli.add_command(replay_group,  name="replay")
