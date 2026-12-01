"""cli/config_commands.py – Config management with all 7 profiles."""
import click, json
from config.loader import PROFILES, load_config

@click.group("config")
def config_group():
    """Configuration management."""
    pass

@config_group.command("validate")
@click.option("--profile",default="balanced",help="Profile to validate.")
def validate(profile):
    try:
        cfg = load_config(profile)
        click.echo(f"✅ Profile '{profile}' is valid.\n")
        click.echo(json.dumps(cfg,indent=2))
    except ValueError as e:
        click.echo(f"❌ {e}", err=True)

@config_group.command("list-profiles")
def list_profiles():
    """List all available scan profiles with key settings."""
    click.echo("\n  Available profiles:\n")
    click.echo(f"  {'Profile':<12} {'Req/Cand':>8} {'RPS':>6} {'Confirms':>9} {'Encodings':>9}  Notes")
    click.echo("  " + "-"*72)
    notes = {
        "passive":   "baseline + WAF detection only, no active testing",
        "fast":      "quick wins, high concurrency, minimal encodings",
        "balanced":  "default — good coverage, reasonable speed",
        "thorough":  "deep payload coverage, strict confirmation",
        "strict":    "maximum accuracy, all encodings, 5 confirmation methods",
        "stealth":   "low-noise, slow rate, randomized delays",
        "enterprise":"all payload families, all encodings, full coverage",
    }
    for name, cfg in PROFILES.items():
        enc_count = len(cfg["enabled_encodings"])
        click.echo(f"  {name:<12} {cfg['max_requests_per_candidate']:>8} "
                   f"{cfg['rate_limit_rps']:>6.1f} {cfg['confirmation_attempts']:>9} "
                   f"{enc_count:>9}  {notes.get(name,'')}")
    click.echo()
