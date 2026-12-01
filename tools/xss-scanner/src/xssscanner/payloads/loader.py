"""Custom payload file loader.

Accepts a plain text file — one payload per line. Blank lines and lines
whose first non-whitespace character is '#' are skipped (comments).
Leading/trailing whitespace is stripped from each payload. The file is
read once at scan start; nothing is re-read mid-scan.

Each line becomes a PayloadEntry with:
  context  = "custom"   (distinct from every library context name so the
                          selector can tell them apart and reports can label
                          them clearly as user-supplied)
  technique = "custom:<original_payload_truncated>"
  tags     = ["custom"]

There is no minimum or maximum length restriction — if you wrote it in the
file, the scanner fires it. Budget limits (budgets.detection) still apply
if --payloads is combined with the default library, but when --payloads is
used *alone* (which is the default behaviour of the flag) the full custom
list is used regardless of the detection budget, since you supplied exactly
the payloads you want tested and silently truncating your list would be
confusing.
"""
from pathlib import Path
from .library import PayloadEntry


def load_payload_file(path: str) -> list[PayloadEntry]:
    """Read a payload file and return a list of PayloadEntry objects.

    Raises FileNotFoundError (from Path.read_text) if the file doesn't
    exist — let it propagate so the CLI can report a clear error rather
    than silently falling back to the default library.
    """
    raw = Path(path).read_text(encoding="utf-8", errors="replace")
    entries = []
    for lineno, line in enumerate(raw.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Truncate the technique label so very long payloads don't wreck
        # the terminal table layout.
        label = stripped if len(stripped) <= 60 else stripped[:57] + "..."
        entries.append(PayloadEntry(
            payload=stripped,
            context="custom",
            technique=f"custom:{label}",
            tags=["custom"],
        ))
    return entries
