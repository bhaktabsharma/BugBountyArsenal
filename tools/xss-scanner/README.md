# xss-scanner

A context-aware reflected XSS scanner built for **authorized** security
testing — bug bounty programs, penetration tests, and your own
applications. It doesn't just fire a wordlist at a parameter: it baselines
the target, confirms reflection with a unique per-parameter marker,
identifies *where* in the DOM the reflection landed, selects payloads
appropriate to that context, confirms the payload actually survives
unescaped, and (optionally) validates real JavaScript execution in a
headless browser before calling anything "confirmed."

> **Authorized use only.** Only scan systems you own or have explicit
> written permission to test. Unauthorized scanning may be illegal in your
> jurisdiction. See [LICENSE](LICENSE).

## What's new in v0.3.0

Phase 1 of a multi-phase platform upgrade: a proper Candidate → TestCase →
Probe → Observation/Evidence data model, a real scan state machine
(`scan`/`status`/`pause`/`resume`/`cancel`/`report`/`export` — pause/resume
work from a separate terminal while a scan is running), and a
non-destructive schema migration so an existing v0.2.0 database keeps
working. Full details, including three real bugs caught and fixed during
live testing of this release, in [CHANGELOG.md](CHANGELOG.md).

The old flat invocation (`xss-scanner <url> --no-browser ...`) still
works unchanged.

## Architecture

```
src/xssscanner/
├── cli.py                   # scan/status/pause/resume/cancel/report/export subcommands
├── config.py                # AppConfig — loaded from configs/*.yaml
├── core/
│   ├── models.py             # Target, Candidate, TestCase, Probe, Observation, Evidence, Finding,
│   │                         # ScanState/ProbeStatus/ProbePhase/FindingState
│   ├── engine.py              # ScanEngine — expands targets → Candidates → TestCases, runs the
│   │                         # pipeline, records probes/observations/evidence, drives pause/resume
│   ├── pipeline.py            # generic step-runner; checks a pause_checker before every step
│   ├── url_utils.py           # single source of truth for query-param injection
│   └── repro.py               # builds a copy-pasteable reproduction command per finding
├── http/
│   ├── client.py               # httpx wrapper: retries, rate limiting, WAF-aware backoff
│   └── rate_limiter.py         # token-bucket (global + per-host) + concurrency semaphore
├── baseline/collector.py     # captures the un-injected response for diffing
├── intelligence/
│   ├── reflection_analyzer.py  # injects a unique marker, detects reflection + encoding
│   ├── context_classifier.py   # DOM-aware (BeautifulSoup) — tag/attribute/quote-char precision
│   ├── scoring.py               # weighted 0–100 confidence score, fully explainable
│   └── waf_detector.py          # fingerprints common WAF/CDN block pages
├── payloads/
│   ├── library.py               # ~90 payloads across 8 contexts + WAF-evasion + blind-XSS
│   └── selector.py               # context + budget + waf_evasion aware selection
├── browser/manager.py         # Playwright validation: real alert/confirm/prompt hooking, screenshots
├── storage/
│   ├── models_orm.py            # SQLAlchemy schema: scans, candidates, test_cases, probes,
│   │                            # observations, evidence, schema_meta
│   └── database.py               # async SQLite persistence, migration, scan state machine
└── reporting/
    ├── html_report.py            # self-contained dark-themed dashboard (no CDN dependency)
    ├── markdown_report.py         # bug-bounty-submission-ready format
    ├── json_report.py             # structured machine-readable output
    ├── csv_report.py              # flat spreadsheet export
    └── terminal_report.py         # rich-based CLI summary

tests/
├── apps/vuln_app.py          # local deliberately-vulnerable Flask app for validation (never deploy this)
└── test_*.py                 # unit tests — payloads, scoring, context classifier, url_utils,
                               # engine, database migration, state machine
```

## Installation

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
playwright install chromium   # only needed if you want browser validation (on by default)
```

## Quick start

```bash
# Single target, every query parameter, full pipeline including browser validation
xss-scanner "https://target.example/search?q=test&category=books"

# Skip browser validation (faster, no Playwright/Chromium needed)
xss-scanner "https://target.example/search?q=test" --no-browser

# Test a specific parameter only
xss-scanner "https://target.example/search?q=test&id=5" --param q

# POST form / JSON body parameter
xss-scanner "https://target.example/submit" --location form --param comment
xss-scanner "https://target.example/api/save" --location json_body --param title

# Batch scan from a recon output file (one URL per line)
xss-scanner scan --targets-file urls.txt --no-browser

# Route through Burp/ZAP, add auth
xss-scanner "https://target.example/search?q=test" \
  --proxy http://127.0.0.1:8080 \
  --header "Authorization: Bearer <token>" \
  --cookie "session=<value>"

# Prefer WAF-evasion payload variants
xss-scanner "https://target.example/search?q=test" --waf-evasion

# Use a stealth (low-and-slow) or aggressive rate profile
xss-scanner "https://target.example/search?q=test" --config configs/stealth.yaml
```

Every run writes JSON + HTML + Markdown reports to `reports/` (configurable
via `--output-dir` or `reporting.output_dir` in the config) and persists
every candidate/test case/probe/observation/evidence row to
`scan_results.db` (SQLite).

### Scan lifecycle: status / pause / resume / cancel

A scan started with `xss-scanner scan ...` (or the bare `xss-scanner <url>`
form) can be inspected and controlled **from a different terminal** while
it's still running, since state is coordinated through the shared SQLite
file:

```bash
# terminal 1 — kick off a scan and note the scan ID it prints
xss-scanner scan --targets-file urls.txt --scan-id my-scan-1

# terminal 2 — while it's running
xss-scanner status --scan-id my-scan-1
xss-scanner pause --scan-id my-scan-1     # stops after in-flight candidates finish
xss-scanner status --scan-id my-scan-1    # confirm it's paused, see what's pending

# later — pick up exactly where it left off, same headers/cookies/config, no re-typing
xss-scanner resume --scan-id my-scan-1

# or, instead of pausing:
xss-scanner cancel --scan-id my-scan-1

# after a scan finishes (or between pauses), regenerate reports without re-scanning
xss-scanner report --scan-id my-scan-1 --format html
xss-scanner export --scan-id my-scan-1 --format csv
```

Run `xss-scanner --help` or `xss-scanner <subcommand> --help` for the full
flag list.

## Config profiles

- `configs/default.yaml` — balanced.
- `configs/aggressive.yaml` — higher concurrency/rate + wider payload budgets, for environments where you have explicit authorization for higher volume.
- `configs/stealth.yaml` — low-and-slow, for programs whose scope requires gentle traffic. **Check the program's rules before scanning** — profiles here don't substitute for reading the scope.

## Payload library

`payloads/library.py` groups payloads by the output context they target:
`html_text`, `attribute`, `javascript`, `url`, `css`, `html_comment`,
plus a `polyglot` set for when context identification is uncertain, an
`EVASION` set (case variation, encoding tricks, obfuscated function names)
layered on when `--waf-evasion` is set or a WAF was already detected on the
target, and a `blind` set for out-of-band XSS (fill in your own authorized
collaborator/webhook domain — nothing here points at a live listener).
Every entry carries a `technique` label so reports explain *why* a payload
was chosen, not just what it was.

## Local test target

`tests/apps/vuln_app.py` is a deliberately vulnerable Flask app covering
every context the scanner detects, plus a `/safe` negative-control endpoint
(normal Jinja2 autoescaping — the scanner should report this clean), a
`/waf-sim` endpoint that mimics a naive keyword-filtering WAF, and a
`/slow` endpoint (deliberate delay) for exercising pause/resume against a
real concurrency window. **Never deploy this app anywhere reachable from
the internet.**

```bash
python tests/apps/vuln_app.py &      # http://127.0.0.1:5000
xss-scanner "http://127.0.0.1:5000/html_text?q=test" --no-browser
```

Or via Docker Compose (builds both the vuln app and the scanner, waits for
the app's healthcheck before scanning):

```bash
docker compose up --build
```

## Testing

```bash
pytest tests/ --ignore=tests/apps
```

## Known limitations

Documented honestly rather than left implied by an unused config flag:

- **Reflected XSS only.** Stored, DOM-based, and blind XSS are not
  independently detected — `detection.stored`/`dom`/`blind` are `false` by
  default for that reason. The payload library includes DOM-sink-oriented
  and blind-XSS payload families you can fire manually against a
  suspected sink; the scanner doesn't yet crawl for or auto-confirm those
  classes itself. (Tracked as later phases — see Roadmap.)
- **Browser validation only supports query-string targets.** Form/JSON
  body findings are scored from HTTP-level breakout confirmation only
  (`payload_delivered`), not in-browser execution — Playwright's `page.goto`
  can't submit an arbitrary POST body the way a `<form>` can.
- **Pause/resume checkpointing is per-candidate, not per-pipeline-step.**
  If pause lands while a candidate is mid-pipeline, that candidate's
  partial progress is discarded (not persisted) and `resume` retries it
  from scratch — simpler and safer than resuming from an uncertain
  half-finished state, at the cost of repeating a few requests.
- **Reproducibility check is a single repeat request**, not a statistical
  sample — flaky/rate-limited endpoints can still occasionally mis-score.
- **WAF detection is signature + status-code based**, not exhaustive — a
  WAF with fully custom block pages and no distinctive status code may go
  undetected.

## Roadmap

This upgrade is being delivered in phases rather than as one large,
harder-to-verify change:

- **Phase 1 (this release)** — Candidate/TestCase/Probe/Observation/Evidence
  data model, scan state machine (pause/resume/cancel), CLI subcommands,
  non-destructive migrations.
- **Phase 2** — DOM & client-side analysis: source→sink flow tracking,
  postMessage XSS, JSON-to-DOM XSS, mutation XSS, client-side template
  injection indicators. Needs deeper browser instrumentation than the
  current execution-marker check.
- **Phase 3** — Stored XSS workflow engine (submit → navigate → confirm,
  multi-user). Can't be fully generic — needs a per-target workflow
  definition (where to submit, where the content later renders).
- **Phase 4** — Blind XSS / out-of-band correlation. Needs an OOB callback
  listener (self-hosted or an existing collaborator service) — the payload
  library already has a `blind` family with an explicit `{callback}`
  placeholder ready for this.

## License

MIT — see [LICENSE](LICENSE). Not legal advice; you are responsible for
having proper authorization before scanning anything.
