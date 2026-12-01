# Changelog

## v0.3.0 — Platform upgrade, Phase 1 (core engine & state machine)

This is the first of a multi-phase upgrade toward a full XSS detection/
validation/reporting platform. Phase 1 covers the structural foundation:
a proper data model, a real scan lifecycle with pause/resume/cancel, and
the CLI restructure everything else builds on. Phases 2–4 (DOM/client-side
analysis, stored-XSS workflows, blind-XSS OOB correlation) are tracked
separately and not part of this release.

### New: Candidate → TestCase → Probe → Observation/Evidence data model

Previously a single mutable `TestCase` object *was* the entire record of a
parameter's pipeline run — no separate identity for "the thing worth
testing" versus "what happened when we tested it." Added:

- **Candidate** — a normalized (method, url-shape, parameter, location)
  with a *stable, scan-independent* identity (`core.models.
  candidate_identity`) — `?q=1` and `?q=2` are the same candidate, and the
  same candidate tested across two different scans (e.g. a resumed scan)
  is recognisably the same row rather than two unrelated ones.
- **Probe** — one discrete HTTP or browser request/action performed while
  running a TestCase (the baseline request, the reflection-marker request,
  each payload attempt, each browser validation attempt, the
  reproducibility recheck). Every one of these is now persisted, not just
  the "interesting" ones — a false-positive parameter still has a visible
  baseline+reflection audit trail.
- **Observation** — one raw captured artifact from a Probe (HTTP response
  summary, browser execution marker, screenshot reference).
- **Evidence** — an interpreted signal (reflection / breakout / browser
  execution / reproducibility / WAF interference / instability) synthesized
  from the final evidence dict at pipeline finalization, referencing the
  Observations behind it — a structured, queryable audit trail rather than
  only an in-memory dict that disappears when the process exits.

TestCase itself is unchanged in shape — existing code reading `tc.evidence`
/ `tc.state` / `tc.context` keeps working; this is additive.

### New: real scan state machine with pause/resume/cancel

- `ScanState`: CREATED → RUNNING → PAUSED/RESUMING → COMPLETED/FAILED/CANCELLED,
  persisted on the `scans` table.
- `xss-scanner pause --scan-id X` / `cancel --scan-id X` / `status --scan-id X`
  work from a **separate terminal/process** while a scan is running,
  coordinating through the shared SQLite file (WAL mode enabled so the
  concurrent reads/writes don't lock each other out).
- `xss-scanner resume --scan-id X` reconstructs the full pending workload
  — including original headers/cookies/body — from what was persisted at
  scan start, and re-uses the original scan's config automatically. It
  continues TestCase IDs from where the scan left off rather than
  restarting the counter (which would have collided with existing
  `record_id`s).
- **Bug caught during testing:** the pause/cancel check initially only ran
  once per candidate at dispatch time. For a scan whose candidate count fit
  inside the engine's concurrency window, every candidate was already past
  that single check within milliseconds of starting — pause/cancel would
  silently do nothing until the *next* scan invocation. Fixed by having
  `Pipeline.run()` check a `pause_checker` before every step, not just
  once before the whole pipeline; verified live with a deliberately slow
  endpoint plus a pause and a cancel run, each stopping mid-flight with
  candidates correctly left pending for resume.
- **Bug caught during testing:** timestamps round-tripped through SQLite
  lose their timezone (`datetime.fromisoformat()` on the stored value comes
  back naive), and subtracting a naive datetime from
  `datetime.now(timezone.utc)` (as the report generators do to compute scan
  duration) raised `TypeError: can't subtract offset-naive and
  offset-aware datetimes` — meaning a `resume` or `report` run would
  complete the actual work correctly but then crash while writing the
  final report. Fixed with a `_parse_dt()` helper that normalizes any
  timestamp read back from the database to UTC-aware before it's used in
  arithmetic.

### New: lightweight, non-destructive schema migration

`Base.metadata.create_all()` only creates whole new tables — it does not
add new columns to a table that already exists. A v0.2.0 `scan_results.db`
opened by v0.3.0 needs `state`/`pause_requested`/`candidates_json` on
`scans` and `candidate_id`/`payloads_tried_json` on `test_cases`, none of
which existed before. `Database._migrate()` applies `ALTER TABLE ADD
COLUMN` for each new column (idempotent — safe to run on every startup)
and tracks a schema version in a new `schema_meta` table. Verified against
a simulated legacy database: existing scan and finding rows (including a
real confirmed-XSS payload) survive completely intact, and the new
columns/tables appear with sensible defaults.

### New: CLI subcommands

`xss-scanner scan|status|pause|resume|cancel|report|export`. The old flat
invocation (`xss-scanner <url> --no-browser ...`) still works — it's
treated as an implicit `scan` — so no existing script or muscle memory
breaks. `report`/`export`/`status` reconstruct everything from the
database, so they work as a *separate* process from the one that ran the
scan (verified: ran a scan in one Python process, closed it, then loaded
and generated both JSON and HTML reports from a second process with no
shared memory).

- **Bug caught during testing:** the reconstruction path referenced
  `payloads_tried` from a nonexistent evidence dict key — the list of all
  attempted payloads (not just the winning one) was never actually
  persisted anywhere, only kept in memory for the lifetime of the
  original scan process. Added a real `payloads_tried_json` column instead.

### New: CSV export

`xss-scanner export --scan-id X --format csv` — flat, spreadsheet-friendly
finding export, alongside the existing JSON/HTML/Markdown formats.

### Fixed: circular import fragility

Importing `xssscanner.storage` (or anything that pulled it in) before
`xssscanner.core.engine` had ever been imported raised `ImportError:
cannot import name 'Database' from partially initialized module` —
`storage.database` imports `core.models`, which triggered `core/__init__.py`,
which eagerly imported `core.engine`, which imports `storage.database` —
a genuine circular dependency that happened not to be hit by the CLI's own
import order, but broke as soon as any other entry point (e.g. a script
importing the storage layer directly, or these very tests) imported things
in a different order. Fixed by not eagerly importing `ScanEngine` from
`core/__init__.py` — it's imported directly (`from xssscanner.core.engine
import ScanEngine`) everywhere it's used, which was already true for every
existing call site.

## v0.2.0 — Upgrade pass

### Critical bug fixes

- **Browser validation crashed on every call.** `browser/manager.py` read
  `target.parameter`, a field that doesn't exist on `Target` (it only has
  `parameters`, a list). Every call raised `AttributeError`, was caught by
  a bare `except Exception`, and silently capped every finding at
  `POTENTIAL_XSS` — confirmed XSS was never actually reachable.
- **Multi-parameter URLs only ever tested one parameter.** The engine
  created one `TestCase` per *URL*, and the reflection analyzer returned as
  soon as *any* parameter reflected. A URL like `?q=..&search=..&id=..`
  silently dropped two of its three parameters. `TestCase` is now scoped
  to a single `(target, parameter, location)` triple, and a target expands
  into one test case per parameter before the pipeline runs.
- **HTTP client never closed its connection pool.** `HttpClient` lazily
  created an `httpx.AsyncClient` and nothing ever called `.aclose()`.
  Fixed via explicit `close()` / async-context-manager use in the engine.
- **CLI output was blank.** `cli.py` read `finding.details.get('url')` /
  `'parameter'` — keys that were never actually set on `Finding.details`.
- **Persistence was a no-op.** `storage/database.py::save_test_case` was
  the string `pass`, despite the README describing a full SQLite schema
  with crash recovery and deduplication. Replaced with real SQLAlchemy
  models and async persistence.
  - **Follow-up bug caught during testing:** the first version of this fix
    used the in-memory `TestCase.id` (a small integer that restarts at 1
    for every new scan) as the SQL primary key, so a second scan's test
    case #1 silently overwrote the first scan's test case #1 via
    `session.merge()`. Fixed by using a scan-scoped `record_id`
    (`"{scan_id}:{id}"`) as the actual primary key.
- **Confidence scoring had dead weights.** `WAF_INTERFERENCE` (-20) and
  `UNSTABLE` (-25) were declared in `ConfidenceScorer.WEIGHTS` but
  `compute()` never read the corresponding evidence keys — a WAF-blocked
  test case scored identically to a clean one.
- **`waf` parameter on the payload selector was accepted and ignored.**
  Requesting evasion payloads did nothing. Now actually reorders and
  supplements the candidate list.
- **Query-parameter injection appended instead of replaced, in two of
  three implementations.** `browser/manager._build_url` and (an earlier
  draft of) `core/repro.build_curl` turned `?q=test` into
  `?q=test&q=<payload>` instead of overwriting the existing value. Most
  frameworks — Flask/Werkzeug included — resolve a repeated query
  parameter to its *first* occurrence, so the payload would never actually
  reach the app: silent false negatives in browser validation, and an
  inaccurate PoC command in every report. Consolidated into one tested
  implementation (`core/url_utils.inject_query_param`) used everywhere a
  URL needs a parameter set.
- **The "intentionally vulnerable" test app wasn't actually vulnerable.**
  `tests/apps/vuln_app.py` used Flask's `render_template_string(f"...
  {{{{ q }}}}...")`. Flask enables Jinja2 autoescaping by default for
  `render_template_string`, so the reflected value was HTML-entity-encoded
  on output. Rebuilt with explicit unsafe string concatenation per
  context, matching how real unescaped-output bugs happen in practice.

### Architecture that was documented but missing, now implemented

- **Rate limiting.** `rate_limit` config existed and was described in the
  README; nothing read it. Added `http/rate_limiter.py` — global + per-host
  token buckets, a concurrency semaphore, and adaptive backoff on 429/403.
- **WAF / blocking-control detection.** `FindingState.BLOCKED` existed and
  was never reachable. Added `intelligence/waf_detector.py` — signature
  matching for Cloudflare, Akamai, Imperva, AWS WAF, F5 ASM, Sucuri,
  ModSecurity, Barracuda, FortiWeb, plus generic block-status heuristics.
  Wired into the baseline collector and payload-confirmation step.
- **Budget enforcement.** `budgets.baseline/detection/browser_validation/
  confirmation` existed in config and were never referenced by any code
  path. Now bound the number of baseline retries, payload attempts, and
  browser-validation attempts per parameter.
- **`reporting/` package.** Listed in the architecture diagram and README
  ("Planned: HTML/Markdown reports") but the directory didn't exist — only
  an ad hoc JSON dump lived in `cli.py`. See "Reporting" below.
- **DOM-aware context classification.** `beautifulsoup4`/`lxml` were
  declared dependencies and never imported anywhere; the classifier just
  echoed back the reflection analyzer's regex guess. Now does a real
  DOM walk — distinguishes `attribute` from `url` context (href/src/action/
  formaction specifically), records the exact tag/attribute/quote
  character, and correctly separates `<script>`/`<style>` text content
  from surrounding HTML.

### Payload library

Expanded from 11 payloads across 4 contexts (always truncated to the first
2) to **~93 payloads across 8 contexts**: `html_text`, `attribute`,
`javascript`, `url`, `css`, `html_comment`, `polyglot`, plus a dedicated
`EVASION` layer (case variation, no-space/tab/newline tricks, entity and
Unicode escaping, base64/charCode obfuscation, URL double-encoding) and a
`blind` XSS set with an explicit `{callback}` placeholder — the operator
must supply their own authorized OOB collaborator domain. Every entry
carries a `technique` label surfaced in reports.

### Reporting ("the dashboard")

- **HTML dashboard** (new): single self-contained file, no CDN dependency
  — dark theme, severity summary cards, a donut chart of finding states,
  search/filter, per-finding drill-down (context detail, full confidence
  breakdown, all payloads attempted, reproduction command, embedded
  screenshot as base64). All dynamic content is `html.escape()`'d before
  interpolation — a report tool for XSS payloads that let one of those
  payloads execute inside the report itself would be its own bug.
- **Markdown report** (new): bug-bounty-submission-shaped — severity,
  steps to reproduce, PoC command, payloads attempted.
- **JSON report**: formalized into its own module.
- **Terminal summary**: factored out of `cli.py` into `terminal_report.py`,
  now color-coded by severity with a proper summary panel.

### Engine / pipeline

- Multi-payload confirmation: the engine now tries multiple candidate
  payloads per parameter (bounded by `budgets.detection`) and confirms an
  actual unescaped breakout before handing off to browser validation,
  instead of grabbing `payloads[:2][0]`.
- Unique per-test-case correlation marker (was: one shared class-level
  constant for the whole process).
- POST form-body and JSON-body parameter testing (`--location form` /
  `--location json_body`), not just query strings.
- Reproducibility re-check (bounded by `budgets.confirmation`) feeds the
  scorer's `reproducible` evidence key.

### CLI

New flags: `--param`, `--location`, `--body`, `--header`, `--cookie`,
`--proxy`, `--waf-evasion`, `--insecure`, `--concurrency`, `--rps`,
`--format`, `--output-dir`, `--db`, `-v`/`-vv`, `--version`,
`--targets-file` (batch scan a list of URLs, e.g. recon-tool output).
`-v` now actually configures `logging.basicConfig` (previously every
module called `logging.getLogger(__name__)` with no handler ever
attached).

### Config

- Two new profiles: `configs/aggressive.yaml`, `configs/stealth.yaml`.
- `detection.stored/dom/blind` default to `false` instead of `true` — the
  original shipped these "on" despite no corresponding detector existing;
  see README "Known Limitations" for what reflected-only actually means.

### Testing

- Added a real `tests/` unit suite (36 tests): payload library integrity,
  scoring weight regressions (specifically covering the two dead-weight
  bugs above), DOM context classification, reflection-analyzer helpers,
  the multi-parameter expansion fix, and the query-injection
  replace-vs-append regression.
- Fixed the vulnerable test app so it's actually exploitable (see above),
  added a `/safe` negative control and a `/waf-sim` endpoint.
- Validated end-to-end against the local test app for every context
  (html_text, attribute, javascript, css, url, html_comment), the `/safe`
  control (correctly reports clean), `/waf-sim` (correctly reports
  `blocked`), POST form/json_body locations, `--targets-file` batch mode,
  and confirmed a generated PoC `curl` command actually reproduces the
  reported vulnerability against a live target.

### Misc

- Added `LICENSE` (MIT) — referenced by the README but missing.
- Fixed `docker-compose.yml`: removed the obsolete `version:` key, added a
  healthcheck so the scanner doesn't race the vuln app's startup.
- `Dockerfile` now runs `playwright install --with-deps chromium` — browser
  validation previously failed inside the container even when it worked on
  a host with a browser already installed.
- Removed a stray `result.json` from the original package (leftover scan
  output referencing a real third-party site — not something that should
  ship in a template/example repo).
