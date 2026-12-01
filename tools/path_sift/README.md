# PathSift v3 — Professional LFI & Path Traversal Scanner

> **Authorized penetration testing, bug bounty programs, and security assessments only.**

PathSift is a production-grade, async LFI/Path Traversal scanner built for bulk scanning of large URL sets. It combines multi-signal evidence collection, staged detection escalation, and professional terminal output to deliver accurate, reproducible findings at scale.

---

## Installation

```bash
pip install -r requirements.txt
python main.py --version   # PathSift 3.0.0
```

**Dependencies:** `aiohttp`, `aiosqlite`, `sqlalchemy[asyncio]`, `click`, `jinja2`

---

## Quick Start

```bash
# Single URL — all parameters tested independently
python main.py scan -u "http://target.com/view?file=index.txt"

# Large URL file — streamed, never fully loaded into RAM
python main.py scan --url-file scope.txt --profile balanced --format all

# Verbose — see every payload tested
python main.py scan -u "http://target.com/" -v

# Full developer trace
python main.py scan -u "http://target.com/" -vvv

# Quiet — confirmed findings only (CI/pipeline mode)
python main.py scan -u "http://target.com/" -q

# Stealth mode — 0.5 RPS, single thread, low WAF noise
python main.py scan -u "http://target.com/" --profile stealth

# Custom payloads + Burp proxy + all report formats
python main.py scan -u "http://target.com/" \
  --payloads custom.txt --profile thorough \
  --proxy http://127.0.0.1:8080 --format all --analytics

# Enterprise — full coverage, all 14 encodings, all payload families
python main.py scan --url-file millions.txt --profile enterprise \
  --checkpoint-dir ./ckpts --concurrency 5 --rate-limit 3
```

---

## Verbosity Levels

| Flag | Level | Shows |
|------|-------|-------|
| `-q` | QUIET | Confirmed findings only — ideal for pipelines |
| _(none)_ | NORMAL | Per-candidate progress, live stats, findings |
| `-v` | VERBOSE | Every payload tested, stage details, WAF adaptations |
| `-vv` | VVERBOSE | Detector decisions, confidence evolution, FP reasons |
| `-vvv` / `--debug` | DEBUG | Request/response dumps, payload ranking, all internals |

### Example output at `-v`:
```
▶ example.com  query→file  score=8.5
  http://example.com/view?file=index.txt

  Stage 1 │ Quick-win probes [9 payloads]
    Payload selection: platform=linux (83%) → family=Quick-win probes (9 payloads)
    ⊹ ../etc/passwd
      status= 200  len= 2847  sim= 2%  detector= linux_passwd  → confirmed  conf=0.95
    ◎ Observation: linux_passwd [signature] conf=0.95

  ● CONFIRMED
    Severity    : CRITICAL
    Parameter   : file [query]
    Payload     : ../etc/passwd
    Confidence  : 95%
    Signals     : 1
    Methods     : direct_replay, alternate_payload
```

---

## Scan Profiles

| Profile | Req/Cand | RPS | Confirms | Encodings | Use case |
|---------|----------|-----|----------|-----------|----------|
| `passive` | 0 | 2 | 0 | 0 | WAF + baseline only |
| `fast` | 20 | 10 | 1 | 2 | CI/rapid triage |
| `balanced` | 50 | 5 | 2 | 4 | **Default** |
| `thorough` | 100 | 3 | 3 | 7 | Deep assessment |
| `strict` | 200 | 2 | 5 | 11 | Zero false positives |
| `stealth` | 30 | 0.5 | 2 | 2 | Evade WAF alerting |
| `enterprise` | 300 | 2 | 5 | 14 | Full coverage |

```bash
python main.py config list-profiles
python main.py config validate --profile enterprise
```

---

## Detection Architecture

```
Target → Parameter Discovery (ALL params, multi-param mode)
       → Candidate Scoring & Deduplication
       → Per-candidate pipeline (concurrent):
           Baseline (N requests, stability analysis)
           WAF/Platform Detection (passive)
           Progressive Staged Detection:
             Stage 1 → Quick-win probes
             Stage 2 → Platform-specific (Linux/Windows)
             Stage 3 → Framework configs & secrets
             Stage 4 → Filter bypass & encoding variants
             Stage 5 → PHP wrappers, cloud metadata, log files
           Multi-Signal Analysis (6 signal types)
           False Positive Analysis (9 FP categories)
           4-Method Confirmation
       → Finding Deduplication
       → Report (HTML + JSON + CSV + Markdown)
```

### Detection Signals (must have 2+ for high confidence)
1. **File content signature** — 49 categories including `/etc/passwd`, SSH keys, `.env`, WordPress config, AWS credentials, K8s tokens, Apache/Nginx config, Windows `win.ini`, log files
2. **PHP base64 filter chain** — detects `php://filter` output automatically
3. **MIME type change** — content-type shifts from `text/html` to `application/octet-stream`
4. **Response entropy spike** — binary content appearing at text endpoint
5. **Error message** — PHP/Apache error messages revealing file access
6. **Stable behavioral difference** — significant length change vs baseline

### False Positive Categories (automatically suppressed)
WAF block, rate limiting (429), auth failure, generic 404/500, dynamic content (CSRF tokens, analytics, timestamps), unstable endpoint, CDN variation, compression change, redirect change

---

## Payload Library — 967 Payloads

| File | Count | Contents |
|------|-------|---------|
| `linux_unix.txt` | 189 | `/etc/passwd`, `/etc/shadow`, `/proc/self/environ`, SSH keys, Apache/Nginx/PHP/MySQL config, crontabs, bash history |
| `windows.txt` | 92 | `win.ini`, `system.ini`, `boot.ini`, SAM/SYSTEM, IIS config, backslash/slash mixing |
| `php_wrappers.txt` | 62 | `php://filter` (base64/rot13/zlib), `expect://`, `file://`, `data://`, `phar://`, `zip://` |
| `filter_bypass.txt` | 99 | `....//`, `%c0%af`, double/triple URL encode, HTML entity, UNC paths, null-byte |
| `cloud.txt` | 62 | AWS IMDSv1 (+ IPv6 bypass), GCP metadata, Azure IMDS, K8s service tokens, Docker socket |
| `frameworks.txt` | 142 | `.env`, WordPress, Laravel, Django, Rails, Spring Boot, ASP.NET, Drupal, Magento |
| `database.txt` | 59 | MySQL `my.cnf`, PostgreSQL `pg_hba.conf`, MongoDB, Redis, SQLite, Oracle |
| `log_files.txt` | 56 | Apache/Nginx access+error logs, `auth.log`, PHP error log, Tomcat |
| `default.txt` | 81 | Quick-win set included in every scan |

### Custom Payloads
```bash
# Merge with built-ins
python main.py scan -u "http://target.com/" -P custom.txt

# Only your file, skip all built-ins
python main.py scan -u "http://target.com/" -P custom.txt --no-default-payloads
```

---

## Encoding Engine — 14 Transform Types

`plain` · `url` · `double_url` · `triple_url` · `mixed` · `unicode` · `unicode_alt` · `mixed_slash` · `percent` · `full_url` · `full_double_url` · `html_entity` · `backslash_url` · `dot_encoded`

---

## Large URL File Scanning

```bash
# Stream 1 million URLs — memory usage stays constant
python main.py scan --url-file scope.txt --profile balanced

# With crash recovery (resume on interrupt)
python main.py scan --url-file scope.txt --checkpoint-dir ./ckpts

# Resume after crash
python main.py scan-control resume <SCAN_ID>
```

**Deduplication:** two-tier — exact URL match + structural match (`?a=1&b=2` == `?b=2&a=1`). Tracking params (`utm_*`, `fbclid`, `gclid`, etc.) are stripped before comparison.

---

## Report Generation

```bash
# Re-generate any format from existing scan
python main.py report <SCAN_ID> --format html
python main.py report <SCAN_ID> --format all --output pentest_report

# Output: pentest_report.html, .json, .csv, .md
```

Reports include:
- Executive summary with severity breakdown
- CVSS scores per finding
- Evidence snippets with matched signatures
- Confirmation method results (passed/failed)
- Multi-signal breakdown
- Manual review queue with verification steps
- Remediation guidance per vulnerability type
- Platform/WAF analysis

---

## Request Replay

```bash
# List all findings for a scan
python main.py replay list <SCAN_ID>
python main.py replay list <SCAN_ID> --status confirmed

# Full detail for a specific finding
python main.py replay finding <SCAN_ID> <FINDING_ID>

# Get exact curl command to reproduce
python main.py replay finding <SCAN_ID> <FINDING_ID> --curl

# Scan timeline
python main.py replay timeline <SCAN_ID>
```

---

## Scan Control

```bash
python main.py scan-control status <SCAN_ID>
python main.py scan-control pause  <SCAN_ID>
python main.py scan-control resume <SCAN_ID>
python main.py scan-control cancel <SCAN_ID>
```

---

## Plugin System

Drop a `.py` file in the `plugins/` directory:

```python
from plugins.base import PayloadPlugin

class MyPlugin(PayloadPlugin):
    name = "my_custom_payloads"

    def get_payloads(self, platform="unknown", framework="unknown", context=None):
        return [
            "/var/www/html/config.php",
            "../custom_app/secrets.ini",
        ]
```

PathSift auto-discovers plugins on startup. Also supports `DetectorPlugin`, `EncoderPlugin`, `ReporterPlugin`, `FingerprintPlugin`.

---

## Local Test Environment

```bash
pip install flask
python tests/test_app.py   # Starts on http://localhost:5000

# Vulnerable endpoints (should find LFI):
python main.py scan -u "http://localhost:5000/view?file=test.txt" -v
python main.py scan -u "http://localhost:5000/download?path=readme.txt"

# Safe endpoints (should NOT find anything):
python main.py scan -u "http://localhost:5000/safe/view?file=home.html"
```

---

## Run Tests

```bash
python -m pytest tests/test_pipeline.py -v
# Expected: 107 passed
```

---

## Project Structure

```
path_sift/
├── main.py                   Entry point
├── requirements.txt
├── README.md
├── payloads/                 967 built-in payloads (9 files)
│   ├── manager.py            Adaptive payload selection
│   ├── linux_unix.txt
│   ├── windows.txt
│   ├── php_wrappers.txt
│   ├── filter_bypass.txt
│   ├── cloud.txt
│   ├── frameworks.txt
│   ├── database.txt
│   ├── log_files.txt
│   └── default.txt
├── cli/                      Click CLI commands
│   ├── scan_commands.py      scan (with -q/-v/-vv/-vvv/--debug)
│   ├── replay_commands.py    replay finding/list/timeline
│   ├── resume_commands.py    scan-control resume/pause/cancel/status
│   ├── config_commands.py    config list-profiles/validate
│   └── report_commands.py    report
├── core/
│   ├── engine.py             Main orchestrator with display + exception safety
│   └── state_machine.py      Scan/candidate/finding state enums
├── config/loader.py          7 scan profiles
├── detection/progressive.py  6-stage escalation pipeline
├── lfi/detector.py           49-category multi-signal detection engine
├── confirmation/engine.py    4-method independent confirmation
├── false_positive/analyzer.py 9-category FP analysis
├── encoding/engine.py        14 encoding transformations
├── fingerprint/response.py   Advanced response fingerprinting
├── display/console.py        Terminal output with 5 verbosity levels
├── url_processor/            Streaming URL processing (millions of URLs)
│   ├── stream.py
│   ├── normalizer.py
│   ├── deduplicator.py
│   └── scheduler.py
├── workers/pool.py           Adaptive per-host concurrency
├── analytics/metrics.py      Real-time scan metrics
├── plugins/                  Plugin system
│   ├── base.py               Base classes
│   └── loader.py             Auto-discovery
├── baseline/collector.py     N-sample baseline collection
├── waf/detector.py           Passive WAF fingerprinting
├── os_detect/detector.py     Linux/Windows platform inference
├── intelligence/scorer.py    Candidate scoring and prioritization
├── candidates/               Parameter discovery, dedup, scoring
├── budget/tracker.py         Per-scan/candidate/host request budgets
├── rate_limit/limiter.py     Token-bucket rate limiting with 429 backoff
├── http_client_pkg/client.py Centralized HTTP client (all requests go here)
├── storage/                  SQLite persistence
│   ├── database.py
│   └── repositories/
├── models/                   SQLAlchemy models
│   ├── scan.py
│   ├── candidate.py
│   ├── baseline.py
│   ├── finding.py
│   └── payload_history.py
├── reporting/generators.py   HTML + JSON + CSV + Markdown
├── utils/safe_dict.py        Safe dict conversion (fixes runtime exceptions)
├── logging_pkg/structured.py JSON logging with secret redaction
└── tests/
    ├── test_pipeline.py      107 tests
    └── test_app.py           Local vulnerable Flask app
```

---

## Legal Notice

This tool is for **authorized security testing only**. Do not use against systems you do not own or have explicit written permission to test.
