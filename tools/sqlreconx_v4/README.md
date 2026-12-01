# SQLReconX v4.1.0

**Professional SQL Injection Assessment & Verification Platform**

> For authorized security testing only. Always obtain explicit written permission before scanning.

---

## Audit Changelog — All Bugs Fixed

### v4.1 — Critical Fixes (this release)

| Bug | Location | Fix |
|-----|----------|-----|
| **FP Engine eager coroutine creation** | `false_positive/engine.py` | Rewrote to store callable references; each check is only called when needed. Eliminates `RuntimeWarning: coroutine never awaited` |
| **TimingAnalyzer collected 2 test samples, required 3** | `detection/time_based.py` | Fixed to collect `TEST_SAMPLES=3`. Time-based detection was always returning `reliable=False` |
| **UNION col_count silently defaulted to 2** | `detection/union.py` + `core/engine.py` | Returns `col_count=0` when unknown. Engine now refuses extraction if col_count is unknown |
| **`_check_instability` broke on POST/JSON/header** | `false_positive/engine.py` | Fixed to build the correct request type per injection location |
| **`_total_requests` never incremented** | `core/engine.py` | Added centralized `RequestCounter`; all reports now show real request counts |
| **`detect_headers()` separate path** | `detection/engine.py` | Removed. Headers are now proper Candidates going through the full pipeline with baseline, FP analysis, and state machine |
| **`requests_made` not tracked in boolean/time** | Detectors | Now tracked exactly per HTTP request; budget consumed accurately |
| **FP WAF check made extra HTTP request** | `false_positive/engine.py` | Now uses the detection response already received; no extra request |
| **Confirmation just replayed same payload** | `confirmation/engine.py` | Now uses fresh control requests + alternate payload variants per round |
| **Error-based hit on already-broken endpoints** | `detection/error_based.py` | Pre-checks baseline: if error already in baseline, skip |
| **Missing COMPLETED/FP_ANALYSIS/CONFIRMING states** | `core/models.py` | Added all required lifecycle states |
| **No manual review workflow** | (new) | Added `manual_review/` module with curl scripts, JSON + Markdown packages |

### v4.0 — Previous Fixes (from v3)

| Bug | Fix |
|-----|-----|
| `BudgetManager.max_per_param = DetectionConfig` object | Per-stage integer tracking with `asyncio.Lock` |
| `RateLimiter` race condition | Async-safe token bucket |
| `BaselineCollector` ignored most samples | Full statistical variance (stdev, CV, noise level) |
| `ConfirmationEngine` too permissive | Evidence-correlation model with 15 weighted factors |
| Detection ran all detectors unconditionally | Adaptive strategy per injection location |

---

## Installation

```bash
pip install -e .
```

---

## Quick Start

```bash
# Scan a URL
sqlreconx scan "http://target.com/item?id=1"

# POST form
sqlreconx scan "http://target.com/login" -m POST -d "username=admin&password=x"

# JSON API
sqlreconx scan "http://api.target.com/user" \
  -m POST -d '{"id":1}' \
  -H '{"Content-Type":"application/json"}'

# From a file of URLs
sqlreconx scan --input targets.txt --profile balanced

# Route through Burp Suite
sqlreconx scan "http://target.com/item?id=1" --proxy http://127.0.0.1:8080

# With extraction (enumerate DB after detection)
sqlreconx scan "http://target.com/item?id=1" --extract

# Pause → Resume
sqlreconx pause <scan-id>
sqlreconx resume <scan-id>

# View scan status with state breakdown
sqlreconx status <scan-id>

# Export manual-review packages
sqlreconx review <scan-id>

# Re-generate reports
sqlreconx report <scan-id> --format html,json,markdown

# List all payloads
sqlreconx payloads --family time --db MySQL
```

---

## Pipeline Architecture

```
Candidate Ingestion → Deduplication → Prioritization
   ↓
Passive WAF Fingerprint
   ↓
Statistical Baseline Collection (stdev, noise level)
   ↓
Adaptive Detection (strategy per injection location)
   cheap → expensive | early exit on first hit
   ↓
False-Positive Analysis (lazy, sequential, graduated)
   - Rate-limit check (definitive)
   - WAF block check (weighted by detector strength)
   - Endpoint instability (location-aware)
   - Auth failure check (benign probe)
   - Random variation (reproducibility)
   ↓
Confirmation (fresh controls + alternate variants)
   ↓
Multi-Factor Confidence Scoring
   ↓
Extraction (only if col_count known & confirmed)
   ↓
Finding Deduplication
   ↓
Report Generation
```

---

## Detection Coverage & Adaptive Strategy

| Location | Detectors Used |
|----------|---------------|
| `query` | error, boolean, union, stacked, time, oob, second_order |
| `post` | post_body, error, boolean, time, stacked |
| `json` | json_injection, error, time |
| `xml` | xml_injection, error, time |
| `header` | header_injection (each header = its own Candidate) |
| `cookie` | error, boolean, time, stacked |

---

## Confidence Classifications

| Status | Confidence | Reproducibility | Meaning |
|--------|-----------|-----------------|---------|
| `CONFIRMED` | ≥88% | ≥80% | High confidence, strongly reproducible |
| `HIGH_CONFIDENCE` | ≥72% | ≥60% | Reliable signal, worth escalating |
| `INTERESTING` | ≥52% | ≥40% | Clear signal, needs manual confirmation |
| `POTENTIAL` | ≥32% | Any | Weak signal, low-cost detection |
| `NEEDS_MANUAL_REVIEW` | ≥25% | Any | Ambiguous — human judgment required |
| `FALSE_POSITIVE` | Any | Any | FP analysis determined non-SQLi cause |

---

## State Machine Lifecycle

```
DISCOVERED → QUEUED → BASELINING → BASELINED
  → DETECTING → INTERESTING
  → FP_ANALYSIS → CONFIRMING
  → CONFIRMED / HIGH_CONFIDENCE / NEEDS_MANUAL_REVIEW / POTENTIAL
  → EXTRACTING → COMPLETED

Also: UNSTABLE | RATE_LIMITED | BLOCKED | ERROR | FALSE_POSITIVE | CANCELLED | PAUSED
```

Every state transition is persisted with timestamp and reason. Crash recovery resumes from the last persisted state without re-running completed stages.

---

## Scan Profiles

| Profile | RPS | Concurrency | Use Case |
|---------|-----|-------------|----------|
| `passive` | 1.0 | 1 | Read-only, minimal footprint |
| `conservative` | 5.0 | 3 | Standard engagements (default) |
| `balanced` | 10.0 | 5 | When time-constrained |

---

## Report Formats

- **HTML** — Professional dark report: executive summary, contributing/degrading factors, reproducibility, WAF info
- **JSON** — Structured output with secret redaction
- **CSV** — Spreadsheet-compatible
- **Markdown** — Bug-bounty-ready write-up format
- **Manual Review Package** — Per-finding: `curl` reproduction script, JSON evidence, Markdown summary

---

## Running Tests

```bash
pip install pytest
python -m pytest tests/ -v
# 111 tests, 0 failures
```

---

## Test Target

```bash
# Terminal 1
python test_target/vulnerable_app.py

# Terminal 2
sqlreconx scan "http://127.0.0.1:5000/item?id=1"
sqlreconx scan "http://127.0.0.1:5000/login" -m POST -d "username=admin&password=x"
sqlreconx scan "http://127.0.0.1:5000/api/user" \
  -m POST -d '{"id":1}' -H '{"Content-Type":"application/json"}'
```

---

## Legal Notice

SQLReconX is a professional penetration testing tool.  
**You must have explicit written authorization** from the system owner before scanning.  
Unauthorized use is illegal under the Computer Fraud and Abuse Act, Computer Misuse Act, and equivalent laws.
