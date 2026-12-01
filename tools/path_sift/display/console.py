"""
display/console.py – Professional terminal output for PathSift.

Verbosity levels:
  QUIET   (-q)   → only confirmed findings
  NORMAL  (0)    → per-candidate summary  [default]
  VERBOSE (-v)   → every payload tested
  VVERBOSE(-vv)  → detector decisions, confidence, similarity
  DEBUG   (-vvv / --debug) → developer internals, timings, transforms

All output respects the configured verbosity level.
Never raises exceptions — output failures are silently ignored.
"""
import sys
import time
import threading
from enum import IntEnum
from typing import Optional

# ── ANSI colour helpers ────────────────────────────────────────────────────────
def _c(text: str, code: str) -> str:
    """Wrap text in ANSI escape code (only when stdout is a TTY)."""
    if not sys.stdout.isatty():
        return text
    return f"\033[{code}m{text}\033[0m"

def red(t):     return _c(t, "31")
def orange(t):  return _c(t, "33")
def yellow(t):  return _c(t, "93")
def green(t):   return _c(t, "32")
def cyan(t):    return _c(t, "36")
def blue(t):    return _c(t, "34")
def magenta(t): return _c(t, "35")
def grey(t):    return _c(t, "90")
def bold(t):    return _c(t, "1")
def dim(t):     return _c(t, "2")


class Verbosity(IntEnum):
    QUIET    = -1
    NORMAL   =  0
    VERBOSE  =  1   # -v
    VVERBOSE =  2   # -vv
    DEBUG    =  3   # -vvv / --debug


# ── Status indication glyphs ──────────────────────────────────────────────────
GLYPH = {
    "confirmed":        red("●"),
    "high_confidence":  orange("◉"),
    "potential":        yellow("◎"),
    "manual_review":    blue("◌"),
    "rejected":         grey("✗"),
    "skipped":          grey("·"),
    "ok":               green("✓"),
    "error":            red("✗"),
    "waf":              magenta("⚑"),
    "arrow":            grey("→"),
    "stage":            cyan("▶"),
    "payload":          dim("⊹"),
}

STATUS_COLOR = {
    "confirmed":        red,
    "high_confidence":  orange,
    "potential":        yellow,
    "needs_manual_review": blue,
    "false_positive":   grey,
}


class ConsoleDisplay:
    """
    Thread-safe console display engine.
    One instance shared across all scan workers.
    """

    def __init__(self, verbosity: Verbosity = Verbosity.NORMAL):
        self.verbosity  = verbosity
        self._lock      = threading.Lock()
        self._scan_start = time.monotonic()
        self._last_stats = 0.0
        # Live counters (updated by engine)
        self.reqs_sent   = 0
        self.reqs_budget = 0
        self.rps         = 0.0
        self.workers     = 0
        self.findings    = 0
        self.fp_rejected_count = 0
        self.observations= 0
        self.waf_blocks  = 0

    # ── Internal helpers ──────────────────────────────────────────────────────
    def _print(self, *args, **kw):
        try:
            with self._lock:
                print(*args, **kw)
        except Exception:
            pass

    def _elapsed(self) -> str:
        s = int(time.monotonic() - self._scan_start)
        return f"{s//60:02d}:{s%60:02d}"

    def _should(self, level: Verbosity) -> bool:
        return self.verbosity >= level

    # ── Scan lifecycle ─────────────────────────────────────────────────────────
    def scan_start(self, scan_id: str, profile: str, target_info: str):
        self._print(f"\n{bold('🔍 PathSift v3')}  {grey(scan_id[:12]+'...')}")
        self._print(f"   {dim('Profile:')} {cyan(profile)}   {dim('Target:')} {target_info}")
        self._print(grey("─" * 60))

    def scan_complete(self, scan_id: str, stats: dict):
        self._print(f"\n{grey('═'*60)}")
        self._print(bold("  SCAN COMPLETE"))
        self._print(grey("═"*60))
        self._print(f"  {dim('Duration     :')} {self._elapsed()}")
        self._print(f"  {dim('URLs         :')} {stats.get('urls_total',0):,}")
        self._print(f"  {dim('Candidates   :')} {stats.get('candidates_discovered',0):,}")
        self._print(f"  {dim('Requests     :')} {stats.get('requests_sent',0):,}")
        self._print(f"  {dim('Req/sec      :')} {stats.get('rps',0.0):.1f}")
        self._print(f"  {dim('Avg latency  :')} {stats.get('avg_latency_ms',0):.0f}ms")
        self._print(f"  {dim('Observations :')} {stats.get('observations',0):,}")
        self._print(f"  {dim('FP rejected  :')} {stats.get('fp_rejected',0):,}")
        self._print(f"  {dim('Confirmed    :')} {red(str(stats.get('confirmed',0)))}")
        self._print(f"  {dim('High conf.   :')} {orange(str(stats.get('high_confidence',0)))}")
        self._print(f"  {dim('Potential    :')} {yellow(str(stats.get('potential',0)))}")
        self._print(f"  {dim('Manual review:')} {blue(str(stats.get('needs_manual_review',0)))}")
        self._print(grey("═"*60) + "\n")

    # ── Candidate lifecycle ────────────────────────────────────────────────────
    def candidate_start(self, host: str, url: str, param: str,
                        location: str, score: float):
        if not self._should(Verbosity.NORMAL):
            return
        short_url = url if len(url) <= 60 else url[:57] + "..."
        self._print(
            f"\n{cyan('▶')} {bold(host)}  "
            f"{grey(location+'→')}{cyan(param)}  "
            f"{dim(f'score={score:.1f}')}"
        )
        if self._should(Verbosity.VERBOSE):
            self._print(f"  {dim(short_url)}")

    def candidate_skipped(self, param: str, reason: str):
        if self._should(Verbosity.VERBOSE):
            self._print(f"  {grey('·')} {dim(param)} {grey('skipped:')} {reason}")

    def candidate_complete(self, param: str, state: str):
        if state in ("confirmed", "potential") and self._should(Verbosity.NORMAL):
            return  # Finding display handles this
        if self._should(Verbosity.VERBOSE):
            g = GLYPH.get(state, grey("·"))
            self._print(f"  {g} {dim(param)} → {grey(state)}")

    # ── Baseline ──────────────────────────────────────────────────────────────
    def baseline_collected(self, param: str, stability: float, avg_len: float,
                           status_codes: list, avg_ms: float):
        if not self._should(Verbosity.VERBOSE):
            return
        stab_color = green if stability >= 0.8 else orange if stability >= 0.5 else red
        self._print(
            f"  {dim('Baseline')}  "
            f"stability={stab_color(f'{stability:.2f}')}  "
            f"len≈{avg_len:.0f}B  "
            f"status={status_codes}  "
            f"{dim(f'{avg_ms:.0f}ms')}"
        )

    def baseline_unstable(self, param: str, stability: float):
        if self._should(Verbosity.VERBOSE):
            self._print(f"  {orange('⚠')} {dim('Unstable endpoint')} stability={stability:.2f} — confidence will be penalized")

    # ── WAF detection ─────────────────────────────────────────────────────────
    def waf_detected(self, vendor: str, confidence: float,
                     old_rps: float, new_rps: float, old_conc: int, new_conc: int):
        self._print(
            f"  {magenta('⚑')} {bold('WAF:')} {magenta(vendor)} "
            f"{dim(f'({confidence:.0%})')}"
        )
        if old_rps != new_rps or old_conc != new_conc:
            self._print(
                f"    {dim('Adapting:')} "
                f"concurrency {old_conc}→{new_conc}  "
                f"rps {old_rps:.1f}→{new_rps:.1f}"
            )

    def platform_inferred(self, platform: str, confidence: float):
        if self._should(Verbosity.VVERBOSE):
            self._print(f"  {dim('Platform:')} {cyan(platform)} {dim(f'({confidence:.0%})')}")

    # ── Stage reporting ────────────────────────────────────────────────────────
    def stage_start(self, stage: int, description: str, payload_count: int,
                    reason: str = ""):
        if not self._should(Verbosity.VERBOSE):
            return
        self._print(
            f"\n  {cyan(f'Stage {stage}')} {dim('│')} {description} "
            f"{dim(f'[{payload_count} payloads]')}"
        )
        if reason and self._should(Verbosity.VVERBOSE):
            self._print(f"    {dim('Reason:')} {reason}")

    def stage_complete(self, stage: int, payloads_tested: int,
                       observations: int, escalating: bool, reason: str = ""):
        if not self._should(Verbosity.VERBOSE):
            return
        obs_str = (yellow(str(observations)) if observations > 0 else grey("0"))
        esc_str = green("→ Escalating") if escalating else grey("✓ Stopping")
        self._print(
            f"  {dim(f'Stage {stage} done:')} "
            f"tested={payloads_tested}  observations={obs_str}  {esc_str}"
        )
        if reason and self._should(Verbosity.VVERBOSE):
            self._print(f"    {dim(reason)}")

    def payload_selection_reason(self, platform: str, platform_conf: float,
                                 family: str, payload_count: int):
        if self._should(Verbosity.VVERBOSE):
            self._print(
                f"  {dim('Payload selection:')} "
                f"platform={cyan(platform)} {dim(f'({platform_conf:.0%})')} "
                f"→ family={cyan(family)} "
                f"({payload_count} payloads)"
            )

    # ── Per-payload output ─────────────────────────────────────────────────────
    def payload_testing(self, payload: str, injected: str, transform: str):
        if not self._should(Verbosity.VERBOSE):
            return
        short_p = payload if len(payload) <= 50 else payload[:47] + "..."
        self._print(
            f"    {grey('⊹')} {dim(short_p)} "
            + (dim(f"[{transform}]") if transform != "plain" else "")
        )

    def payload_result(self, payload: str, status: int, resp_len: int,
                       similarity: float, detector: str, result: str,
                       confidence: float = 0.0):
        if not self._should(Verbosity.VERBOSE):
            return
        if result == "no_evidence" and not self._should(Verbosity.VVERBOSE):
            return
        color = (red if confidence >= 0.8 else orange if confidence >= 0.5
                 else yellow if confidence >= 0.3 else grey)
        result_str = color(result) if result != "no_evidence" else grey(result)
        self._print(
            f"      {dim('status=')} {status}  "
            f"{dim('len=')} {resp_len}  "
            f"{dim('sim=')} {similarity:.0%}  "
            f"{dim('detector=')} {detector}  "
            f"→ {result_str}"
            + (f"  {dim(f'conf={confidence:.2f}')}" if confidence > 0 else "")
        )

    # ── Observations (NOT findings) ───────────────────────────────────────────
    def observation_raised(self, signal_type: str, category: str,
                           confidence: float, snippet: str):
        """An observation is a detector signal — not yet a finding."""
        if not self._should(Verbosity.VVERBOSE):
            return
        color = yellow if confidence >= 0.5 else dim
        self._print(
            f"    {yellow('◎')} {bold('Observation:')} "
            f"{color(category)} {dim(f'[{signal_type}]')} "
            f"conf={confidence:.2f}"
        )
        if snippet and self._should(Verbosity.DEBUG):
            short = snippet.replace("\n", " ")[:80]
            self._print(f"      {grey(short)}")

    # ── FP analysis ───────────────────────────────────────────────────────────
    def fp_rejected(self, param: str, fp_type: str, explanation: str,
                    action: str):
        if self._should(Verbosity.VERBOSE):
            self._print(
                f"  {grey('✗')} {dim('FP rejected:')} "
                f"{grey(fp_type)} — {dim(explanation[:60])}"
            )
            if action and self._should(Verbosity.VVERBOSE):
                self._print(f"    {dim('Action:')} {action}")

    # ── Confidence evolution ──────────────────────────────────────────────────
    def confidence_update(self, stage: int, old: float, new: float, reason: str):
        if not self._should(Verbosity.VVERBOSE):
            return
        direction = green("↑") if new > old else (red("↓") if new < old else grey("→"))
        self._print(
            f"  {dim(f'Stage {stage} confidence:')} "
            f"{old:.2f} {direction} {new:.2f} {dim(reason)}"
        )

    # ── Confirmation ──────────────────────────────────────────────────────────
    def confirmation_start(self, param: str, status: str, confidence: float):
        if self._should(Verbosity.VERBOSE):
            self._print(
                f"  {cyan('⟳')} {dim('Confirming:')} {param}  "
                f"current={status}  conf={confidence:.2f}"
            )

    def confirmation_method(self, method: str, passed: bool):
        if self._should(Verbosity.VVERBOSE):
            g = green("✓") if passed else red("✗")
            self._print(f"    {g} {dim(method)}")

    def confirmation_complete(self, methods_passed: list, methods_failed: list,
                               promoted_status: str, promoted_conf: float):
        if self._should(Verbosity.VERBOSE):
            color = STATUS_COLOR.get(promoted_status, grey)
            self._print(
                f"  {cyan('⟳')} Confirmation: "
                f"{color(promoted_status)}  conf={promoted_conf:.2f}  "
                f"{dim(f'passed={methods_passed}')}"
            )

    # ── Detector trace ────────────────────────────────────────────────────────
    def detector_trace(self, steps: list):
        """Print a full decision trace for a candidate."""
        if not self._should(Verbosity.VVERBOSE):
            return
        self._print(f"\n  {dim('─'*40)}")
        self._print(f"  {bold('Detector Trace:')}")
        for step in steps:
            arrow = "  " + grey("↓")
            self._print(f"{arrow}  {step}")
        self._print(f"  {dim('─'*40)}")

    # ── Findings ──────────────────────────────────────────────────────────────
    def finding_confirmed(self, status: str, severity: str, vuln_type: str,
                          param: str, location: str, url: str, payload: str,
                          confidence: float, methods: list, signals: int):
        color = STATUS_COLOR.get(status, grey)
        sev_color = (red if severity=="critical" else orange if severity=="high"
                     else yellow if severity=="medium" else green)
        self._print(f"\n  {color('●')} {bold(color(status.upper()))}")
        self._print(f"    {dim('Severity    :')} {sev_color(severity.upper())}")
        self._print(f"    {dim('Type        :')} {vuln_type}")
        self._print(f"    {dim('Parameter   :')} {cyan(param)} [{location}]")
        self._print(f"    {dim('URL         :')} {url}")
        self._print(f"    {dim('Payload     :')} {green(payload)}")
        self._print(f"    {dim('Confidence  :')} {confidence:.0%}")
        self._print(f"    {dim('Signals     :')} {signals}")
        self._print(f"    {dim('Methods     :')} {', '.join(methods)}")

    # ── Live stats ticker ──────────────────────────────────────────────────────
    def stats_tick(self, reqs_sent: int, reqs_budget: int, rps: float,
                   active_workers: int, active_hosts: int,
                   retries: int, timeouts: int, concurrency: int,
                   queue_size: int, findings: int):
        """Print a one-line live stats bar (throttled to once per 10s)."""
        if not self._should(Verbosity.NORMAL):
            return
        now = time.monotonic()
        if now - self._last_stats < 10.0:
            return
        self._last_stats = now
        bar = self._progress_bar(reqs_sent, reqs_budget, width=20)
        self._print(
            f"\n  {grey('╌'*60)}\n"
            f"  {bar} {reqs_sent:,}/{reqs_budget:,} reqs  "
            f"{dim(f'rps={rps:.1f}')}  "
            f"{dim(f'workers={active_workers}')}  "
            f"{dim(f'hosts={active_hosts}')}  "
            f"{dim(f'queue={queue_size}')}\n"
            f"  {dim('findings=')} {red(str(findings))}  "
            f"{dim(f'retries={retries}')}  "
            f"{dim(f'timeouts={timeouts}')}  "
            f"[{self._elapsed()}]"
        )

    def _progress_bar(self, done: int, total: int, width: int = 30) -> str:
        if total <= 0: return "[" + "?" * width + "]"
        pct = min(1.0, done / total)
        filled = int(pct * width)
        bar = "█" * filled + "░" * (width - filled)
        return f"[{cyan(bar)}] {pct:.0%}"

    # ── No findings summary ────────────────────────────────────────────────────
    def no_findings_summary(self, stats: dict):
        self._print(f"\n  {green('✓')} {bold('No vulnerabilities confirmed.')}")
        self._print(f"  {dim('URLs scanned         :')} {stats.get('urls_total',0):,}")
        self._print(f"  {dim('Candidates tested    :')} {stats.get('candidates_tested',0):,}")
        self._print(f"  {dim('Payloads executed    :')} {stats.get('payloads_executed',0):,}")
        self._print(f"  {dim('Interesting responses:')} {stats.get('observations',0):,}")
        self._print(f"  {dim('FP engine rejected   :')} {stats.get('fp_rejected',0):,}")
        self._print(f"  {dim('Failed confirmation  :')} {stats.get('failed_confirmation',0):,}")
        self._print(f"  {dim('Confirmed            :')} {red('0')}")
        self._print(f"  {dim('Manual review queue  :')} {stats.get('needs_manual_review',0)}")

    # ── Error reporting ────────────────────────────────────────────────────────
    def candidate_error(self, url: str, param: str, stage: str,
                        exc_type: str, message: str, trace: str = ""):
        if not self._should(Verbosity.NORMAL):
            return
        self._print(
            f"  {red('✗')} Error [{stage}] {dim(param)}@{dim(url[:50])}"
            f"\n    {dim(exc_type+':')} {message[:80]}"
        )
        if trace and self._should(Verbosity.DEBUG):
            for line in trace.splitlines()[-6:]:
                self._print(f"    {grey(line)}")

    # ── Debug mode ─────────────────────────────────────────────────────────────
    def debug(self, msg: str, context: dict = None):
        if not self._should(Verbosity.DEBUG):
            return
        ctx_str = ""
        if context:
            ctx_str = "  " + "  ".join(f"{k}={v}" for k, v in list(context.items())[:4])
        self._print(f"  {grey('⚙')} {dim(msg)}{dim(ctx_str)}")

    def request_dump(self, method: str, url: str, headers: dict,
                     params: dict, body: str):
        if not self._should(Verbosity.DEBUG):
            return
        self._print(f"\n  {grey('→ REQUEST')}")
        self._print(f"    {method} {url}")
        for k, v in (params or {}).items():
            self._print(f"    {grey('param')} {k}={v}")
        if body:
            self._print(f"    {grey('body')} {body[:100]}")

    def response_dump(self, status: int, length: int, elapsed_ms: float,
                      content_type: str, snippet: str):
        if not self._should(Verbosity.DEBUG):
            return
        self._print(
            f"  {grey('← RESPONSE')} {status}  "
            f"{length}B  {elapsed_ms:.0f}ms  {content_type}"
        )
        if snippet:
            self._print(f"    {grey(snippet[:120].replace(chr(10),' '))}")


# ── Singleton ─────────────────────────────────────────────────────────────────
_display: Optional[ConsoleDisplay] = None

def get_display() -> ConsoleDisplay:
    global _display
    if _display is None:
        _display = ConsoleDisplay(Verbosity.NORMAL)
    return _display

def init_display(verbosity: Verbosity) -> ConsoleDisplay:
    global _display
    _display = ConsoleDisplay(verbosity)
    return _display
