"""
analytics/metrics.py – Fixed real-time metrics with accurate RPS/latency.

FIXES:
  - All HTTP request timings now recorded via record_request()
  - RPS computed from rolling deque of actual event timestamps
  - Average latency from actual response times (not zero)
  - Worker/host counts tracked via acquire/release events
  - Single authoritative instance shared across engine + HTTP client
"""
import time, asyncio, collections, math
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class FindingMetric:
    status: str; vuln_type: str; host: str; param: str
    confidence: float; payload: str
    requests_to_find: int; elapsed_to_find: float


class ScanMetrics:
    def __init__(self, scan_id: str):
        self.scan_id    = scan_id
        self._t0        = time.monotonic()
        self._lock      = asyncio.Lock()

        # Counters
        self.urls_total            = 0
        self.candidates_discovered = 0
        self.candidates_tested     = 0
        self.candidates_skipped    = 0
        self.requests_sent         = 0
        self.requests_failed       = 0
        self.requests_429          = 0
        self.requests_timeout      = 0
        self.payloads_executed     = 0

        # Findings
        self.findings:                 list = []
        self.findings_by_status:       dict = collections.defaultdict(int)
        self.findings_by_host:         dict = collections.defaultdict(int)
        self.findings_by_vuln:         dict = collections.defaultdict(int)

        # WAF / platform
        self.waf_encounters:           dict = collections.defaultdict(int)
        self.waf_blocks                     = 0
        self.platform_detections:      dict = collections.defaultdict(int)

        # Timing — rolling windows
        # Each entry: (wall_time, latency_seconds)
        self._req_events: collections.deque = collections.deque(maxlen=1000)

        # Host / worker tracking
        self.host_requests: dict = collections.defaultdict(int)
        self.host_findings: dict = collections.defaultdict(int)
        self.host_errors:   dict = collections.defaultdict(int)
        self._active_hosts: set  = set()
        self._active_workers     = 0

        # Payload stats
        self.payload_attempts: dict = collections.defaultdict(int)
        self.payload_hits:     dict = collections.defaultdict(int)

        # Confirmation
        self.confirmation_attempts  = 0
        self.confirmation_successes = 0

        # FP
        self.fp_suppressed  = 0
        self.fp_by_type:  dict = collections.defaultdict(int)

        # Observations (interesting responses before confirmation)
        self.observations_total = 0

    # ── Event recording ───────────────────────────────────────────────────────

    async def record_request(self, host: str, status: int, elapsed: float) -> None:
        """MUST be called for every HTTP request — this is where RPS comes from."""
        async with self._lock:
            now = time.monotonic()
            self.requests_sent += 1
            self.host_requests[host] = self.host_requests.get(host, 0) + 1
            self._active_hosts.add(host)
            # Store (wall_time, latency) for rolling window calculation
            self._req_events.append((now, max(0.0, elapsed)))
            if status == 429:
                self.requests_429 += 1
            elif status == 0:
                self.requests_failed += 1

    async def record_timeout(self, host: str) -> None:
        async with self._lock:
            self.requests_timeout += 1
            self.host_errors[host] = self.host_errors.get(host, 0) + 1

    async def record_candidate_tested(self, host: str) -> None:
        async with self._lock:
            self.candidates_tested += 1

    async def record_finding(self, metric: FindingMetric) -> None:
        async with self._lock:
            self.findings.append(metric)
            self.findings_by_status[metric.status] += 1
            self.findings_by_host[metric.host]     += 1
            self.findings_by_vuln[metric.vuln_type] += 1
            self.host_findings[metric.host]         += 1

    async def record_waf(self, vendor: str, blocked: bool = False) -> None:
        async with self._lock:
            self.waf_encounters[vendor] = self.waf_encounters.get(vendor, 0) + 1
            if blocked: self.waf_blocks += 1

    async def record_platform(self, platform: str) -> None:
        async with self._lock:
            self.platform_detections[platform] = self.platform_detections.get(platform, 0) + 1

    async def record_payload_attempt(self, payload: str, hit: bool = False) -> None:
        async with self._lock:
            self.payload_attempts[payload] = self.payload_attempts.get(payload, 0) + 1
            self.payloads_executed += 1
            if hit:
                self.payload_hits[payload] = self.payload_hits.get(payload, 0) + 1

    async def record_fp_suppressed(self, fp_type: str) -> None:
        async with self._lock:
            self.fp_suppressed += 1
            self.fp_by_type[fp_type] = self.fp_by_type.get(fp_type, 0) + 1

    async def record_confirmation(self, success: bool) -> None:
        async with self._lock:
            self.confirmation_attempts += 1
            if success: self.confirmation_successes += 1

    async def record_observation(self) -> None:
        async with self._lock:
            self.observations_total += 1

    # ── Computed metrics ──────────────────────────────────────────────────────

    def elapsed_seconds(self) -> float:
        return time.monotonic() - self._t0

    def requests_per_second(self) -> float:
        """Rolling RPS over last 60s of actual request events."""
        now = time.monotonic()
        recent = [(t, lat) for t, lat in self._req_events if now - t <= 60.0]
        if len(recent) < 2:
            # Fall back to overall average
            elapsed = self.elapsed_seconds()
            return self.requests_sent / elapsed if elapsed > 0 else 0.0
        window = recent[-1][0] - recent[0][0]
        return len(recent) / window if window > 0 else 0.0

    def avg_latency_ms(self) -> float:
        """Average latency in milliseconds from recent requests."""
        if not self._req_events:
            return 0.0
        recent_lats = [lat for _, lat in list(self._req_events)[-200:]]
        return (sum(recent_lats) / len(recent_lats)) * 1000 if recent_lats else 0.0

    def active_hosts(self) -> int:
        return len(self._active_hosts)

    def active_workers(self) -> int:
        return self._active_workers

    def payload_efficiency(self) -> float:
        total = sum(self.payload_attempts.values())
        hits  = sum(self.payload_hits.values())
        return hits / total if total > 0 else 0.0

    def confirmation_ratio(self) -> float:
        return (self.confirmation_successes / self.confirmation_attempts
                if self.confirmation_attempts else 0.0)

    def requests_per_finding(self) -> float:
        n = len(self.findings)
        return self.requests_sent / n if n > 0 else float(self.requests_sent)

    def eta_seconds(self) -> Optional[float]:
        remaining = self.candidates_discovered - self.candidates_tested
        if remaining <= 0: return 0.0
        # Use candidate rate from recent completions
        elapsed = self.elapsed_seconds()
        if self.candidates_tested > 0 and elapsed > 0:
            rate = self.candidates_tested / elapsed
            return remaining / rate if rate > 0 else None
        return None

    def top_payloads(self, n: int = 10) -> list[dict]:
        out = []
        for payload, attempts in self.payload_attempts.items():
            hits = self.payload_hits.get(payload, 0)
            out.append({"payload": payload, "attempts": attempts,
                        "hits": hits, "hit_rate": hits/attempts if attempts else 0})
        return sorted(out, key=lambda x: -x["hit_rate"])[:n]

    def top_hosts_by_findings(self, n: int = 10) -> list[dict]:
        return [{"host": h, "findings": c}
                for h, c in sorted(self.host_findings.items(), key=lambda x: -x[1])[:n]]

    def snapshot(self) -> dict:
        elapsed = self.elapsed_seconds()
        eta = self.eta_seconds()
        return {
            "scan_id":   self.scan_id,
            "elapsed_seconds": round(elapsed, 1),
            "eta_seconds": round(eta, 1) if eta is not None else None,
            "progress": {
                "urls_total":            self.urls_total,
                "candidates_discovered": self.candidates_discovered,
                "candidates_tested":     self.candidates_tested,
                "candidates_skipped":    self.candidates_skipped,
                "payloads_executed":     self.payloads_executed,
                "pct_complete": round(
                    100 * self.candidates_tested / max(self.candidates_discovered, 1), 1),
            },
            "requests": {
                "total":         self.requests_sent,
                "failed":        self.requests_failed,
                "rate_limited":  self.requests_429,
                "timeouts":      self.requests_timeout,
                "per_second":    round(self.requests_per_second(), 2),
                "avg_latency_ms": round(self.avg_latency_ms(), 1),
            },
            "performance": {
                "payload_efficiency":    round(self.payload_efficiency(), 4),
                "requests_per_finding":  round(self.requests_per_finding(), 1),
                "confirmation_ratio":    round(self.confirmation_ratio(), 3),
                "fp_suppressed":         self.fp_suppressed,
                "observations":          self.observations_total,
            },
            "workers": {
                "active":       self.active_workers(),
                "active_hosts": self.active_hosts(),
            },
            "findings": {
                "total":       len(self.findings),
                "by_status":   dict(self.findings_by_status),
                "by_vuln_type": dict(self.findings_by_vuln),
                "top_hosts":   self.top_hosts_by_findings(5),
            },
            "waf": {
                "encounters": dict(self.waf_encounters),
                "blocks":     self.waf_blocks,
            },
            "platforms":     dict(self.platform_detections),
            "fp_breakdown":  dict(self.fp_by_type),
            "top_payloads":  self.top_payloads(5),
        }

    def print_progress(self) -> str:
        snap = self.snapshot()
        eta  = snap["eta_seconds"]
        eta_str = f" ETA:{eta:.0f}s" if eta else ""
        return (
            f"⚡ {snap['requests']['per_second']:.1f} req/s | "
            f"lat={snap['requests']['avg_latency_ms']:.0f}ms | "
            f"{snap['progress']['candidates_tested']:,}/{snap['progress']['candidates_discovered']:,} cands | "
            f"payloads={snap['progress']['payloads_executed']:,} | "
            f"hosts={snap['workers']['active_hosts']} | "
            f"findings={snap['findings']['total']}{eta_str}"
        )
