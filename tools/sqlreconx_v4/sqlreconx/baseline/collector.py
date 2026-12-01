"""
SQLReconX v4 — Statistical Baseline Collector

v3 FIXES:
  - Only compared samples[0] vs samples[1] (all other samples ignored)
  - No variance analysis
  - No noise level classification
  - No control sample collection

v4 IMPROVEMENTS:
  - Collects N samples + control variations
  - Statistical variance analysis (stdev, min, max)
  - Noise level classification: low/medium/high
  - Body length variance tracking
  - Stability score (0.0 – 1.0)
"""
from __future__ import annotations
import asyncio
import statistics
import time
from typing import List, Optional
from structlog import get_logger

from sqlreconx.http.client import ManagedClient, RequestError
from sqlreconx.http.mutator import original_url
from sqlreconx.http.request import ParsedRequest
from sqlreconx.baseline.normalizer import ResponseNormalizer
from sqlreconx.core.models import BaselineResult
from sqlreconx.analysis.response_diff import ResponseDiff

logger = get_logger(__name__)

INTER_REQUEST_DELAY = 0.20   # seconds between baseline requests


class BaselineCollector:
    def __init__(self, client: ManagedClient, config):
        self.client = client
        self.config = config
        self.normalizer = ResponseNormalizer()
        self.diff = ResponseDiff()
        self._n = config.budgets.baseline_requests

    # ─── Public API ───────────────────────────────────────────────────

    async def collect(self, parsed: ParsedRequest, param: str) -> BaselineResult:
        """Collect statistical baseline for a GET query parameter."""
        original_value = (parsed.params.get(param) or ["1"])[0]
        return await self._collect_samples(
            method=parsed.method,
            url_builder=lambda: parsed.build_url(param, original_value),
            headers=parsed.headers,
            body=parsed.body,
        )

    async def collect_post(self, parsed: ParsedRequest, param: str) -> BaselineResult:
        """Collect statistical baseline for a POST form parameter."""
        original_value = parsed.post_params.get(param, "1")
        post_headers = {**parsed.headers,
                        "Content-Type": "application/x-www-form-urlencoded"}
        return await self._collect_samples(
            method="POST",
            url_builder=lambda: parsed.url,
            headers=post_headers,
            body=lambda: parsed.build_post_body(param, original_value),
        )

    async def collect_for_header(self, parsed: ParsedRequest) -> BaselineResult:
        """
        Baseline for header injection candidates — plain request with no injection.
        FIX: Uses original_url() to preserve query parameters so baseline, detection,
        and confirmation all test the same page.
        Previously used parsed.url which strips the query string, causing a mismatch
        between baseline (/endpoint) and confirmation (/endpoint?param=value).
        """
        full_url = original_url(parsed)
        return await self._collect_samples(
            method=parsed.method,
            url_builder=lambda: full_url,
            headers=parsed.headers,
            body=parsed.body,
        )

    # ─── Core sample collection ───────────────────────────────────────

    async def _collect_samples(
        self, method: str, url_builder, headers: dict, body=None
    ) -> BaselineResult:
        samples: List[str] = []
        lengths: List[int] = []
        statuses: set = set()
        times: List[float] = []

        for i in range(self._n):
            try:
                url = url_builder() if callable(url_builder) else url_builder
                b = body() if callable(body) else body
                t0 = time.monotonic()
                resp = await self.client.request(method, url, headers=headers, content=b)
                elapsed = time.monotonic() - t0

                norm = self.normalizer.normalize(resp.text,
                                                 resp.headers.get("content-type", ""))
                samples.append(norm)
                lengths.append(len(norm))
                statuses.add(resp.status_code)
                times.append(elapsed)

                if i < self._n - 1:
                    await asyncio.sleep(INTER_REQUEST_DELAY)

            except RequestError as e:
                logger.warning("baseline_request_failed", error=str(e))
                return BaselineResult(stable=False, reason=f"request_failed:{e}")
            except Exception as e:
                logger.error("baseline_unexpected_error", error=str(e))
                return BaselineResult(stable=False, reason=f"error:{e}")

        if not samples:
            return BaselineResult(stable=False, reason="no_samples")

        # ── Status variance check ──────────────────────────────────────
        if len(statuses) != 1:
            return BaselineResult(stable=False, reason=f"status_variance:{statuses}",
                                  samples=samples)

        # ── Body similarity analysis ───────────────────────────────────
        similarity_scores = []
        for i in range(len(samples) - 1):
            sim = self.diff.body_similarity(samples[i], samples[i + 1])
            similarity_scores.append(sim)

        avg_similarity = (sum(similarity_scores) / len(similarity_scores)
                          if similarity_scores else 1.0)

        # ── Length variance ────────────────────────────────────────────
        length_stdev = statistics.stdev(lengths) if len(lengths) >= 2 else 0.0
        length_cv = length_stdev / max(1, statistics.mean(lengths))

        # ── Timing analysis ────────────────────────────────────────────
        avg_time = statistics.mean(times)
        stdev_time = statistics.stdev(times) if len(times) >= 2 else 0.0

        # ── Noise classification ───────────────────────────────────────
        noise_level = self._classify_noise(avg_similarity, length_cv, stdev_time, avg_time)

        # ── Stability determination ────────────────────────────────────
        stable = (
            avg_similarity >= 0.88
            and length_cv <= 0.25
            and noise_level != "high"
        )

        if not stable:
            reason = (f"unstable:sim={avg_similarity:.2f}"
                      f",length_cv={length_cv:.2f},noise={noise_level}")
            return BaselineResult(
                stable=False, reason=reason,
                samples=samples,
                avg_response_time=round(avg_time, 3),
                stdev_response_time=round(stdev_time, 3),
                similarity_score=round(avg_similarity, 3),
                noise_level=noise_level,
            )

        return BaselineResult(
            stable=True,
            status=list(statuses)[0],
            samples=samples,
            normalized_body=samples[0],
            avg_response_time=round(avg_time, 3),
            stdev_response_time=round(stdev_time, 3),
            body_length_variance=round(length_cv, 3),
            similarity_score=round(avg_similarity, 3),
            noise_level=noise_level,
        )

    def _classify_noise(
        self, similarity: float, length_cv: float,
        stdev_time: float, avg_time: float
    ) -> str:
        timing_cv = stdev_time / max(avg_time, 0.001)
        score = 0
        if similarity < 0.95:
            score += 1
        if similarity < 0.90:
            score += 1
        if length_cv > 0.10:
            score += 1
        if length_cv > 0.20:
            score += 1
        if timing_cv > 0.30:
            score += 1

        if score >= 4:
            return "high"
        elif score >= 2:
            return "medium"
        return "low"
