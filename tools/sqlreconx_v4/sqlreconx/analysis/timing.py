"""
SQLReconX v4 — Statistical Timing Analyzer

v3 FIXES:
  - Was using median of only 2 samples (statistically unreliable)
  - No standard deviation or variance analysis
  - No jitter compensation
  - Didn't account for baseline noise level

v4 IMPROVEMENTS:
  - Requires minimum sample counts
  - Uses median + stdev for robust outlier rejection
  - Jitter coefficient to account for noisy networks
  - Classifies noisy targets as TIME_DETECTION_UNRELIABLE
  - Reproducibility: requires multiple test samples to confirm
"""
import statistics
from dataclasses import dataclass
from typing import List


@dataclass
class TimingResult:
    significant: bool
    baseline_median: float
    test_median: float
    delta: float = 0.0
    confidence: float = 0.0
    baseline_stdev: float = 0.0
    test_stdev: float = 0.0
    jitter_coefficient: float = 0.0
    reliable: bool = True             # False = TIME_DETECTION_UNRELIABLE
    note: str = ""


class TimingAnalyzer:
    # Minimum samples needed for statistical reliability
    MIN_BASELINE_SAMPLES = 3
    MIN_TEST_SAMPLES = 3

    # Minimum absolute delay above baseline to consider significant
    MIN_DELAY_DELTA = 3.5             # seconds

    # Minimum ratio: test_median must be X× the baseline_median
    MIN_RATIO = 2.5

    # Maximum acceptable coefficient of variation for baseline to be usable
    MAX_BASELINE_CV = 0.40            # 40% variation = too noisy for time-based

    def analyze(self, baseline: List[float], test: List[float]) -> TimingResult:
        # Require minimum samples
        if len(baseline) < self.MIN_BASELINE_SAMPLES:
            return TimingResult(
                significant=False, baseline_median=0.0, test_median=0.0,
                reliable=False, note=f"insufficient_baseline_samples:{len(baseline)}"
            )
        if len(test) < self.MIN_TEST_SAMPLES:
            return TimingResult(
                significant=False, baseline_median=0.0, test_median=0.0,
                reliable=False, note=f"insufficient_test_samples:{len(test)}"
            )

        med_base = statistics.median(baseline)
        med_test = statistics.median(test)

        # Standard deviation
        stdev_base = statistics.stdev(baseline) if len(baseline) >= 2 else 0.0
        stdev_test = statistics.stdev(test) if len(test) >= 2 else 0.0

        # Coefficient of variation for baseline reliability
        cv_base = stdev_base / med_base if med_base > 0 else 0.0

        # Jitter coefficient (relative noise)
        jitter = cv_base

        # Check if baseline is too noisy for reliable detection
        if cv_base > self.MAX_BASELINE_CV:
            return TimingResult(
                significant=False,
                baseline_median=round(med_base, 3),
                test_median=round(med_test, 3),
                baseline_stdev=round(stdev_base, 3),
                jitter_coefficient=round(jitter, 3),
                reliable=False,
                note=f"baseline_too_noisy:cv={cv_base:.2f}",
            )

        delta = med_test - med_base
        ratio = med_test / med_base if med_base > 0 else med_test

        # Significance test: require delta AND ratio, accounting for jitter
        # The test median must be statistically separated from baseline
        # Use a jitter-adjusted threshold
        adjusted_min_delta = self.MIN_DELAY_DELTA * (1 + jitter)
        significant = (
            delta >= adjusted_min_delta
            and ratio >= self.MIN_RATIO
            and med_test > (med_base + 2 * stdev_base)  # must exceed 2σ above baseline
        )

        conf = 0.0
        if significant:
            # Confidence scales with how far above threshold we are
            delta_factor = min(delta / (adjusted_min_delta * 3), 1.0)
            ratio_factor = min((ratio - self.MIN_RATIO) / 3.0, 1.0)
            # Penalize noisy tests
            noise_penalty = max(0, jitter - 0.15) * 0.5
            conf = min(0.50 + delta_factor * 0.30 + ratio_factor * 0.20 - noise_penalty, 0.92)

        return TimingResult(
            significant=significant,
            baseline_median=round(med_base, 3),
            test_median=round(med_test, 3),
            delta=round(delta, 3),
            confidence=round(conf, 3),
            baseline_stdev=round(stdev_base, 3),
            test_stdev=round(stdev_test, 3),
            jitter_coefficient=round(jitter, 3),
            reliable=True,
            note="significant" if significant else "not_significant",
        )
