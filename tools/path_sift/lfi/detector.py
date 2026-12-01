"""
lfi/detector.py – LFI & Path Traversal detector using multi-marker signatures.

KEY CHANGES in v4:
  - Uses lfi/signatures.py (multi-marker, co-occurrence required)
  - Single pattern match NEVER produces 'confirmed' status
  - linux_proc_status now requires PPid + 4-field Uid + VmRSS simultaneously
  - Evidence quality score drives confidence, not method count
  - Observations clearly separated from confirmed findings
"""
import re, math, base64, logging, uuid
from dataclasses import dataclass, field
from typing import Optional

from http_client_pkg.client import ManagedHTTPClient, HTTPResponse
from models.candidate import Candidate
from models.baseline import Baseline
from baseline.collector import _build_request_kwargs
from encoding.engine import generate_variants
from lfi.signatures import check_all_signatures, SignatureMatch, best_match
from display.console import get_display

logger = logging.getLogger(__name__)


@dataclass
class DetectionSignal:
    signal_type:     str
    category:        str
    confidence:      float
    pattern_matched: str
    snippet:         str
    evidence:        dict
    quality:         float = 0.0


@dataclass
class DetectionResult:
    status:            str
    vuln_type:         str   = ""
    confidence:        float = 0.0
    payload:           str   = ""
    injected_value:    str   = ""
    transformation:    str   = "plain"
    evidence:          dict  = field(default_factory=dict)
    response_status:   int   = 0
    response_length:   int   = 0
    response_snippet:  str   = ""
    matched_signatures:list  = field(default_factory=list)
    detection_reason:  str   = ""
    signals:           list  = field(default_factory=list)
    signal_count:      int   = 0
    # New: evidence quality tracking
    file_content_quality: float = 0.0
    why_confirmed:        list  = field(default_factory=list)
    why_rejected:         list  = field(default_factory=list)


def _calc_entropy(text: str) -> float:
    if not text: return 0.0
    freq: dict = {}
    for ch in text: freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return -sum((c/n)*math.log2(c/n) for c in freq.values() if c > 0)


def _body_diff_ratio(resp: HTTPResponse, baseline: Baseline) -> float:
    avg = baseline.avg_length
    if avg < 20: return 1.0 if resp.length > 200 else 0.0
    return abs(resp.length - avg) / avg


def _mime_changed(resp: HTTPResponse, baseline: Baseline) -> bool:
    return (resp.content_type not in set(baseline.content_types)
            and bool(baseline.content_types))


def _is_error_response(resp: HTTPResponse) -> bool:
    if resp.status >= 500: return True
    bl = resp.text[:300].lower()
    return any(e in bl for e in ["not found","404","403 forbidden","internal server error"])


def _status_changed(resp: HTTPResponse, baseline: Baseline) -> bool:
    dominant = (max(set(baseline.status_codes), key=baseline.status_codes.count)
                if baseline.status_codes else 200)
    return resp.status != dominant


def _is_base64_lfi(text: str) -> bool:
    """Detect PHP filter chain output (base64 blob that decodes to file content)."""
    m = re.search(r'[A-Za-z0-9+/]{200,}={0,2}', text)
    if not m: return False
    try:
        decoded = base64.b64decode(m.group(0) + "==")
        if len(decoded) > 50:
            s = decoded[:200].decode("utf-8", errors="replace")
            return any(sig in s for sig in [
                "<?php", "root:x:", "[extensions]", "DB_", "APP_KEY",
                "-----BEGIN", "SSH", "#!", "import ", "from ", "[mysqld]"
            ])
    except Exception:
        pass
    return False


def _collect_signals(
    resp: HTTPResponse,
    baseline: Baseline,
    injected: str,
    payload: str,
    transformation: str,
) -> list[DetectionSignal]:
    """
    Collect ALL independent detection signals for a response.
    Uses the new multi-marker signature system — no single-pattern false positives.
    """
    signals: list[DetectionSignal] = []
    body = resp.text

    # ── 1. Multi-marker file content signatures (primary evidence) ────────────
    sig_matches = check_all_signatures(body)
    for match in sig_matches:
        signals.append(DetectionSignal(
            signal_type="signature",
            category=match.sig_id,
            confidence=match.confidence,
            pattern_matched=f"{len(match.confirm_matched)} markers matched",
            snippet=match.best_snippet[:400],
            quality=match.quality,
            evidence={
                "sig_id": match.sig_id,
                "description": match.description,
                "quality": match.quality,
                "confirm_matched": match.confirm_matched,
                "optional_matched": match.optional_matched,
                "negative_hits": match.negative_hits,
                "payload": payload,
                "injected": injected,
                "transformation": transformation,
                "status": resp.status,
                "length": resp.length,
            },
        ))

    # ── 2. PHP base64 filter chain output ─────────────────────────────────────
    if _is_base64_lfi(body):
        signals.append(DetectionSignal(
            signal_type="php_filter",
            category="php_base64_output",
            confidence=0.82,
            pattern_matched="large_base64_blob_decoding_to_file_content",
            snippet=body[:200],
            quality=0.82,
            evidence={"indicator": "php://filter base64 output", "payload": payload},
        ))

    # ── 3. MIME type change ────────────────────────────────────────────────────
    if _mime_changed(resp, baseline):
        interesting = {"application/octet-stream", "text/plain", "application/pdf"}
        if any(m in resp.content_type for m in interesting):
            signals.append(DetectionSignal(
                signal_type="mime_change",
                category="mime_transition",
                confidence=0.50,
                pattern_matched=f"MIME changed: {baseline.content_types} → {resp.content_type}",
                snippet=body[:100],
                quality=0.50,
                evidence={"baseline_types": baseline.content_types,
                          "test_type": resp.content_type, "payload": payload},
            ))

    # ── 4. Behavioral difference (only when no strong signature) ──────────────
    if not any(s.signal_type == "signature" for s in signals):
        diff = _body_diff_ratio(resp, baseline)
        if diff > 0.30 and not _is_error_response(resp) and not _status_changed(resp, baseline):
            # Meaningful length change without status change — suspicious
            signals.append(DetectionSignal(
                signal_type="behavioral",
                category="length_change",
                confidence=0.28,
                pattern_matched=f"length {baseline.avg_length:.0f}→{resp.length} (+{diff:.0%})",
                snippet=body[:200],
                quality=0.28,
                evidence={"baseline_length": baseline.avg_length,
                          "test_length": resp.length, "payload": payload},
            ))

    return signals


def _signals_to_result(
    signals: list[DetectionSignal],
    payload: str, injected_value: str,
    transformation: str, resp: HTTPResponse,
) -> Optional[DetectionResult]:
    """
    Convert signals to a DetectionResult with proper evidence quality scoring.

    CRITICAL RULE:
      'confirmed' requires file_content_quality >= 0.80 from a signature signal.
      Behavioral or MIME signals alone NEVER produce 'confirmed'.
    """
    if not signals:
        return None

    sig_signals   = [s for s in signals if s.signal_type == "signature"]
    php_signals   = [s for s in signals if s.signal_type == "php_filter"]
    other_signals = [s for s in signals if s.signal_type not in ("signature","php_filter")]

    best_sig = max(sig_signals, key=lambda s: s.confidence) if sig_signals else None
    file_content_quality = best_sig.quality if best_sig else 0.0

    why_confirmed = []
    why_rejected  = []

    # ── Case 1: Strong multi-marker file content evidence ─────────────────────
    if best_sig and file_content_quality >= 0.80:
        vuln_type = best_sig.evidence.get("sig_id", "lfi")
        from lfi.signatures import SIGNATURE_MAP
        sig_def = SIGNATURE_MAP.get(vuln_type)
        actual_vuln = sig_def.vuln_type if sig_def else "arbitrary_file_read"

        # Confidence = quality × specificity bonus
        from lfi.signatures import SIGNATURES
        specificity = next((s.specificity for s in SIGNATURES if s.sig_id == vuln_type), 0.85)
        confidence = min(0.97, file_content_quality * specificity + 0.05)

        why_confirmed = [
            f"✓ File-specific content detected: {vuln_type}",
            f"✓ {len(best_sig.evidence.get('confirm_matched',[]))} markers matched simultaneously",
            f"✓ Evidence quality: {file_content_quality:.2f}",
        ]

        return DetectionResult(
            status="confirmed",
            vuln_type=actual_vuln,
            confidence=round(confidence, 3),
            payload=payload, injected_value=injected_value,
            transformation=transformation,
            evidence=best_sig.evidence,
            response_status=resp.status, response_length=resp.length,
            response_snippet=best_sig.snippet[:500],
            matched_signatures=[f"{best_sig.category}: {best_sig.pattern_matched}"],
            signals=signals, signal_count=len(signals),
            file_content_quality=file_content_quality,
            detection_reason=(
                f"Multi-marker signature: {vuln_type} "
                f"({len(best_sig.evidence.get('confirm_matched',[]))} markers, "
                f"quality={file_content_quality:.2f})"
            ),
            why_confirmed=why_confirmed,
        )

    # ── Case 2: Moderate signature evidence ───────────────────────────────────
    if best_sig and file_content_quality >= 0.55:
        vuln_type = best_sig.evidence.get("sig_id", "lfi")
        confidence = min(0.78, file_content_quality * 0.90)
        why_confirmed = [
            f"✓ Signature matched: {vuln_type} (quality={file_content_quality:.2f})",
            "✗ Quality below 'confirmed' threshold (0.80) — High Confidence assigned",
        ]
        return DetectionResult(
            status="high_confidence", vuln_type="lfi",
            confidence=round(confidence, 3),
            payload=payload, injected_value=injected_value,
            transformation=transformation,
            evidence=best_sig.evidence,
            response_status=resp.status, response_length=resp.length,
            response_snippet=best_sig.snippet[:400],
            matched_signatures=[f"{best_sig.category}: {best_sig.pattern_matched}"],
            signals=signals, signal_count=len(signals),
            file_content_quality=file_content_quality,
            detection_reason=(
                f"Partial signature match: {vuln_type} (quality={file_content_quality:.2f})"
            ),
            why_confirmed=why_confirmed,
        )

    # ── Case 3: PHP filter chain ──────────────────────────────────────────────
    if php_signals:
        return DetectionResult(
            status="high_confidence", vuln_type="lfi",
            confidence=0.78,
            payload=payload, injected_value=injected_value,
            transformation=transformation,
            evidence=php_signals[0].evidence,
            response_status=resp.status, response_length=resp.length,
            response_snippet=resp.text[:200],
            matched_signatures=["php_filter: base64_blob"],
            signals=signals, signal_count=len(signals),
            file_content_quality=0.78,
            detection_reason="PHP filter chain base64 output detected",
        )

    # ── Case 4: Weak signature or behavioral only ─────────────────────────────
    if best_sig and file_content_quality >= 0.35:
        why_rejected = [
            f"✗ Signature quality {file_content_quality:.2f} < 0.55 threshold",
            "✗ Insufficient marker co-occurrence for high confidence",
        ]
        return DetectionResult(
            status="potential", vuln_type="path_traversal",
            confidence=round(min(0.45, file_content_quality * 0.70), 3),
            payload=payload, injected_value=injected_value,
            transformation=transformation,
            evidence=best_sig.evidence,
            response_status=resp.status, response_length=resp.length,
            response_snippet=best_sig.snippet[:300],
            matched_signatures=[f"{best_sig.category}: weak match"],
            signals=signals, signal_count=len(signals),
            file_content_quality=file_content_quality,
            detection_reason=f"Weak signature: {best_sig.category} (quality={file_content_quality:.2f})",
            why_rejected=why_rejected,
        )

    if other_signals:
        best_other = max(other_signals, key=lambda s: s.confidence)
        if best_other.confidence >= 0.28:
            return DetectionResult(
                status="potential", vuln_type="path_traversal",
                confidence=round(best_other.confidence, 3),
                payload=payload, injected_value=injected_value,
                transformation=transformation,
                evidence=best_other.evidence,
                response_status=resp.status, response_length=resp.length,
                response_snippet=best_other.snippet[:300],
                matched_signatures=[f"{best_other.category}: {best_other.pattern_matched}"],
                signals=signals, signal_count=len(signals),
                file_content_quality=0.0,
                detection_reason=f"Behavioral difference: {best_other.pattern_matched}",
            )

    return None


async def run_detection(
    http_client: ManagedHTTPClient,
    candidate: Candidate,
    baseline: Baseline,
    payloads: list[str],
    enabled_encodings: list[str],
    platform: str = "unknown",
    staged: bool = True,
    save_history: bool = False,
    history_records: Optional[list] = None,
) -> list[DetectionResult]:
    """
    Multi-signal LFI/Path Traversal detection.
    Injects into ONLY the target parameter. Multi-parameter safe.
    """
    results: list[DetectionResult] = []
    seen: set[str] = set()
    disp = get_display()

    # Platform-aware payload ordering
    if platform == "windows":
        kw = ["windows","win.ini","boot.ini","system32","c:\\","c:/"]
        payloads = sorted(payloads, key=lambda p: 0 if any(k in p.lower() for k in kw) else 1)
    elif platform == "linux":
        kw = ["/etc/passwd","/proc/","/etc/shadow","/root/","/home/"]
        payloads = sorted(payloads, key=lambda p: 0 if any(k in p.lower() for k in kw) else 1)

    confirmed_count = 0

    for payload in payloads:
        variants = generate_variants(payload, enabled_encodings)
        for variant in variants:
            injected = variant["value"]
            if injected in seen: continue
            seen.add(injected)

            disp.payload_testing(payload, injected, variant["transformation"])

            try:
                kwargs = _build_request_kwargs(candidate, payload=injected)
            except Exception as exc:
                logger.warning(f"_build_request_kwargs failed for {candidate.param_name}: {exc}")
                continue
            override_url = kwargs.pop("_override_url", None)
            target_url   = override_url or candidate.url

            resp: Optional[HTTPResponse] = await http_client.request(
                candidate.method, target_url, candidate.id, **kwargs,
            )
            if resp is None:
                break  # Budget exhausted

            # Similarity to baseline
            avg = baseline.avg_length
            sim = max(0.0, 1.0 - min(1.0, abs(resp.length - avg) / max(avg, 1)))

            signals = _collect_signals(resp, baseline, injected, payload, variant["transformation"])
            result  = _signals_to_result(signals, payload, injected, variant["transformation"], resp)

            disp_result = result.status if result else "no_evidence"
            disp_conf   = result.confidence if result else 0.0
            detector    = (signals[0].category if signals else "none")

            disp.payload_result(
                payload=payload,
                status=resp.status,
                resp_len=resp.length,
                similarity=sim,
                detector=detector,
                result=disp_result,
                confidence=disp_conf,
            )
            for sig in signals:
                disp.observation_raised(sig.signal_type, sig.category,
                                        sig.confidence, sig.snippet)

            # Optional payload history recording
            if save_history and history_records is not None:
                from models.payload_history import PayloadResult
                history_records.append(PayloadResult(
                    id=str(uuid.uuid4()),
                    candidate_id=candidate.id,
                    scan_id=candidate.scan_id,
                    payload=payload,
                    injected_value=injected,
                    transformation=variant["transformation"],
                    response_status=resp.status,
                    response_length=resp.length,
                    response_time_ms=resp.elapsed * 1000,
                    response_snippet=resp.text[:300],
                    signal_type=signals[0].signal_type if signals else "none",
                    category=signals[0].category if signals else "",
                    confidence=disp_conf,
                    result=disp_result,
                    similarity=sim,
                ))

            if result is None:
                continue

            results.append(result)
            logger.debug(
                f"Observation [{result.status}] conf={result.confidence:.2f} "
                f"fq={result.file_content_quality:.2f} "
                f"{candidate.param_name}={injected!r}: {result.detection_reason}"
            )

            if result.status == "confirmed" and result.confidence >= 0.85:
                confirmed_count += 1
                if staged and confirmed_count >= 1:
                    return results

            if staged and len(results) >= 5 and all(
                r.status in ("confirmed","high_confidence") for r in results[:3]
            ):
                return results

    return results
