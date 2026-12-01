"""
baseline/collector.py – Baseline response collector.
All dict() calls use safe_dict() to prevent runtime exceptions.
"""
import uuid, asyncio, statistics, logging
from typing import Optional
from http_client_pkg.client import ManagedHTTPClient, HTTPResponse
from models.candidate import Candidate
from models.baseline import Baseline
from utils.safe_dict import safe_dict

logger = logging.getLogger(__name__)

ERROR_PATTERNS = [
    "not found","404","403","access denied","forbidden",
    "error","exception","warning:","failed","invalid",
]

def _build_request_kwargs(candidate: Candidate, payload: Optional[str] = None) -> dict:
    """
    Build HTTP request kwargs, injecting payload into only the target parameter.
    All candidate fields are safely converted to dicts to prevent runtime exceptions.
    """
    value   = payload if payload is not None else (candidate.original_value or "")
    method  = (candidate.method or "GET").upper()
    q_params = safe_dict(candidate.all_query_params,  "all_query_params")
    p_params = safe_dict(candidate.all_post_params,   "all_post_params")
    json_b   = safe_dict(candidate.all_json_body,     "all_json_body") if candidate.all_json_body else None
    hdrs     = safe_dict(candidate.extra_headers,     "extra_headers")
    cookies  = safe_dict(candidate.cookies,           "cookies")

    loc = candidate.param_location or "query"

    if loc == "query":
        params = dict(q_params); params[candidate.param_name] = value
        return {"params": params, "headers": hdrs, "cookies": cookies}

    if loc == "post":
        data = dict(p_params); data[candidate.param_name] = value
        return {"data": data, "headers": hdrs, "cookies": cookies}

    if loc == "json":
        body = dict(json_b) if json_b else {}
        body[candidate.param_name] = value
        return {"json": body, "headers": hdrs, "cookies": cookies}

    if loc == "cookie":
        ck = dict(cookies); ck[candidate.param_name] = value
        return {"headers": hdrs, "cookies": ck}

    if loc == "header":
        h = dict(hdrs); h[candidate.param_name] = value
        return {"headers": h, "cookies": cookies}

    if loc == "path":
        from urllib.parse import urlparse, urlunparse
        parsed = urlparse(candidate.url)
        segs = parsed.path.split("/")
        try:
            idx = int(candidate.param_name.split("_")[-1])
            if idx < len(segs): segs[idx] = value
        except (ValueError, IndexError):
            pass
        new_path = "/".join(segs)
        new_url  = urlunparse(parsed._replace(path=new_path))
        return {"_override_url": new_url, "params": q_params,
                "headers": hdrs, "cookies": cookies}

    # fallback: query
    params = dict(q_params); params[candidate.param_name] = value
    return {"params": params, "headers": hdrs, "cookies": cookies}


async def collect_baseline(
    http_client: ManagedHTTPClient,
    candidate: Candidate,
    samples: int = 3,
) -> Optional[Baseline]:
    responses: list[HTTPResponse] = []
    for _ in range(samples):
        try:
            kwargs = _build_request_kwargs(candidate)
            override_url = kwargs.pop("_override_url", None)
            target_url   = override_url or candidate.url
            resp = await http_client.request(
                candidate.method, target_url, candidate.id, **kwargs
            )
            if resp:
                responses.append(resp)
        except Exception as exc:
            logger.warning(f"Baseline sample failed for {candidate.param_name}: {exc}")
        await asyncio.sleep(0.1)

    if not responses:
        logger.warning(f"Baseline collection failed — no responses for {candidate.id}")
        return None

    status_codes  = [r.status for r in responses]
    lengths       = [r.length for r in responses]
    content_types = list({r.content_type for r in responses})
    timings       = [r.elapsed for r in responses]
    redirect_urls = []
    for r in responses:
        redirect_urls.extend(r.redirect_chain)

    avg_length     = statistics.mean(lengths) if lengths else 0
    length_variance = statistics.stdev(lengths) if len(lengths) > 1 else 0
    avg_time       = statistics.mean(timings) if timings else 0

    status_stable  = len(set(status_codes)) == 1
    length_cv      = (length_variance / avg_length) if avg_length > 100 else 0
    stability      = 1.0
    if not status_stable:         stability -= 0.4
    if length_cv > 0.3:           stability -= 0.3
    if len(content_types) > 1:    stability -= 0.2
    stability = max(0.0, stability)

    body_sample     = responses[0].text[:2000] if responses else ""
    error_signatures = [p for p in ERROR_PATTERNS if p.lower() in body_sample.lower()]

    return Baseline(
        id=str(uuid.uuid4()),
        candidate_id=candidate.id,
        status_codes=status_codes,
        avg_length=avg_length,
        length_variance=length_variance,
        content_types=content_types,
        avg_response_time=avg_time,
        stability_score=stability,
        body_sample=body_sample,
        error_signatures=error_signatures,
        redirect_urls=list(set(redirect_urls)),
    )
