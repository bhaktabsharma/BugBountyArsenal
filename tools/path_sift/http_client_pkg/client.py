"""
http_client_pkg/client.py – Centralized HTTP client wired to metrics.
Fixes: dict(response.headers) crash, metrics.record_request() called on every response.
"""
import asyncio, time, logging
from typing import Optional, Any
from urllib.parse import urlparse, urljoin
import aiohttp
from budget.tracker import BudgetTracker
from rate_limit.limiter import RateLimiter
from utils.safe_dict import safe_dict
from version import USER_AGENT as DEFAULT_UA

logger = logging.getLogger(__name__)
REDACT_KEYS = {"authorization","cookie","set-cookie","x-api-key","api-key",
               "token","secret","password","passwd","x-auth-token","bearer"}


def _extract_headers(raw) -> dict:
    if raw is None: return {}
    try:    return {k: v for k, v in raw.items()}
    except Exception:
        try:    return dict(raw)
        except: return {}


class HTTPResponse:
    def __init__(self, status, headers, body, elapsed, url, final_url, redirect_chain):
        self.status         = status
        self.headers        = headers
        self.body           = body
        self.elapsed        = elapsed
        self.url            = url
        self.final_url      = final_url
        self.redirect_chain = redirect_chain
        self.length         = len(body)

    @property
    def text(self) -> str:
        try:    return self.body.decode("utf-8", errors="replace")
        except: return ""

    @property
    def content_type(self) -> str:
        ct = self.headers.get("content-type","")
        return ct.split(";")[0].strip().lower()


class ManagedHTTPClient:
    def __init__(self, budget: BudgetTracker, rate_limiter: RateLimiter,
                 timeout=15, proxy=None, user_agent=DEFAULT_UA,
                 extra_headers=None, verify_ssl=False, max_redirects=5,
                 metrics=None):
        self.budget        = budget
        self.rate_limiter  = rate_limiter
        self.timeout       = aiohttp.ClientTimeout(total=timeout)
        self.proxy         = proxy
        self.user_agent    = user_agent
        self.extra_headers = safe_dict(extra_headers, "extra_headers")
        self.max_redirects = max_redirects
        self.metrics       = metrics        # ScanMetrics instance (or None)
        self._session: Optional[aiohttp.ClientSession] = None
        self._request_count = 0

    async def __aenter__(self):
        connector = aiohttp.TCPConnector(ssl=False, limit=200, limit_per_host=20)
        self._session = aiohttp.ClientSession(
            connector=connector, timeout=self.timeout,
            headers={"User-Agent": self.user_agent, **self.extra_headers},
        )
        return self

    async def __aexit__(self, *args):
        if self._session: await self._session.close()

    async def request(self, method, url, candidate_id,
                      params=None, data=None, json=None,
                      headers=None, cookies=None,
                      allow_redirects=True) -> Optional[HTTPResponse]:
        parsed = urlparse(url)
        host   = parsed.netloc or parsed.hostname or "unknown"

        if not await self.budget.consume(candidate_id, host):
            return None
        await self.rate_limiter.wait(host)

        req_headers = safe_dict(headers, "request_headers")
        req_cookies = safe_dict(cookies, "request_cookies")
        req_params  = safe_dict(params,  "request_params") if params else None

        start = time.monotonic()
        redirect_chain: list[str] = []

        try:
            async with self._session.request(
                method=method.upper(), url=url,
                params=req_params, data=data, json=json,
                headers=req_headers, cookies=req_cookies,
                allow_redirects=False, proxy=self.proxy,
            ) as resp:
                current_resp = resp; current_url = url

                for _ in range(self.max_redirects):
                    if current_resp.status not in (301,302,303,307,308): break
                    loc = current_resp.headers.get("location","")
                    if not loc or not allow_redirects: break
                    redirect_chain.append(loc)
                    next_url = loc if loc.startswith("http") else urljoin(current_url, loc)
                    current_url = next_url
                    if not await self.budget.consume(candidate_id, host): break
                    await self.rate_limiter.wait(host)
                    async with self._session.request(
                        method="GET", url=next_url, headers=req_headers,
                        allow_redirects=False, proxy=self.proxy,
                    ) as r2:
                        body    = await r2.read()
                        elapsed = time.monotonic() - start
                        hdrs    = _extract_headers(r2.headers)
                        if r2.status == 429:
                            ra = hdrs.get("retry-after")
                            await self.rate_limiter.handle_429(host, float(ra) if ra else None)
                        self._request_count += 1
                        if self.metrics:
                            await self.metrics.record_request(host, r2.status, elapsed)
                        return HTTPResponse(r2.status, hdrs, body, elapsed,
                                            url, current_url, redirect_chain)

                body    = await current_resp.read()
                elapsed = time.monotonic() - start
                hdrs    = _extract_headers(current_resp.headers)

                if current_resp.status == 429:
                    ra = hdrs.get("retry-after")
                    await self.rate_limiter.handle_429(host, float(ra) if ra else None)

                self._request_count += 1
                # ── Record to metrics (this is what fixes RPS=0.0) ──────────
                if self.metrics:
                    await self.metrics.record_request(host, current_resp.status, elapsed)

                logger.debug(f"HTTP {method} {url} → {current_resp.status} "
                             f"({len(body)}B, {elapsed*1000:.0f}ms)")
                return HTTPResponse(current_resp.status, hdrs, body, elapsed,
                                    url, current_url, redirect_chain)

        except asyncio.TimeoutError:
            if self.metrics: await self.metrics.record_timeout(host)
            logger.debug(f"Timeout: {method} {url}")
            return None
        except aiohttp.ClientError as exc:
            if self.metrics: await self.metrics.record_timeout(host)
            logger.debug(f"Client error: {method} {url}: {exc}")
            return None
        except Exception as exc:
            logger.warning(f"HTTP error: {method} {url}: {exc}")
            return None

    async def get(self, url, cid, **kw):  return await self.request("GET",  url, cid, **kw)
    async def post(self, url, cid, **kw): return await self.request("POST", url, cid, **kw)

    @property
    def total_requests(self): return self._request_count
