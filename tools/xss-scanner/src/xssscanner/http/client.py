import httpx
from urllib.parse import urlparse
from ..config import ScannerConfig, RateLimitConfig, WAFConfig
from .rate_limiter import RateLimiter
import logging

logger = logging.getLogger(__name__)


class HttpClient:
    """Async HTTP client with retries, rate limiting, and WAF-aware backoff.

    v0.2.0 fixes:
      - The client is now explicitly closed via `close()` / async-context-
        manager use. Previously `_client` was lazily created on first
        request and never closed anywhere in the codebase (connection pool
        leak on every scan).
      - Requests now go through a RateLimiter (global + per-host token
        buckets + concurrency semaphore) instead of firing unthrottled.
      - 429/403 responses trigger adaptive backoff via the rate limiter
        when `waf.adaptive` is enabled.
      - Proxy (e.g. Burp/ZAP), TLS verification toggle, and a custom
        User-Agent are now configurable instead of hardcoded away.
    """

    def __init__(self, config: ScannerConfig, rate_limit: RateLimitConfig | None = None,
                 waf: WAFConfig | None = None):
        self.config = config
        self.rate_limiter = RateLimiter(
            rate_limit or RateLimitConfig(),
            backoff_base=(waf.backoff_base_seconds if waf else 1.0),
            backoff_max=(waf.backoff_max_seconds if waf else 30.0),
        )
        self.waf_adaptive = waf.adaptive if waf else True
        self._client: httpx.AsyncClient | None = None

    def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            kwargs = dict(
                timeout=self.config.timeout,
                verify=self.config.verify_tls,
                headers={"User-Agent": self.config.user_agent},
                follow_redirects=True,
            )
            if self.config.proxy:
                kwargs["proxy"] = self.config.proxy
            self._client = httpx.AsyncClient(**kwargs)
        return self._client

    async def __aenter__(self):
        self._ensure_client()
        return self

    async def __aexit__(self, *args):
        await self.close()

    async def close(self):
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def request(self, method: str, url: str, **kwargs) -> httpx.Response:
        client = self._ensure_client()
        host = urlparse(url).netloc or "unknown-host"

        last_exc = None
        for attempt in range(self.config.retries + 1):
            await self.rate_limiter.acquire(host)
            try:
                resp = await client.request(method, url, **kwargs)
                if self.waf_adaptive and resp.status_code in (403, 429):
                    self.rate_limiter.report_throttled(host)
                else:
                    self.rate_limiter.report_ok(host)
                return resp
            except Exception as e:
                last_exc = e
                logger.warning(f"Request failed (attempt {attempt + 1}/{self.config.retries + 1}) for {url}: {e}")
                if attempt == self.config.retries:
                    raise
        raise last_exc or RuntimeError("Unreachable")
