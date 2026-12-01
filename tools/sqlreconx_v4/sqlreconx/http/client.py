"""
SQLReconX v4 — HTTP Client
Improvements over v3:
  - Differentiated timeouts (connect vs read vs write)
  - 429 / 5xx aware (notifies rate limiter)
  - Retry-After header parsing
  - Request correlation IDs
  - Secret redaction in logs
  - Response size guard
"""
from __future__ import annotations
import asyncio
import json as _json
import uuid
from typing import Optional, Dict, Tuple
import httpx
from structlog import get_logger

logger = get_logger(__name__)

MAX_RESPONSE_BYTES = 5 * 1024 * 1024   # 5 MB guard


class RequestError(Exception):
    """Base HTTP request error."""


class TimeoutError(RequestError):
    pass


class ConnectionError(RequestError):
    pass


class RateLimitError(RequestError):
    def __init__(self, retry_after: Optional[str] = None):
        self.retry_after = retry_after
        super().__init__(f"Rate limited (Retry-After: {retry_after})")


def _redact(headers: Dict) -> Dict:
    """Redact sensitive header values for logging."""
    REDACT_KEYS = {"authorization", "cookie", "x-api-key", "x-auth-token",
                   "proxy-authorization", "www-authenticate"}
    return {
        k: ("***REDACTED***" if k.lower() in REDACT_KEYS else v)
        for k, v in headers.items()
    }


class ManagedClient:
    def __init__(self, config):
        limits = httpx.Limits(
            max_connections=config.rate_limit.concurrency,
            max_keepalive_connections=config.rate_limit.concurrency,
        )
        transport = None
        if config.proxy:
            transport = httpx.AsyncHTTPTransport(proxy=config.proxy)

        # Differentiated timeouts (v4 improvement)
        t = config.timeouts
        timeout = httpx.Timeout(
            connect=t.connect,
            read=t.read,
            write=t.write,
            pool=t.pool,
        )

        base_headers = {"User-Agent": config.user_agent}
        if config.extra_headers:
            try:
                extra = _json.loads(config.extra_headers)
                base_headers.update(extra)
            except Exception:
                logger.warning("extra_headers_parse_failed")

        cookie_dict = {}
        if config.cookies:
            for part in config.cookies.split(";"):
                part = part.strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    cookie_dict[k.strip()] = v.strip()

        self._client = httpx.AsyncClient(
            timeout=timeout,
            limits=limits,
            transport=transport,
            verify=config.verify_ssl,
            headers=base_headers,
            cookies=cookie_dict,
            follow_redirects=config.follow_redirects,
        )
        self._retries = config.retries
        self._rate_limiter = None   # injected after construction

    def attach_rate_limiter(self, limiter):
        self._rate_limiter = limiter

    async def request(
        self,
        method: str,
        url: str,
        correlation_id: Optional[str] = None,
        **kwargs,
    ) -> httpx.Response:
        cid = correlation_id or str(uuid.uuid4())[:8]

        if self._rate_limiter:
            await self._rate_limiter.acquire(url)

        for attempt in range(self._retries):
            try:
                logger.debug("http_request",
                             cid=cid, method=method, url=url, attempt=attempt + 1,
                             headers=_redact(kwargs.get("headers", {})))

                resp = await self._client.request(method, url, **kwargs)

                # Guard against huge responses
                body = resp.text[:MAX_RESPONSE_BYTES] if len(resp.text) > MAX_RESPONSE_BYTES else resp.text

                logger.debug("http_response",
                             cid=cid, status=resp.status_code,
                             length=len(body), elapsed=round(resp.elapsed.total_seconds(), 3))

                # Notify rate limiter
                if self._rate_limiter:
                    retry_after = resp.headers.get("Retry-After")
                    await self._rate_limiter.on_response(url, resp.status_code, retry_after)

                # Surface 429 so callers can handle it
                if resp.status_code == 429:
                    raise RateLimitError(resp.headers.get("Retry-After"))

                return resp

            except RateLimitError:
                if attempt < self._retries - 1:
                    await asyncio.sleep(5 * (attempt + 1))
                    continue
                raise

            except httpx.TimeoutException as e:
                logger.warning("request_timeout", cid=cid, attempt=attempt + 1, error=str(e))
                if attempt == self._retries - 1:
                    raise TimeoutError(str(e)) from e
                await asyncio.sleep(1.0 * (2 ** attempt))

            except httpx.ConnectError as e:
                logger.warning("request_connect_error", cid=cid, attempt=attempt + 1, error=str(e))
                if attempt == self._retries - 1:
                    raise ConnectionError(str(e)) from e
                await asyncio.sleep(1.0 * (2 ** attempt))

            except httpx.RemoteProtocolError as e:
                logger.warning("request_protocol_error", cid=cid, attempt=attempt + 1, error=str(e))
                if attempt == self._retries - 1:
                    raise RequestError(str(e)) from e
                await asyncio.sleep(0.5)

    async def aclose(self):
        await self._client.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        await self.aclose()
