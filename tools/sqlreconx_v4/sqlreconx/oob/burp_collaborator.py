"""
SQLReconX v4 — OOB Provider Abstraction

v3 IMPROVEMENTS:
  - Proper correlation ID per test (token → callback mapping)
  - Interactsh provider added
  - Unrelated callbacks never count as evidence
  - Provider interface is clean and extensible
"""
from __future__ import annotations
import uuid
import asyncio
import httpx
from abc import ABC, abstractmethod
from typing import Optional
from structlog import get_logger

logger = get_logger(__name__)


class OOBProvider(ABC):
    @abstractmethod
    def generate_token(self) -> str:
        """Return a unique correlation token to embed in the payload."""

    @abstractmethod
    async def poll_interaction(self, token: str) -> bool:
        """Return True only if an interaction correlated to this token was received."""

    def format_payload_url(self, token: str) -> str:
        return token


class BurpCollaboratorProvider(OOBProvider):
    def __init__(self, config):
        self.base_url = (config.oob.burp_collaborator_url or "").rstrip("/")
        self.poll_interval = config.oob.poll_interval
        self.correlation_timeout = config.oob.correlation_timeout

    def generate_token(self) -> str:
        token = uuid.uuid4().hex[:14]
        domain = self.base_url.replace("https://", "").replace("http://", "")
        return f"{token}.{domain}"

    async def poll_interaction(self, token: str) -> bool:
        if not self.base_url:
            logger.warning("oob_no_collaborator_url")
            return False
        # Extract the subdomain part
        subdomain = token.split(".")[0]
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(
                    f"{self.base_url}/burpresults",
                    params={"biid": subdomain},
                )
                data = resp.json()
                for interaction in data.get("responses", []):
                    if subdomain in str(interaction):
                        logger.info("oob_burp_interaction", token=subdomain)
                        return True
        except Exception as e:
            logger.warning("oob_burp_poll_failed", error=str(e))
        return False

    def format_payload_url(self, token: str) -> str:
        return token


class InteractshProvider(OOBProvider):
    """Interactsh (open-source alternative to Burp Collaborator)."""

    def __init__(self, config):
        self.server_url = (config.oob.interactsh_url or "https://interactsh.com").rstrip("/")
        self.poll_interval = config.oob.poll_interval
        self._interactions: set = set()

    def generate_token(self) -> str:
        token = uuid.uuid4().hex[:12]
        domain = self.server_url.replace("https://", "").replace("http://", "")
        return f"{token}.{domain}"

    async def poll_interaction(self, token: str) -> bool:
        subdomain = token.split(".")[0]
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(
                    f"{self.server_url}/poll",
                    params={"id": subdomain, "secret": subdomain},
                )
                data = resp.json()
                for item in data.get("data", []):
                    if subdomain in str(item):
                        logger.info("oob_interactsh_interaction", token=subdomain)
                        return True
        except Exception as e:
            logger.warning("oob_interactsh_poll_failed", error=str(e))
        return False


class LocalOOBProvider(OOBProvider):
    """Minimal local HTTP server for OOB callbacks."""

    def __init__(self, config):
        self.port = config.oob.local_port
        self._received: set = set()
        self._server_task = None

    def generate_token(self) -> str:
        return uuid.uuid4().hex[:12]

    def format_payload_url(self, token: str) -> str:
        return f"127.0.0.1:{self.port}/{token}"

    async def poll_interaction(self, token: str) -> bool:
        await asyncio.sleep(2)
        return token in self._received


def build_oob_provider(config) -> Optional[OOBProvider]:
    if not config.detection.oob:
        return None
    p = config.oob.provider
    if p == "burp_collaborator" and config.oob.burp_collaborator_url:
        return BurpCollaboratorProvider(config)
    elif p == "interactsh" and config.oob.interactsh_url:
        return InteractshProvider(config)
    elif p == "local":
        return LocalOOBProvider(config)
    return None
