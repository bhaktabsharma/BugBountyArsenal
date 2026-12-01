import asyncio
from structlog import get_logger
from sqlreconx.core.models import DetectionResult
from sqlreconx.payloads.registry import PayloadRegistry

logger = get_logger(__name__)


class OutOfBandDetector:
    name = "oob"

    def __init__(self, client, config, provider, waf_info=None):
        self.client = client
        self.config = config
        self.provider = provider
        self.payloads = (registry or PayloadRegistry()).get_family("oob")

    async def run(self, parsed, param, baseline) -> DetectionResult:
        if not self.provider:
            return DetectionResult(detector=self.name, status="disabled", confidence=0.0)

        for payload in self.payloads:
            try:
                token = self.provider.generate_payload()
                injected = payload.value.replace("COLLABORATOR", token)
                await self.client.request(
                    parsed.method,
                    parsed.build_url(param, injected),
                    headers=parsed.headers,
                    content=parsed.body,
                )
                await asyncio.sleep(self.config.oob.poll_interval)
                if await self.provider.poll_interaction(token):
                    logger.info("oob_callback_received", param=param, token=token)
                    return DetectionResult(
                        detector=self.name,
                        status="interesting",
                        confidence=0.95,
                        db_type=payload.database,
                        payload_used=injected,
                        evidence={
                            "oob_callback": True,
                            "token": token,
                            "payload_id": payload.id,
                        },
                    )
            except Exception as e:
                logger.warning("oob_test_failed", error=str(e))

        return DetectionResult(detector=self.name, status="not_interesting", confidence=0.0,
                    requests_made=0)
