"""Real-time Certificate Transparency (CertStream) listener for fresh-mint domains."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Awaitable, Callable

import websockets

from websweep.canonicalizer import canonicalize_imphnen
from websweep.config import KeywordConfig

logger = logging.getLogger(__name__)

CERTSTREAM_URL = "wss://certstream.calidog.io/"


class CertStreamDiscovery:
    """Subscribe to real-time SSL certificate issuances to catch newly minted illegal domains."""

    def __init__(
        self,
        keywords: KeywordConfig,
        on_candidate: Callable[[str, str, str, str, int], Awaitable[bool]],
    ) -> None:
        self.keywords = keywords
        self.on_candidate = on_candidate
        self._stop_event = asyncio.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def _matches_domain(self, domain: str) -> bool:
        d = domain.lower().lstrip("*.")
        if not d or "." not in d:
            return False
        for allowed in self.keywords.allowlist:
            if d == allowed or d.endswith(f".{allowed}"):
                return False
        patterns = self.keywords.get("certstream_domain_patterns")
        return any(pat in d for pat in patterns)

    async def run(self) -> None:
        backoff = 2.0
        while not self._stop_event.is_set():
            try:
                logger.info("Connecting to CertStream (%s)...", CERTSTREAM_URL)
                async with websockets.connect(
                    CERTSTREAM_URL,
                    ping_interval=20,
                    ping_timeout=20,
                    max_size=2**22,
                ) as ws:
                    backoff = 2.0
                    logger.info("CertStream connected and listening for fresh domains.")
                    async for raw_msg in ws:
                        if self._stop_event.is_set():
                            break
                        try:
                            msg = json.loads(raw_msg)
                        except json.JSONDecodeError:
                            continue
                        if msg.get("message_type") != "certificate_update":
                            continue
                        domains = (
                            msg.get("data", {})
                            .get("leaf_cert", {})
                            .get("all_domains", [])
                        )
                        for raw_domain in domains:
                            cleaned = str(raw_domain).strip().lstrip("*.")
                            if not self._matches_domain(cleaned):
                                continue
                            canon = canonicalize_imphnen(cleaned, keep_path=False)
                            if canon.valid:
                                await self.on_candidate(
                                    canon.canonical_key,
                                    canon.submit_url,
                                    canon.host,
                                    "certstream",
                                    0,
                                )
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning(
                    "CertStream disconnected (%s). Reconnecting in %.1fs...",
                    exc,
                    backoff,
                )
                await asyncio.sleep(backoff)
                backoff = min(60.0, backoff * 1.8)
