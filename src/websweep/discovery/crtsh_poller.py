"""Periodic polite crt.sh keyword poller for fresh domains and sibling subdomains."""

from __future__ import annotations

import asyncio
import logging
from typing import Awaitable, Callable

import httpx

from websweep.canonicalizer import canonicalize_imphnen
from websweep.config import KeywordConfig

logger = logging.getLogger(__name__)

SEED_CRTSH_KEYWORDS = [
    "gacor",
    "maxwin",
    "slot88",
    "slot77",
    "togel",
    "toto88",
    "zeus88",
    "mahjong",
    "rtplive",
    "judol",
    "danakaget",
    "pinjol",
]


def parse_crtsh_entries(
    entries: list[dict],
    keywords: KeywordConfig,
    limit: int = 80,
) -> list[tuple[str, str, str]]:
    """Parse crt.sh JSON response into validated (canonical_key, submit_url, host) tuples."""
    found: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for entry in entries:
        name_val = str(entry.get("name_value", ""))
        for line in name_val.splitlines():
            dom = line.strip().lower().lstrip("*.")
            if not dom or dom in seen:
                continue
            if any(dom == a or dom.endswith(f".{a}") for a in keywords.allowlist):
                continue
            canon = canonicalize_imphnen(dom, keep_path=False)
            if canon.valid and canon.canonical_key not in seen:
                seen.add(canon.canonical_key)
                found.append((canon.canonical_key, canon.submit_url, canon.host))
            if len(found) >= limit:
                return found
    return found


class CrtShPoller:
    """Politely polls crt.sh by rotating high-signal keywords to catch newly issued SSL certs."""

    def __init__(
        self,
        keywords: KeywordConfig,
        on_candidate: Callable[[str, str, str, str, int], Awaitable[bool]],
        cycle_pause_seconds: float = 900.0,
    ) -> None:
        self.keywords = keywords
        self.on_candidate = on_candidate
        self.cycle_pause_seconds = cycle_pause_seconds
        self._stop_event = asyncio.Event()

    def stop(self) -> None:
        self._stop_event.set()

    async def run(self) -> None:
        await asyncio.sleep(5)  # Let core workers initialize first
        while not self._stop_event.is_set():
            # Combine base keywords with any newly learned dynamic brand keywords
            terms = list(SEED_CRTSH_KEYWORDS)
            for dyn in self.keywords.get("certstream_domain_patterns"):
                if len(dyn) >= 5 and dyn.isalnum() and dyn not in terms:
                    terms.append(dyn)
                if len(terms) >= 24:
                    break

            async with httpx.AsyncClient(timeout=20.0) as client:
                for term in terms:
                    if self._stop_event.is_set():
                        return
                    try:
                        resp = await client.get(
                            f"https://crt.sh/?q=%25{term}%25&output=json"
                        )
                        if resp.status_code == 200:
                            parsed = parse_crtsh_entries(resp.json(), self.keywords)
                            inserted = 0
                            for ckey, surl, host in parsed:
                                if await self.on_candidate(
                                    ckey, surl, host, f"crtsh:{term}", 0
                                ):
                                    inserted += 1
                            if inserted:
                                logger.info(
                                    "crt.sh[%s] queued %d new candidates", term, inserted
                                )
                    except Exception as exc:
                        logger.debug("crt.sh[%s] skipped: %s", term, exc)

                    # Be polite to crt.sh (15s between queries)
                    try:
                        await asyncio.wait_for(self._stop_event.wait(), timeout=15.0)
                        return
                    except asyncio.TimeoutError:
                        pass

            try:
                await asyncio.wait_for(
                    self._stop_event.wait(), timeout=self.cycle_pause_seconds
                )
            except asyncio.TimeoutError:
                pass
