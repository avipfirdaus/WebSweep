"""Passive urlscan.io public search harvester for fresh live judol & phishing sites."""

from __future__ import annotations

import asyncio
import logging
from typing import Awaitable, Callable
from urllib.parse import quote_plus

import httpx

from websweep.canonicalizer import canonicalize_imphnen, should_preserve_path
from websweep.config import KeywordConfig

logger = logging.getLogger(__name__)

URLSCAN_SEARCH_API = "https://urlscan.io/api/v1/search/"

URLSCAN_QUERIES = [
    'page.title:"slot gacor"',
    'page.title:"maxwin"',
    'page.title:"togel online"',
    'page.title:"rtp live"',
    'page.title:"dana kaget"',
    'page.title:"undian bri"',
    'page.title:"tarif baru bri"',
    'page.title:"pinjaman online"',
    "domain:*gacor*",
    "domain:*maxwin*",
    "domain:*togel*",
    "domain:*slot88*",
]


def parse_urlscan_results(
    payload: dict,
    keywords: KeywordConfig,
    limit: int = 50,
) -> list[tuple[str, str, str]]:
    """Parse urlscan.io public search JSON into IMPHNEN-validated tuples."""
    shared = keywords.get("shared_hosting_domains")
    hijack_tlds = keywords.get("hijack_target_tlds")
    results: list[tuple[str, str, str]] = []
    seen: set[str] = set()

    for item in payload.get("results", []):
        page = item.get("page") or {}
        task = item.get("task") or {}
        raw_url = str(page.get("url") or task.get("url") or "").strip()
        if not raw_url:
            continue
        prelim = canonicalize_imphnen(raw_url, keep_path=True)
        if not prelim.valid:
            continue
        if any(
            prelim.host == a or prelim.host.endswith(f".{a}")
            for a in keywords.allowlist
        ):
            continue
        keep_p = should_preserve_path(prelim.host, shared, hijack_tlds)
        canon = canonicalize_imphnen(raw_url, keep_path=keep_p)
        if canon.valid and canon.canonical_key not in seen:
            seen.add(canon.canonical_key)
            results.append((canon.canonical_key, canon.submit_url, canon.host))
        if len(results) >= limit:
            break
    return results


class UrlscanDiscovery:
    """Politely queries urlscan.io public search API for recently scanned illegal sites."""

    def __init__(
        self,
        keywords: KeywordConfig,
        on_candidate: Callable[[str, str, str, str, int], Awaitable[bool]],
        cycle_pause_seconds: float = 1200.0,
    ) -> None:
        self.keywords = keywords
        self.on_candidate = on_candidate
        self.cycle_pause_seconds = cycle_pause_seconds
        self._stop_event = asyncio.Event()

    def stop(self) -> None:
        self._stop_event.set()

    async def run(self) -> None:
        await asyncio.sleep(15)
        while not self._stop_event.is_set():
            async with httpx.AsyncClient(
                timeout=20.0,
                headers={"User-Agent": "WebSweep-AntiJudol-OSINT/0.1"},
            ) as client:
                for q in URLSCAN_QUERIES:
                    if self._stop_event.is_set():
                        return
                    try:
                        resp = await client.get(
                            f"{URLSCAN_SEARCH_API}?q={quote_plus(q)}&size=40"
                        )
                        if resp.status_code == 200:
                            parsed = parse_urlscan_results(resp.json(), self.keywords)
                            inserted = 0
                            for ckey, surl, host in parsed:
                                if await self.on_candidate(
                                    ckey, surl, host, "urlscan", 0
                                ):
                                    inserted += 1
                            if inserted:
                                logger.info(
                                    "urlscan[%s] queued %d new candidates", q, inserted
                                )
                    except Exception as exc:
                        logger.debug("urlscan[%s] skipped: %s", q, exc)

                    # Polite pacing (15s between public searches)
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
