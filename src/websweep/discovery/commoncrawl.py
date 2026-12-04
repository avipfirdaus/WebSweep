"""CommonCrawl CDX passive harvester for SEO-poisoned local domains & link-in-bio hubs."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Awaitable, Callable
from urllib.parse import quote_plus

import httpx

from websweep.canonicalizer import canonicalize_imphnen, should_preserve_path
from websweep.config import KeywordConfig

logger = logging.getLogger(__name__)

COLLINFO_URL = "https://index.commoncrawl.org/collinfo.json"

# Target patterns specifically crafted for IMPHNEN rules (paths & subdomains are separate entries!)
CDX_QUERIES = [
    # Hijacked Indonesian institutional & local domains (SEO poisoning paths)
    ("*.go.id/*", "slot|gacor|maxwin|togel|toto|zeus|rtp|mahjong"),
    ("*.ac.id/*", "slot|gacor|maxwin|togel|toto|zeus|rtp|mahjong"),
    ("*.sch.id/*", "slot|gacor|maxwin|togel|toto|zeus|rtp|mahjong"),
    ("*.desa.id/*", "slot|gacor|maxwin|togel|toto|zeus|rtp|mahjong"),
    ("*.or.id/*", "slot|gacor|maxwin|togel|toto|zeus|rtp|mahjong"),
    ("*.co.id/*", "slot-gacor|maxwin|togel|rtp-live|zeus88"),
    # Link-in-bio & shared hosting platforms commonly used as judol redirectors
    ("heylink.me/*", "slot|gacor|togel|toto|maxwin|zeus|bet88|win88"),
    ("linktr.ee/*", "slot|gacor|togel|toto|maxwin|zeus|bet88|win88"),
    ("*.pages.dev/*", "slot|gacor|togel|toto|maxwin|zeus|rtp"),
    ("*.blogspot.com/*", "slot-gacor|maxwin|togel-online|rtp-slot"),
]


def parse_cdx_ndjson(
    body: str,
    keywords: KeywordConfig,
    limit: int = 80,
) -> list[tuple[str, str, str]]:
    """Parse CommonCrawl CDX NDJSON lines into IMPHNEN-validated tuples."""
    shared = keywords.get("shared_hosting_domains")
    hijack_tlds = keywords.get("hijack_target_tlds")
    results: list[tuple[str, str, str]] = []
    seen: set[str] = set()

    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        raw_url = str(obj.get("url", "")).strip()
        status = str(obj.get("status", "200"))
        if not raw_url or status not in ("200", "301", "302"):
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


class CommonCrawlDiscovery:
    """Passively harvests SEO-poisoned local paths & link hubs from CommonCrawl CDX index."""

    def __init__(
        self,
        keywords: KeywordConfig,
        on_candidate: Callable[[str, str, str, str, int], Awaitable[bool]],
        cycle_pause_seconds: float = 3600.0,
    ) -> None:
        self.keywords = keywords
        self.on_candidate = on_candidate
        self.cycle_pause_seconds = cycle_pause_seconds
        self._stop_event = asyncio.Event()

    def stop(self) -> None:
        self._stop_event.set()

    async def _get_latest_cdx_api(self, client: httpx.AsyncClient) -> str | None:
        try:
            resp = await client.get(COLLINFO_URL)
            if resp.status_code != 200:
                return None
            colls = resp.json()
            if colls and isinstance(colls, list):
                return str(colls[0].get("cdx-api", ""))
        except Exception as exc:
            logger.debug("CommonCrawl collinfo lookup failed: %s", exc)
        return None

    async def run(self) -> None:
        await asyncio.sleep(10)
        while not self._stop_event.is_set():
            async with httpx.AsyncClient(timeout=25.0) as client:
                cdx_api = await self._get_latest_cdx_api(client)
                if cdx_api:
                    logger.info("CommonCrawl harvester using index: %s", cdx_api)
                    for url_pat, regex_pat in CDX_QUERIES:
                        if self._stop_event.is_set():
                            return
                        query_url = (
                            f"{cdx_api}?url={quote_plus(url_pat)}"
                            f"&filter=url:.*({quote_plus(regex_pat)}).*"
                            f"&filter=status:200&output=json&limit=60"
                        )
                        try:
                            resp = await client.get(query_url)
                            if resp.status_code == 200:
                                parsed = parse_cdx_ndjson(resp.text, self.keywords)
                                inserted = 0
                                for ckey, surl, host in parsed:
                                    if await self.on_candidate(
                                        ckey, surl, host, "commoncrawl", 0
                                    ):
                                        inserted += 1
                                if inserted:
                                    logger.info(
                                        "CommonCrawl[%s] queued %d new candidates",
                                        url_pat,
                                        inserted,
                                    )
                        except Exception as exc:
                            logger.debug("CommonCrawl[%s] skipped: %s", url_pat, exc)

                        try:
                            await asyncio.wait_for(self._stop_event.wait(), timeout=12.0)
                            return
                        except asyncio.TimeoutError:
                            pass

            try:
                await asyncio.wait_for(
                    self._stop_event.wait(), timeout=self.cycle_pause_seconds
                )
            except asyncio.TimeoutError:
                pass
