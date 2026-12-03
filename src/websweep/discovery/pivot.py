"""Passive graph pivoting: outbound mirrors, AMP pages, link hubs, and crt.sh subdomains."""

from __future__ import annotations

import logging
from urllib.parse import urlsplit

import httpx
import tldextract

from websweep.canonicalizer import canonicalize_imphnen, should_preserve_path
from websweep.config import KeywordConfig
from websweep.models import CrawlResult

logger = logging.getLogger(__name__)

_LINK_HUB_HOSTS = {"heylink.me", "linktr.ee", "s.id", "bio.link", "beacons.ai", "t.me"}


def extract_pivot_urls(
    crawl: CrawlResult,
    ai_discovered_urls: list[str],
    keywords: KeywordConfig,
) -> list[tuple[str, str, str, str]]:
    """Extract passive pivot candidates (canonical_key, submit_url, host, source).

    Sources:
    - AMP mirror links (<link rel="amphtml">)
    - AI-extracted alternative/mirror links
    - Outbound links to external suspicious domains or link-in-bio hubs
    """
    source_host = (urlsplit(crawl.final_url).hostname or "").lower()
    raw_targets: list[tuple[str, str]] = []

    for u in crawl.amp_links:
        raw_targets.append((u, "pivot_amp"))
    for u in ai_discovered_urls:
        raw_targets.append((u, "pivot_ai_alt"))

    patterns = keywords.get("certstream_domain_patterns")
    for u in crawl.outbound_links:
        h = (urlsplit(u).hostname or "").lower()
        if not h or h == source_host:
            continue
        if h in _LINK_HUB_HOSTS or any(h.endswith(f".{hub}") for hub in _LINK_HUB_HOSTS):
            raw_targets.append((u, "pivot_link_hub"))
        elif any(pat in h for pat in patterns):
            raw_targets.append((u, "pivot_outbound"))

    shared_hosts = keywords.get("shared_hosting_domains")
    hijack_tlds = keywords.get("hijack_target_tlds")

    results: list[tuple[str, str, str, str]] = []
    seen_keys: set[str] = set()

    for raw_url, src in raw_targets:
        h = (urlsplit(raw_url).hostname or "").lower()
        if any(h == a or h.endswith(f".{a}") for a in keywords.allowlist):
            continue
        keep_path = should_preserve_path(h, shared_hosts, hijack_tlds, is_hijacked=False)
        canon = canonicalize_imphnen(raw_url, keep_path=keep_path)
        if canon.valid and canon.canonical_key not in seen_keys:
            seen_keys.add(canon.canonical_key)
            results.append((canon.canonical_key, canon.submit_url, canon.host, src))

    return results[:25]


async def query_crtsh_subdomains(
    host: str,
    keywords: KeywordConfig,
    timeout: float = 10.0,
) -> list[tuple[str, str, str, str]]:
    """Passive OSINT lookup via crt.sh to discover sibling subdomains of a confirmed illegal domain.

    Per IMPHNEN rules, distinct non-www subdomains are counted as separate entries.
    """
    ext = tldextract.extract(host)
    if not ext.domain or not ext.suffix:
        return []
    reg_domain = f"{ext.domain}.{ext.suffix}".lower()

    # Never pivot subdomains of shared hosting or official hijack targets (.go.id/.ac.id)
    if reg_domain in keywords.get("shared_hosting_domains"):
        return []
    if any(reg_domain.endswith(tld) for tld in keywords.get("hijack_target_tlds")):
        return []

    url = f"https://crt.sh/?q=%25.{reg_domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.get(url)
            if resp.status_code != 200:
                return []
            entries = resp.json()
    except Exception as exc:
        logger.debug("crt.sh lookup skipped for %s: %s", reg_domain, exc)
        return []

    found: list[tuple[str, str, str, str]] = []
    seen: set[str] = {host.lower()}
    for entry in entries[:80]:
        name_val = str(entry.get("name_value", ""))
        for line in name_val.splitlines():
            sub = line.strip().lower().lstrip("*.")
            if not sub or sub in seen:
                continue
            canon = canonicalize_imphnen(sub, keep_path=False)
            if canon.valid and canon.canonical_key not in seen:
                seen.add(canon.canonical_key)
                found.append(
                    (canon.canonical_key, canon.submit_url, canon.host, "pivot_crtsh")
                )
            if len(found) >= 15:
                return found
    return found
