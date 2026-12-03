"""Politeness rate limiter and compliance / block-page / CAPTCHA detectors."""

from __future__ import annotations

import asyncio
import time

from websweep.config import KeywordConfig


class HostRateLimiter:
    """Enforce a polite per-host minimum interval between requests."""

    def __init__(self, min_interval_seconds: float = 1.0) -> None:
        self.min_interval = max(0.2, min_interval_seconds)
        self._last_seen: dict[str, float] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def wait(self, host: str) -> None:
        lock = self._locks.setdefault(host, asyncio.Lock())
        async with lock:
            now = time.monotonic()
            prev = self._last_seen.get(host)
            if prev is not None:
                elapsed = now - prev
                if elapsed < self.min_interval:
                    await asyncio.sleep(self.min_interval - elapsed)
            self._last_seen[host] = time.monotonic()
            # Keep memory bounded on long 24h runs
            if len(self._last_seen) > 20_000:
                cutoff = time.monotonic() - 600
                stale = [k for k, ts in self._last_seen.items() if ts < cutoff]
                for k in stale:
                    self._last_seen.pop(k, None)
                    self._locks.pop(k, None)


def detect_block_page(final_url: str, title: str, text: str, kw: KeywordConfig) -> bool:
    haystack = f"{final_url}\n{title}\n{text[:3000]}".lower()
    return any(sig in haystack for sig in kw.get("block_page_signatures"))


def detect_parked_page(title: str, text: str, kw: KeywordConfig) -> bool:
    haystack = f"{title}\n{text[:2500]}".lower()
    if len(text.strip()) < 30 and not title.strip():
        return True
    return any(sig in haystack for sig in kw.get("parked_page_signatures"))


def detect_captcha_or_waf(status_code: int, title: str, html_snippet: str, kw: KeywordConfig) -> bool:
    """Detect CAPTCHA / Cloudflare Turnstile / WAF challenge pages.

    Per hackathon rules and compliance guardrails, WebSweep NEVER attempts to
    bypass CAPTCHAs or anti-bot gates; gated URLs are marked GATED_MANUAL_CHECK.
    """
    haystack = f"{title}\n{html_snippet[:4000]}".lower()
    if any(sig in haystack for sig in kw.get("captcha_waf_signatures")):
        return True
    if status_code in (403, 429, 503) and (
        "cloudflare" in haystack or "captcha" in haystack or "attention required" in haystack
    ):
        return True
    return False
