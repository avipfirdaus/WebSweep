"""Tier 2 sandboxed Playwright renderer (auto-tuned for e2-micro & e2-medium)."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from typing import Optional
from urllib.parse import urlsplit

from websweep.config import KeywordConfig, Settings
from websweep.crawler.fast_fetch import USER_AGENT, parse_html_evidence
from websweep.crawler.policy import HostRateLimiter
from websweep.models import CrawlResult

logger = logging.getLogger(__name__)


class BrowserRenderer:
    """Optional Playwright Chromium renderer for JS-heavy/SPA pages.

    On low-RAM VMs (lite profile / e2-micro), blocks images, fonts, and media
    and limits concurrency to 1 tab so memory stays safe. Never bypasses CAPTCHAs.
    """

    def __init__(
        self,
        settings: Settings,
        keywords: KeywordConfig,
        rate_limiter: HostRateLimiter,
    ) -> None:
        self.settings = settings
        self.keywords = keywords
        self.rate_limiter = rate_limiter
        self._sem = asyncio.Semaphore(max(1, settings.effective_playwright_concurrency))
        self._playwright = None
        self._browser = None
        self._available = False

    async def start(self) -> bool:
        if self.settings.effective_playwright_concurrency <= 0:
            return False
        try:
            from playwright.async_api import async_playwright

            self._playwright = await async_playwright().start()
            self._browser = await self._playwright.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-gpu",
                    "--disable-extensions",
                    "--disable-background-networking",
                ],
            )
            self._available = True
            logger.info(
                "Playwright browser started (profile=%s, concurrency=%d)",
                self.settings.resolved_profile,
                self.settings.effective_playwright_concurrency,
            )
            return True
        except Exception as exc:
            logger.warning("Playwright unavailable, continuing with Tier 1 only: %s", exc)
            self._available = False
            return False

    async def close(self) -> None:
        if self._browser is not None:
            await self._browser.close()
            self._browser = None
        if self._playwright is not None:
            await self._playwright.stop()
            self._playwright = None
        self._available = False

    @property
    def is_available(self) -> bool:
        return self._available and self._browser is not None

    async def render(self, url: str) -> Optional[CrawlResult]:
        if not self.is_available:
            return None

        host = (urlsplit(url).hostname or "").lower()
        await self.rate_limiter.wait(host)

        async with self._sem:
            context = await self._browser.new_context(
                user_agent=USER_AGENT,
                ignore_https_errors=True,
                java_script_enabled=True,
                viewport={"width": 412, "height": 915},
                accept_downloads=False,
            )
            try:
                page = await context.new_page()

                # Block heavy assets to keep RAM & bandwidth ultra-low (critical on e2-micro)
                if not self.settings.save_screenshots:
                    await page.route(
                        "**/*",
                        lambda route: route.abort()
                        if route.request.resource_type in ("image", "media", "font", "stylesheet")
                        else route.continue_(),
                    )

                response = await page.goto(
                    url, wait_until="domcontentloaded", timeout=15_000
                )
                await page.wait_for_timeout(1500)

                final_url = page.url
                status_code = response.status if response else 200
                html = (await page.content())[:300_000]

                screenshot_path: Optional[str] = None
                if self.settings.save_screenshots:
                    digest = hashlib.sha256(final_url.encode()).hexdigest()[:16]
                    target = self.settings.data_dir / "screenshots" / f"{digest}.jpg"
                    await page.screenshot(path=str(target), type="jpeg", quality=60)
                    screenshot_path = str(target)

                return parse_html_evidence(
                    url=url,
                    final_url=final_url,
                    status_code=status_code,
                    redirect_chain=[url, final_url] if final_url != url else [],
                    html=html,
                    keywords=self.keywords,
                    used_browser=True,
                    screenshot_path=screenshot_path,
                )
            except Exception as exc:
                logger.debug("Playwright render failed for %s: %s", url, exc)
                return None
            finally:
                await context.close()
