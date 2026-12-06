"""Autonomous orchestrator tying Discovery -> Frontier -> Crawler -> AI -> Pivot Loop."""

from __future__ import annotations

import asyncio
import logging
import signal
from typing import Optional

from websweep.ai.deepseek import DeepSeekVerifier
from websweep.ai.heuristics import evaluate_heuristics
from websweep.ai.redactor import redact_list, redact_sensitive_text
from websweep.canonicalizer import canonicalize_imphnen, should_preserve_path
from websweep.config import KeywordConfig, Settings, load_settings
from websweep.crawler.browser import BrowserRenderer
from websweep.crawler.fast_fetch import FastFetcher
from websweep.crawler.policy import HostRateLimiter
from websweep.csirt_intel import enrich_and_store_domain_iocs
from websweep.csirt_store import CSIRTStorage
from websweep.discovery.certstream import CertStreamDiscovery
from websweep.discovery.commoncrawl import CommonCrawlDiscovery
from websweep.discovery.crtsh_poller import CrtShPoller
from websweep.discovery.pivot import extract_pivot_urls, query_crtsh_subdomains
from websweep.discovery.urlscan import UrlscanDiscovery
from websweep.models import (
    CandidateRecord,
    CandidateStatus,
    Category,
    SubmitMode,
)
from websweep.storage import Storage

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("websweep.orchestrator")


class WebSweepOrchestrator:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.keywords = KeywordConfig(settings.config_dir)
        self.storage = Storage(settings.db_path)
        self.csirt_store = CSIRTStorage(settings.db_path)
        self.rate_limiter = HostRateLimiter(settings.host_rate_limit_seconds)
        self.fetcher = FastFetcher(settings, self.keywords, self.rate_limiter)
        self.browser = BrowserRenderer(settings, self.keywords, self.rate_limiter)
        self.verifier = DeepSeekVerifier(settings)
        self._discoverers: list = []
        self._stop_event = asyncio.Event()

    async def start(self) -> None:
        await self.storage.connect()
        await self.csirt_store.connect()
        recovered = await self.storage.reset_stuck_crawling()
        if recovered:
            logger.info("Recovered %d interrupted CRAWLING records back to PENDING.", recovered)

        await self.browser.start()
        logger.info(
            "WebSweep started | profile=%s | crawl_workers=%d | playwright=%s | llm=%s",
            self.settings.resolved_profile,
            self.settings.effective_crawl_concurrency,
            self.browser.is_available,
            self.settings.llm_model if self.verifier.is_llm_enabled else "HEURISTIC_FALLBACK",
        )

    async def stop(self) -> None:
        self._stop_event.set()
        for disc in self._discoverers:
            disc.stop()
        await self.browser.close()
        await self.fetcher.close()
        await self.csirt_store.close()
        await self.storage.close()
        logger.info("WebSweep stopped cleanly.")

    async def enqueue_candidate(
        self,
        canonical_key: str,
        submit_url: str,
        host: str,
        source: str,
        depth: int,
    ) -> bool:
        if depth > self.settings.max_pivot_depth:
            return False
        return await self.storage.add_candidate(
            canonical_key=canonical_key,
            submit_url=submit_url,
            host=host,
            source=source,
            depth=depth,
        )

    async def process_candidate(self, record: CandidateRecord) -> None:
        assert record.id is not None

        crawl = await self.fetcher.fetch(record.submit_url)

        if crawl.error:
            await self.storage.update_evaluation(
                record.id,
                status=CandidateStatus.DEAD,
                category=Category.PARKED_OR_DEAD,
                confidence=0,
                heuristic_score=0,
                short_note_140="",
                title="",
                evidence=[crawl.error[:120]],
            )
            return

        if crawl.is_captcha_gated:
            await self.storage.update_evaluation(
                record.id,
                status=CandidateStatus.GATED_MANUAL_CHECK,
                category=Category.UNKNOWN,
                confidence=0,
                heuristic_score=0,
                short_note_140="Terhalang CAPTCHA/WAF; perlu cek manual.",
                title=redact_sensitive_text(crawl.title),
                evidence=["captcha_or_waf_detected"],
            )
            return

        heur = evaluate_heuristics(crawl, self.keywords)

        # Escalate to Tier 2 Playwright only when needed (SPA/JS shell)
        if heur.needs_browser and self.browser.is_available:
            rendered = await self.browser.render(crawl.final_url)
            if rendered is not None:
                crawl = rendered
                if crawl.is_captcha_gated:
                    await self.storage.update_evaluation(
                        record.id,
                        status=CandidateStatus.GATED_MANUAL_CHECK,
                        category=Category.UNKNOWN,
                        confidence=0,
                        heuristic_score=heur.score,
                        short_note_140="Terhalang CAPTCHA/WAF; perlu cek manual.",
                        title=redact_sensitive_text(crawl.title),
                        evidence=["captcha_or_waf_detected"],
                    )
                    return
                heur = evaluate_heuristics(crawl, self.keywords)

        if heur.suspected_category == Category.BLOCKED_ALREADY:
            await self.storage.update_evaluation(
                record.id,
                status=CandidateStatus.BLOCKED_ALREADY,
                category=Category.BLOCKED_ALREADY,
                confidence=100,
                heuristic_score=0,
                short_note_140="",
                title=redact_sensitive_text(crawl.title),
                evidence=heur.matched_signals,
            )
            return

        if heur.suspected_category == Category.PARKED_OR_DEAD:
            await self.storage.update_evaluation(
                record.id,
                status=CandidateStatus.DEAD,
                category=Category.PARKED_OR_DEAD,
                confidence=0,
                heuristic_score=0,
                short_note_140="",
                title=redact_sensitive_text(crawl.title),
                evidence=heur.matched_signals,
            )
            return

        if not heur.should_call_llm:
            await self.storage.update_evaluation(
                record.id,
                status=CandidateStatus.REJECTED,
                category=Category.BENIGN,
                confidence=10,
                heuristic_score=heur.score,
                short_note_140="",
                title=redact_sensitive_text(crawl.title),
                evidence=heur.matched_signals,
            )
            return

        # Stage 2: DeepSeek Uncensored Verification
        ai_res = await self.verifier.verify(crawl, heur)

        if ai_res.category == Category.BLOCKED_ALREADY:
            final_status = CandidateStatus.BLOCKED_ALREADY
        elif not ai_res.is_illegal or ai_res.confidence < 60:
            final_status = CandidateStatus.REJECTED
        elif ai_res.confidence >= 88:
            final_status = (
                CandidateStatus.READY_SINGLE_NOTE
                if ai_res.submit_mode_recommended == SubmitMode.SINGLE_WITH_NOTE
                or ai_res.category == Category.HIJACKED_SEO_SPAM
                else CandidateStatus.READY_BULK_20
            )
        else:
            final_status = CandidateStatus.NEEDS_HUMAN_REVIEW

        await self.storage.update_evaluation(
            record.id,
            status=final_status,
            category=ai_res.category,
            confidence=ai_res.confidence,
            heuristic_score=heur.score,
            short_note_140=ai_res.short_note_140,
            title=redact_sensitive_text(crawl.title),
            evidence=redact_list(ai_res.evidence_snippets or heur.matched_signals),
        )

        # Closed-loop autonomous expansion on confirmed illegal sites
        if ai_res.is_illegal and ai_res.confidence >= 75:
            # 0. Auto-record IOCs (Domain, IP, ASN, Trackers) for Campus CSIRT blocklists
            try:
                await enrich_and_store_domain_iocs(
                    record.host,
                    self.csirt_store,
                    self.keywords,
                    category=ai_res.category.value,
                    confidence=ai_res.confidence,
                )
            except Exception as exc:
                logger.debug("CSIRT IOC enrichment skipped for %s: %s", record.host, exc)

            # 1. Enqueue final redirect destination if different from initial URL
            if crawl.final_url and crawl.final_url != record.submit_url:
                keep_p = should_preserve_path(
                    record.host,
                    self.keywords.get("shared_hosting_domains"),
                    self.keywords.get("hijack_target_tlds"),
                    is_hijacked=ai_res.category == Category.HIJACKED_SEO_SPAM,
                )
                canon_final = canonicalize_imphnen(crawl.final_url, keep_path=keep_p)
                if canon_final.valid and canon_final.canonical_key != record.canonical_key:
                    await self.enqueue_candidate(
                        canon_final.canonical_key,
                        canon_final.submit_url,
                        canon_final.host,
                        "redirect_dest",
                        record.depth + 1,
                    )

            # 2. Enqueue passive pivots (AMP, outbound mirrors, AI alt domains, link hubs)
            if record.depth < self.settings.max_pivot_depth:
                pivots = extract_pivot_urls(
                    crawl, ai_res.discovered_alt_domains, self.keywords
                )
                for ckey, surl, phost, psrc in pivots:
                    await self.enqueue_candidate(ckey, surl, phost, psrc, record.depth + 1)

                # 3. Passive crt.sh sibling subdomain discovery
                if self.settings.enable_crt_sh_pivot and record.depth == 0:
                    subs = await query_crtsh_subdomains(record.host, self.keywords)
                    for ckey, surl, phost, psrc in subs:
                        await self.enqueue_candidate(
                            ckey, surl, phost, psrc, record.depth + 1
                        )

            # 4. Autonomous keyword learning
            if ai_res.new_keywords_or_brands:
                added = self.keywords.add_dynamic_keywords(ai_res.new_keywords_or_brands)
                if added:
                    logger.info("Learned %d new autonomous keywords/brands.", added)

    async def worker_loop(self) -> None:
        sem = asyncio.Semaphore(self.settings.effective_crawl_concurrency)

        async def _run_one(rec: CandidateRecord) -> None:
            async with sem:
                try:
                    await self.process_candidate(rec)
                except Exception as exc:
                    logger.exception("Error processing %s: %s", rec.canonical_key, exc)

        while not self._stop_event.is_set():
            batch = await self.storage.pop_pending_batch(
                limit=self.settings.effective_crawl_concurrency
            )
            if not batch:
                await asyncio.sleep(1.5)
                continue
            await asyncio.gather(*(_run_one(rec) for rec in batch))

    async def run_forever(self) -> None:
        await self.start()
        tasks: list[asyncio.Task] = [asyncio.create_task(self.worker_loop())]

        if self.settings.enable_certstream:
            disc = CertStreamDiscovery(self.keywords, self.enqueue_candidate)
            self._discoverers.append(disc)
            tasks.append(asyncio.create_task(disc.run()))

        if self.settings.enable_crtsh_poller:
            disc = CrtShPoller(self.keywords, self.enqueue_candidate)
            self._discoverers.append(disc)
            tasks.append(asyncio.create_task(disc.run()))

        if self.settings.enable_commoncrawl:
            disc = CommonCrawlDiscovery(self.keywords, self.enqueue_candidate)
            self._discoverers.append(disc)
            tasks.append(asyncio.create_task(disc.run()))

        if self.settings.enable_urlscan:
            disc = UrlscanDiscovery(self.keywords, self.enqueue_candidate)
            self._discoverers.append(disc)
            tasks.append(asyncio.create_task(disc.run()))

        try:
            await asyncio.gather(*tasks)
        except asyncio.CancelledError:
            pass
        finally:
            for t in tasks:
                t.cancel()
            await self.stop()


def cli() -> None:
    settings = load_settings()
    orch = WebSweepOrchestrator(settings)
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, lambda: orch._stop_event.set())
        except NotImplementedError:
            pass

    try:
        loop.run_until_complete(orch.run_forever())
    finally:
        loop.close()


if __name__ == "__main__":
    cli()
