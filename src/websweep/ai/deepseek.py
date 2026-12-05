"""Stage 2 AI verifier using Netra Runtime / DeepSeek Uncensored (OpenAI-compatible API)."""

from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Optional

from openai import AsyncOpenAI

from websweep.ai.redactor import redact_list, redact_sensitive_text
from websweep.config import Settings
from websweep.models import (
    AIVerificationResult,
    Category,
    CrawlResult,
    HeuristicResult,
    SubmitMode,
)

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """Kamu adalah analis keamanan siber untuk Hackathon Berantas Web Ilegal di Indonesia (IMPHNEN Anti-Judol).
Tugasmu: memverifikasi secara objektif apakah sebuah halaman web AKTIF berisi aktivitas ilegal di Indonesia:
- JUDOL: perjudian daring (slot gacor, togel, taruhan bola/parlay, casino online, sabung ayam online, agen/bandar).
- PINJOL_ILEGAL: pinjaman online ilegal tanpa izin OJK / joki galbay.
- PHISHING_SCAM: penipuan digital, phishing bank/e-wallet (BRI/BCA/BNI/Mandiri/DANA/OVO), bansos palsu, undian palsu.
- HIJACKED_SEO_SPAM: situs instansi/sekolah/kampus/UMKM sah (.go.id/.ac.id/.sch.id/.co.id) yang disusupi halaman judol/slot pada path tertentu.
- BLOCKED_ALREADY: halaman blokir ISP / TrustPositif / Internet Positif / Komdigi.
- BENIGN: situs normal/berita/edukasi/tidak ilegal (mis. artikel berita tentang judol BUKAN situs judol!).

ATURAN PENTING:
1. Jawab HANYA dengan JSON valid sesuai skema berikut (tanpa markdown code fence jika tidak perlu):
{
  "is_illegal": true/false,
  "category": "JUDOL | PINJOL_ILEGAL | PHISHING_SCAM | HIJACKED_SEO_SPAM | BENIGN | BLOCKED_ALREADY",
  "confidence": 0-100,
  "submit_mode_recommended": "BULK_20 | SINGLE_WITH_NOTE",
  "short_note_140": "Catatan singkat Bahasa Indonesia MAKSIMAL 140 karakter untuk panitia (wajib ringkas & jelas)",
  "evidence_snippets": ["kutipan bukti konkret dari halaman"],
  "discovered_alt_domains": ["https://domain-mirror-atau-link-alternatif-jika-ada"],
  "new_keywords_or_brands": ["nama-brand-slot-atau-slang-baru-jika-ada"],
  "reasoning": "Alasan singkat 1 kalimat"
}
2. Gunakan SINGLE_WITH_NOTE hanya untuk HIJACKED_SEO_SPAM atau kasus yang butuh penjelasan singkat ke panitia; selebihnya gunakan BULK_20.
3. Jangan tandai artikel berita/blog edukasi anti-judol sebagai ilegal!
"""

_JSON_BLOCK_RE = re.compile(r"\{.*\}", re.DOTALL)


import time


class DeepSeekVerifier:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._sem = asyncio.Semaphore(max(1, settings.llm_max_concurrency))
        self._rate_lock = asyncio.Lock()
        self._last_call_ts: float = 0.0
        self._client: Optional[AsyncOpenAI] = None
        if settings.llm_api_key.strip():
            self._client = AsyncOpenAI(
                base_url=settings.llm_base_url,
                api_key=settings.llm_api_key,
                timeout=settings.llm_timeout_seconds,
            )

    @property
    def is_llm_enabled(self) -> bool:
        return self._client is not None

    async def _respect_rpm(self) -> None:
        async with self._rate_lock:
            now = time.monotonic()
            wait_s = self.settings.llm_min_interval_seconds - (now - self._last_call_ts)
            if wait_s > 0:
                await asyncio.sleep(wait_s)
            self._last_call_ts = time.monotonic()

    async def verify(
        self, crawl: CrawlResult, heur: HeuristicResult
    ) -> AIVerificationResult:
        """Verify candidate using DeepSeek Uncensored, or heuristic fallback if no API key."""
        if not self._client:
            return self._heuristic_fallback(crawl, heur)

        user_payload = {
            "url": crawl.url,
            "final_url": crawl.final_url,
            "redirect_chain": crawl.redirect_chain[:5],
            "title": redact_sensitive_text(crawl.title),
            "meta_description": redact_sensitive_text(crawl.meta_description),
            "cta_labels": redact_list(crawl.cta_labels[:20]),
            "visible_text_excerpt": redact_sensitive_text(crawl.visible_text[:2600]),
            "outbound_links_sample": crawl.outbound_links[:20],
            "amp_links": crawl.amp_links[:5],
            "heuristic_signals": heur.matched_signals,
            "is_hijacked_candidate": heur.is_hijacked_candidate,
        }

        async with self._sem:
            await self._respect_rpm()
            try:
                resp = await self._client.chat.completions.create(
                    model=self.settings.llm_model,
                    temperature=0.1,
                    max_tokens=500,
                    messages=[
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {
                            "role": "user",
                            "content": json.dumps(user_payload, ensure_ascii=False),
                        },
                    ],
                )
                content = (resp.choices[0].message.content or "").strip()
                parsed = self._parse_json_response(content)
                parsed.provider = f"deepseek:{self.settings.llm_model}"
                parsed.evidence_snippets = redact_list(parsed.evidence_snippets)
                parsed.short_note_140 = redact_sensitive_text(parsed.short_note_140)
                return parsed
            except Exception as exc:
                logger.warning("DeepSeek API call failed, falling back to heuristics: %s", exc)
                return self._heuristic_fallback(crawl, heur)

    @staticmethod
    def _parse_json_response(raw_text: str) -> AIVerificationResult:
        match = _JSON_BLOCK_RE.search(raw_text)
        json_str = match.group(0) if match else raw_text
        data = json.loads(json_str)
        return AIVerificationResult.model_validate(data)

    @staticmethod
    def _heuristic_fallback(
        crawl: CrawlResult, heur: HeuristicResult
    ) -> AIVerificationResult:
        """Clean deterministic fallback when LLM_API_KEY is not configured yet."""
        is_illegal = heur.score >= 55 and heur.suspected_category in (
            Category.JUDOL,
            Category.PINJOL_ILEGAL,
            Category.PHISHING_SCAM,
            Category.HIJACKED_SEO_SPAM,
        )
        # Keep confidence capped at 84 in heuristic-only mode unless score >= 85
        # so borderline items go to human review until DeepSeek API key is connected.
        confidence = min(92, heur.score) if heur.score >= 85 else min(84, heur.score)
        mode = (
            SubmitMode.SINGLE_WITH_NOTE
            if heur.suspected_category == Category.HIJACKED_SEO_SPAM
            else SubmitMode.BULK_20
        )
        note = ""
        if is_illegal:
            if heur.suspected_category == Category.HIJACKED_SEO_SPAM:
                note = "Halaman SEO poisoning judol aktif ditemukan pada path situs lokal."
            elif heur.suspected_category == Category.JUDOL:
                note = "Situs judi online aktif (slot/togel/taruhan) terdeteksi dari konten halaman."
            elif heur.suspected_category == Category.PHISHING_SCAM:
                note = "Halaman indikasi phishing/penipuan digital aktif."
            elif heur.suspected_category == Category.PINJOL_ILEGAL:
                note = "Situs penawaran pinjaman online ilegal/joki galbay."

        return AIVerificationResult(
            is_illegal=is_illegal,
            category=heur.suspected_category if is_illegal else Category.BENIGN,
            confidence=confidence,
            submit_mode_recommended=mode,
            short_note_140=note,
            evidence_snippets=heur.matched_signals[:6],
            discovered_alt_domains=crawl.amp_links[:5],
            new_keywords_or_brands=[],
            reasoning="Evaluasi heuristik lokal (API DeepSeek belum dikonfigurasi).",
            provider="heuristic_fallback",
        )
