"""Unit tests for IMPHNEN canonicalization, storage batch locks, heuristics, and PII redactor."""

from __future__ import annotations

from pathlib import Path

import pytest

from websweep.ai.deepseek import DeepSeekVerifier
from websweep.ai.heuristics import evaluate_heuristics
from websweep.ai.redactor import redact_sensitive_text
from websweep.canonicalizer import canonicalize_imphnen
from websweep.config import KeywordConfig, Settings
from websweep.crawler.fast_fetch import parse_html_evidence
from websweep.models import AIVerificationResult, CandidateStatus, Category
from websweep.storage import Storage

CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"


class TestImphnenCanonicalizer:
    def test_official_examples(self):
        # Official examples from imphnen.dev/hackaton-anti-judol/info#duplikat
        assert canonicalize_imphnen("https://www.TokoBudi.id/").canonical_key == "tokobudi.id"
        assert canonicalize_imphnen("tokobudi.id").canonical_key == "tokobudi.id"
        assert (
            canonicalize_imphnen("http://TOKOBUDI.id/?utm=ig#promo").canonical_key
            == "tokobudi.id"
        )
        assert canonicalize_imphnen("tokobudi.id/produk").canonical_key == "tokobudi.id/produk"
        assert canonicalize_imphnen("blog.tokobudi.id").canonical_key == "blog.tokobudi.id"

    def test_case_sensitive_path_and_subdomain_separation(self):
        lower = canonicalize_imphnen("https://Example.ID/Produk/")
        upper = canonicalize_imphnen("https://example.id/produk")
        assert lower.valid and upper.valid
        assert lower.canonical_key == "example.id/Produk"
        assert upper.canonical_key == "example.id/produk"
        assert lower.canonical_key != upper.canonical_key

        sub = canonicalize_imphnen("https://amp.slot88.com")
        root = canonicalize_imphnen("https://www.slot88.com")
        assert sub.canonical_key == "amp.slot88.com"
        assert root.canonical_key == "slot88.com"
        assert sub.canonical_key != root.canonical_key

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://192.168.1.1/slot",
            "https://8.8.8.8",
            "http://localhost/judol",
            "https://user:pass@slot88.com",
            "https://slot88.com:8080/login",
            "ftp://slot88.com/file",
            "https://slot88.com/" + "a" * 300,
            "",
        ],
    )
    def test_rejects_invalid_entries(self, bad_url: str):
        res = canonicalize_imphnen(bad_url)
        assert not res.valid


class TestStorageAndBatchLock:
    async def test_dedup_and_4_member_batch_lock(self, tmp_path: Path):
        store = Storage(tmp_path / "test.db")
        await store.connect()
        try:
            # Duplicate canonical keys must be ignored
            assert await store.add_candidate("slot88.com", "https://slot88.com", "slot88.com")
            assert not await store.add_candidate("slot88.com", "https://slot88.com", "slot88.com")

            # Seed 25 READY_BULK_20 entries
            for i in range(1, 26):
                ckey = f"gacor{i}.com"
                await store.add_candidate(ckey, f"https://{ckey}", ckey)

            batch_pending = await store.pop_pending_batch(limit=30)
            for rec in batch_pending:
                await store.update_evaluation(
                    rec.id,
                    status=CandidateStatus.READY_BULK_20,
                    category=Category.JUDOL,
                    confidence=95,
                    heuristic_score=90,
                    short_note_140="Situs judol aktif.",
                    title="Slot Gacor",
                    evidence=["slot gacor"],
                )

            # Member 1 claims 20, Member 2 claims remaining 6 -> zero overlap!
            m1 = await store.claim_bulk_batch("anggota-1", batch_size=20)
            m2 = await store.claim_bulk_batch("anggota-2", batch_size=20)
            assert len(m1) == 20
            assert len(m2) == 6
            assert {r.canonical_key for r in m1}.isdisjoint({r.canonical_key for r in m2})
        finally:
            await store.close()


class TestHeuristicsAndRedactor:
    def test_judol_and_block_page_detection(self):
        kw = KeywordConfig(CONFIG_DIR)
        judol_html = """
        <html><head><title>ZEUS88 - Situs Slot Gacor Maxwin RTP Live</title></head>
        <body><h1>Daftar Slot Gacor Pragmatic Play</h1>
        <p>Minimal deposit 10rb via deposit qris dan deposit dana. Bonus new member 100%!</p>
        <a href="https://amp.zeus88.com">Link Alternatif</a></body></html>
        """
        crawl = parse_html_evidence(
            url="https://zeus88.com",
            final_url="https://zeus88.com",
            status_code=200,
            redirect_chain=[],
            html=judol_html,
            keywords=kw,
        )
        heur = evaluate_heuristics(crawl, kw)
        assert heur.suspected_category == Category.JUDOL
        assert heur.score >= 60
        assert heur.should_call_llm

        blocked_html = "<html><head><title>InternetPositif - Situs Ini Diblokir</title></head><body>Akses diblokir oleh TrustPositif Komdigi</body></html>"
        crawl_blk = parse_html_evidence(
            url="https://diblokir.com",
            final_url="https://lamanlabuh.aduankonten.id/",
            status_code=200,
            redirect_chain=[],
            html=blocked_html,
            keywords=kw,
        )
        assert crawl_blk.is_blocked_page
        assert evaluate_heuristics(crawl_blk, kw).suspected_category == Category.BLOCKED_ALREADY

    def test_short_note_140_and_redactor(self):
        res = AIVerificationResult(short_note_140="x" * 200)
        assert len(res.short_note_140) == 140
        assert res.short_note_140.endswith("...")

        scrubbed = redact_sensitive_text("NIK 3201234567890123 token sk-secretkey1234567890abcd")
        assert "[REDACTED_NIK]" in scrubbed
        assert "[REDACTED_TOKEN]" in scrubbed
        assert "3201234567890123" not in scrubbed

    async def test_heuristic_fallback_when_no_api_key(self):
        kw = KeywordConfig(CONFIG_DIR)
        settings = Settings(llm_api_key="")
        verifier = DeepSeekVerifier(settings)
        assert not verifier.is_llm_enabled
        crawl = parse_html_evidence(
            url="https://sma.sch.id/wp-includes/slot-gacor",
            final_url="https://sma.sch.id/wp-includes/slot-gacor",
            status_code=200,
            redirect_chain=[],
            html="<html><title>Slot Gacor Maxwin</title><body>Deposit QRIS RTP Live Pragmatic Play</body></html>",
            keywords=kw,
        )
        heur = evaluate_heuristics(crawl, kw)
        assert heur.is_hijacked_candidate
        ai_res = await verifier.verify(crawl, heur)
        assert ai_res.is_illegal
        assert ai_res.category == Category.HIJACKED_SEO_SPAM
        assert len(ai_res.short_note_140) <= 140
