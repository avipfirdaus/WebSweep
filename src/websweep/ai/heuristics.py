"""Stage 1 zero-cost local heuristic scorer and pre-filter."""

from __future__ import annotations

from urllib.parse import urlsplit

from websweep.config import KeywordConfig
from websweep.models import Category, CrawlResult, HeuristicResult


def _is_allowlisted(host: str, allowlist: set[str]) -> bool:
    h = host.lower()
    if h.startswith("www."):
        h = h[4:]
    for allowed in allowlist:
        if h == allowed or h.endswith(f".{allowed}"):
            return True
    return False


def _is_hijack_target_domain(host: str, hijack_tlds: list[str]) -> bool:
    h = host.lower()
    return any(h.endswith(tld) for tld in hijack_tlds)


def evaluate_heuristics(crawl: CrawlResult, kw: KeywordConfig) -> HeuristicResult:
    """Fast 0ms pre-filter before invoking Playwright or DeepSeek Uncensored."""
    parts = urlsplit(crawl.final_url)
    host = (parts.hostname or "").lower()
    path = parts.path or ""

    if _is_allowlisted(host, kw.allowlist):
        return HeuristicResult(
            score=0,
            suspected_category=Category.BENIGN,
            is_allowlisted=True,
            should_call_llm=False,
        )

    if crawl.is_blocked_page:
        return HeuristicResult(
            score=0,
            suspected_category=Category.BLOCKED_ALREADY,
            matched_signals=["block_page_signature"],
            should_call_llm=False,
        )

    if crawl.is_parked_page or crawl.status_code >= 400:
        return HeuristicResult(
            score=0,
            suspected_category=Category.PARKED_OR_DEAD,
            matched_signals=[f"status:{crawl.status_code}"],
            should_call_llm=False,
        )

    haystack = " ".join(
        [
            crawl.final_url,
            crawl.title,
            crawl.meta_description,
            " ".join(crawl.cta_labels),
            crawl.visible_text[:3500],
        ]
    ).lower()

    judol_hits = [k for k in kw.get("judol_strong_keywords") if k in haystack]
    pinjol_hits = [k for k in kw.get("pinjol_strong_keywords") if k in haystack]
    phish_hits = [k for k in kw.get("phishing_scam_keywords") if k in haystack]

    domain_hits = [p for p in kw.get("certstream_domain_patterns") if p in host]

    score = 0
    signals: list[str] = []

    if judol_hits:
        score += min(65, len(judol_hits) * 18)
        signals.extend([f"judol:{h}" for h in judol_hits[:6]])
    if pinjol_hits:
        score += min(60, len(pinjol_hits) * 25)
        signals.extend([f"pinjol:{h}" for h in pinjol_hits[:4]])
    if phish_hits:
        score += min(65, len(phish_hits) * 25)
        signals.extend([f"phish:{h}" for h in phish_hits[:4]])
    if domain_hits:
        score += min(25, len(domain_hits) * 12)
        signals.extend([f"domain:{h}" for h in domain_hits[:3]])
    if crawl.livechat_hints:
        score += 10
        signals.append("has_livechat")
    if crawl.amp_links:
        score += 8
        signals.append("has_amp_mirror")

    score = min(100, score)

    is_hijacked_candidate = bool(
        path.strip("/")
        and _is_hijack_target_domain(host, kw.get("hijack_target_tlds"))
        and (judol_hits or phish_hits)
    )

    if is_hijacked_candidate:
        suspected = Category.HIJACKED_SEO_SPAM
    elif len(judol_hits) >= len(pinjol_hits) and len(judol_hits) >= len(phish_hits) and judol_hits:
        suspected = Category.JUDOL
    elif phish_hits:
        suspected = Category.PHISHING_SCAM
    elif pinjol_hits:
        suspected = Category.PINJOL_ILEGAL
    else:
        suspected = Category.UNKNOWN

    # Trigger Tier 2 browser if page looks like a JS shell/SPA with suspicious domain
    needs_browser = (
        not crawl.used_browser
        and len(crawl.visible_text.strip()) < 220
        and (bool(domain_hits) or score >= 15)
    )

    should_call_llm = score >= 25 or is_hijacked_candidate

    return HeuristicResult(
        score=score,
        suspected_category=suspected,
        matched_signals=signals[:12],
        is_allowlisted=False,
        is_hijacked_candidate=is_hijacked_candidate,
        needs_browser=needs_browser,
        should_call_llm=should_call_llm,
    )
