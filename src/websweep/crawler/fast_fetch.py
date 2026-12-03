"""Tier 1 fast async HTTP fetcher and HTML metadata/link extractor."""

from __future__ import annotations

import hashlib
import re
from urllib.parse import urljoin, urlsplit

import httpx
from selectolax.lexbor import LexborHTMLParser as HTMLParser

from websweep.config import KeywordConfig, Settings
from websweep.crawler.policy import (
    HostRateLimiter,
    detect_block_page,
    detect_captcha_or_waf,
    detect_parked_page,
)
from websweep.models import CrawlResult

USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36"
)

_META_REFRESH_RE = re.compile(
    r"url\s*=\s*['\"]?([^'\"\s;>]+)", re.IGNORECASE
)
_JS_REDIRECT_RE = re.compile(
    r"(?:window\.)?location(?:\.href|\.replace)?\s*(?:=|\()\s*['\"](https?://[^'\"]+)['\"]",
    re.IGNORECASE,
)
_LIVECHAT_RE = re.compile(
    r"(tawk\.to/[a-zA-Z0-9/_-]+|livechatinc\.com|lc\.chat/[a-zA-Z0-9/_-]+|direct\.lc\.chat/[0-9]+|wa\.me/[0-9]+)",
    re.IGNORECASE,
)


class FastFetcher:
    def __init__(
        self,
        settings: Settings,
        keywords: KeywordConfig,
        rate_limiter: HostRateLimiter,
    ) -> None:
        self.settings = settings
        self.keywords = keywords
        self.rate_limiter = rate_limiter
        self._client = httpx.AsyncClient(
            follow_redirects=True,
            max_redirects=settings.max_redirects,
            timeout=httpx.Timeout(settings.http_timeout_seconds),
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
            },
            verify=False,  # Many newly minted illegal domains have broken/self-signed chains
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def fetch(self, url: str) -> CrawlResult:
        host = (urlsplit(url).hostname or "").lower()
        await self.rate_limiter.wait(host)

        try:
            resp = await self._client.get(url)
        except Exception as exc:
            return CrawlResult(url=url, final_url=url, error=f"{type(exc).__name__}: {exc}")

        redirect_chain = [str(r.url) for r in resp.history]
        final_url = str(resp.url)
        content_type = resp.headers.get("content-type", "").lower()

        if "text/html" not in content_type and "application/xhtml" not in content_type and resp.text[:200].lstrip()[:1] != "<":
            return CrawlResult(
                url=url,
                final_url=final_url,
                status_code=resp.status_code,
                redirect_chain=redirect_chain,
                error=f"non_html:{content_type[:60]}",
            )

        html = resp.text[:300_000]
        return parse_html_evidence(
            url=url,
            final_url=final_url,
            status_code=resp.status_code,
            redirect_chain=redirect_chain,
            html=html,
            keywords=self.keywords,
            used_browser=False,
        )


def parse_html_evidence(
    *,
    url: str,
    final_url: str,
    status_code: int,
    redirect_chain: list[str],
    html: str,
    keywords: KeywordConfig,
    used_browser: bool = False,
    screenshot_path: str | None = None,
) -> CrawlResult:
    tree = HTMLParser(html)

    title_node = tree.css_first("title")
    title = title_node.text(strip=True)[:240] if title_node else ""

    meta_desc = ""
    meta_refresh_targets: list[str] = []
    for meta in tree.css("meta"):
        name = (meta.attributes.get("name") or "").lower()
        prop = (meta.attributes.get("property") or "").lower()
        http_equiv = (meta.attributes.get("http-equiv") or "").lower()
        content = meta.attributes.get("content") or ""
        if name == "description" or prop == "og:description":
            if content and not meta_desc:
                meta_desc = content.strip()[:400]
        elif http_equiv == "refresh" and content:
            match = _META_REFRESH_RE.search(content)
            if match:
                meta_refresh_targets.append(urljoin(final_url, match.group(1)))

    amp_links: list[str] = []
    for link in tree.css("link"):
        rel = (link.attributes.get("rel") or "").lower()
        href = link.attributes.get("href") or ""
        if "amphtml" in rel and href:
            amp_links.append(urljoin(final_url, href))

    outbound_links: list[str] = list(meta_refresh_targets)
    cta_labels: list[str] = []
    for anchor in tree.css("a"):
        href = (anchor.attributes.get("href") or "").strip()
        label = anchor.text(strip=True)
        if label and len(label) <= 50 and len(cta_labels) < 30:
            cta_labels.append(label)
        if href and not href.startswith(("#", "javascript:", "mailto:", "tel:")):
            resolved = urljoin(final_url, href)
            if resolved.startswith(("http://", "https://")):
                outbound_links.append(resolved)

    for btn in tree.css("button"):
        label = btn.text(strip=True)
        if label and len(label) <= 50 and len(cta_labels) < 40:
            cta_labels.append(label)

    # Extract JS redirect targets and livechat hints from raw HTML
    for js_target in _JS_REDIRECT_RE.findall(html[:80_000]):
        outbound_links.append(js_target)

    livechat_hints = sorted(set(_LIVECHAT_RE.findall(html[:120_000])))[:10]

    # Strip script/style before extracting visible text
    for tag in tree.css("script, style, noscript"):
        tag.decompose()
    body = tree.body
    raw_text = body.text(separator=" ", strip=True) if body else tree.text(separator=" ", strip=True)
    visible_text = re.sub(r"\s+", " ", raw_text)[:4500]

    content_hash = hashlib.sha256(
        f"{title}|{visible_text[:1500]}".encode("utf-8", errors="ignore")
    ).hexdigest()[:16]

    is_captcha = detect_captcha_or_waf(status_code, title, html, keywords)
    is_blocked = detect_block_page(final_url, title, visible_text, keywords)
    is_parked = (not is_blocked and not is_captcha) and detect_parked_page(
        title, visible_text, keywords
    )

    # Deduplicate outbound links while preserving order
    seen: set[str] = set()
    unique_outbound: list[str] = []
    for item in outbound_links:
        if item not in seen:
            seen.add(item)
            unique_outbound.append(item)
        if len(unique_outbound) >= 60:
            break

    return CrawlResult(
        url=url,
        final_url=final_url,
        status_code=status_code,
        redirect_chain=redirect_chain,
        title=title,
        meta_description=meta_desc,
        visible_text=visible_text,
        cta_labels=cta_labels,
        outbound_links=unique_outbound,
        amp_links=amp_links[:10],
        livechat_hints=livechat_hints,
        content_hash=content_hash,
        used_browser=used_browser,
        is_blocked_page=is_blocked,
        is_parked_page=is_parked,
        is_captcha_gated=is_captcha,
        screenshot_path=screenshot_path,
    )
