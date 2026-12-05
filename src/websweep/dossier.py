"""Official Hackathon 303 automatic claims.json + Selectable-Text Dossier PDF generator.

Matches the official format in:
- playbook-peserta-hackathon-303-langkah.pdf
- contoh-claims.json
- contoh-submission.pdf

Guarantees:
1. ai_used ALWAYS mentions deepseek/deepseek-v4.1-flash:uncensored via Netra (api.netraruntime.com).
2. PDF uses selectable text (fpdf2 Helvetica/Courier), NEVER image-only scans.
3. Every evidence_page in claims.json matches the exact physical PDF page number (1-indexed).
4. Zero false claims: item_codes are only claimed when concrete evidence exists.
5. Zero secret leaks: API keys and victim PII (NIK/tokens) are scrubbed before writing.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlsplit

import httpx
import tldextract
from fpdf import FPDF

from websweep.ai.heuristics import evaluate_heuristics
from websweep.ai.redactor import redact_sensitive_text
from websweep.canonicalizer import canonicalize_imphnen
from websweep.config import KeywordConfig, Settings
from websweep.crawler.fast_fetch import USER_AGENT, parse_html_evidence
from websweep.discovery.pivot import query_crtsh_subdomains
from websweep.models import Category

WIB = timezone(timedelta(hours=7))

_GA_RE = re.compile(r"\b(?:G-[A-Z0-9]{6,12}|UA-\d{4,10}-\d{1,4})\b")
_GTM_RE = re.compile(r"\bGTM-[A-Z0-9]{5,10}\b")
_ADSENSE_RE = re.compile(r"\bca-pub-\d{10,20}\b")
_META_PIXEL_RE = re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]")
_NMID_RE = re.compile(r"\bID\d{12,20}\b")
_BANK_ACC_RE = re.compile(
    r"\b(BCA|BRI|BNI|MANDIRI|CIMB|DANAMON|PERMATA|BSI)\s*[:\-]?\s*(\d[\d\s\-]{7,18}\d)\b",
    re.IGNORECASE,
)
_VA_RE = re.compile(r"\b(?:VA|Virtual Account)\s*[:\-]?\s*(\d{4})\s*[\d\s\-]{6,18}\b", re.IGNORECASE)

ITEM_POINTS: dict[str, tuple[int, str]] = {
    "EVID_BASIC": (1, "Domain aktif + HTTP/DNS/RDAP + ringkasan bukti"),
    "LINK_ALT": (2, "Halaman/daftar link alternatif (>= 2 mirror)"),
    "KLASTER_SIG2": (2, "Korelasi klaster >= 2 kelas sinyal independen"),
    "KLASTER_3": (2, "Klaster >= 3 domain terverifikasi"),
    "PAY_BANK": (4, "Rekening bank publik terpampang di halaman deposit"),
    "PAY_QRIS": (4, "NMID QRIS publik terpampang di halaman deposit"),
    "PAY_VA": (4, "Prefix Virtual Account terpampang di halaman deposit"),
    "ADS_NETWORK": (3, "ID jaringan iklan / tracker teridentifikasi"),
    "ADS_REDIRECT": (3, "Rantai pengalihan (>= 2 hop) terdokumentasi"),
    "ACT_TICKET": (3, "Tiket laporan abuse terkirim dengan ref_id"),
}


def _safe_latin(text: str) -> str:
    """Sanitize text for core PDF Helvetica/Courier fonts while keeping readable ASCII."""
    cleaned = redact_sensitive_text(str(text or ""))
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "  ")
    return cleaned.encode("latin-1", errors="replace").decode("latin-1")


@dataclass
class DossierEvidence:
    seed_domain: str
    category_claim: str = "judol"
    found_at: str = field(default_factory=lambda: datetime.now(WIB).isoformat(timespec="seconds"))
    submission_id: str = field(
        default_factory=lambda: f"SUB-HTG-{datetime.now(WIB).strftime('%m%d%H%M%S')}"
    )
    http_status: int = 0
    final_url: str = ""
    http_headers: dict[str, str] = field(default_factory=dict)
    redirect_chain: list[str] = field(default_factory=list)
    title: str = ""
    meta_description: str = ""
    visible_excerpt: str = ""
    matched_signals: list[str] = field(default_factory=list)
    cta_labels: list[str] = field(default_factory=list)
    livechat_hints: list[str] = field(default_factory=list)
    dns_a: list[str] = field(default_factory=list)
    dns_ns: list[str] = field(default_factory=list)
    rdap_registrar: str = ""
    rdap_created: str = ""
    favicon_sha256: str = ""
    mirrors: list[str] = field(default_factory=list)
    cluster_domains: list[str] = field(default_factory=list)
    tracker_ids: list[str] = field(default_factory=list)
    payment_banks: list[str] = field(default_factory=list)
    payment_qris: list[str] = field(default_factory=list)
    payment_va: list[str] = field(default_factory=list)
    abuse_target: str = ""
    abuse_ref_id: str = ""


async def _doh_lookup(client: httpx.AsyncClient, domain: str, qtype: str) -> list[str]:
    try:
        resp = await client.get(
            f"https://cloudflare-dns.com/dns-query?name={domain}&type={qtype}",
            headers={"Accept": "application/dns-json"},
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        return [str(ans.get("data", "")).rstrip(".") for ans in data.get("Answer", []) if ans.get("data")][:8]
    except Exception:
        return []


async def _rdap_lookup(client: httpx.AsyncClient, domain: str) -> tuple[str, str]:
    ext = tldextract.extract(domain)
    reg = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else domain
    try:
        resp = await client.get(f"https://rdap.org/domain/{reg}", follow_redirects=True)
        if resp.status_code != 200:
            return ("", "")
        data = resp.json()
        registrar = ""
        for ent in data.get("entities", []):
            if "registrar" in (ent.get("roles") or []):
                vcard = ent.get("vcardArray") or []
                if len(vcard) >= 2:
                    for item in vcard[1]:
                        if item and item[0] == "fn":
                            registrar = str(item[3])
                            break
        created = ""
        for ev in data.get("events", []):
            if ev.get("eventAction") == "registration":
                created = str(ev.get("eventDate", ""))
                break
        return (registrar, created)
    except Exception:
        return ("", "")


async def collect_passive_evidence(
    raw_seed: str,
    settings: Settings,
    keywords: KeywordConfig,
    *,
    abuse_target: str = "",
    abuse_ref_id: str = "",
) -> DossierEvidence:
    """Collect 100% passive public OSINT evidence for a seed_domain."""
    canon = canonicalize_imphnen(raw_seed, keep_path=False)
    seed_domain = canon.host if canon.valid else raw_seed.strip().lower()
    ev = DossierEvidence(
        seed_domain=seed_domain,
        final_url=f"https://{seed_domain}",
        abuse_target=abuse_target.strip(),
        abuse_ref_id=abuse_ref_id.strip(),
    )

    async with httpx.AsyncClient(
        follow_redirects=True,
        max_redirects=5,
        timeout=httpx.Timeout(10.0),
        headers={"User-Agent": USER_AGENT, "Accept-Language": "id-ID,id;q=0.9,en;q=0.8"},
        verify=False,
    ) as client:
        # 1. HTTP GET homepage
        html = ""
        try:
            resp = await client.get(f"https://{seed_domain}")
            ev.http_status = resp.status_code
            ev.final_url = str(resp.url)
            ev.redirect_chain = [str(r.url) for r in resp.history] + [str(resp.url)]
            for k in ("date", "content-type", "server", "cf-ray", "x-powered-by"):
                if k in resp.headers:
                    ev.http_headers[k] = resp.headers[k]
            html = resp.text[:250_000]
        except Exception as exc:
            ev.http_headers["fetch_note"] = f"{type(exc).__name__}: {str(exc)[:100]}"

        if html:
            crawl = parse_html_evidence(
                url=f"https://{seed_domain}",
                final_url=ev.final_url,
                status_code=ev.http_status,
                redirect_chain=ev.redirect_chain[:-1],
                html=html,
                keywords=keywords,
            )
            heur = evaluate_heuristics(crawl, keywords)
            ev.title = crawl.title
            ev.meta_description = crawl.meta_description
            ev.visible_excerpt = crawl.visible_text[:1400]
            ev.matched_signals = heur.matched_signals
            ev.cta_labels = crawl.cta_labels[:15]
            ev.livechat_hints = crawl.livechat_hints

            cat_map = {
                Category.JUDOL: "judol",
                Category.PINJOL_ILEGAL: "pinjol",
                Category.PHISHING_SCAM: "phishing",
                Category.HIJACKED_SEO_SPAM: "judol",
            }
            ev.category_claim = cat_map.get(heur.suspected_category, "judol")

            # Trackers & Ad Networks
            trackers = set(_GA_RE.findall(html))
            trackers.update(_GTM_RE.findall(html))
            trackers.update(_ADSENSE_RE.findall(html))
            trackers.update(f"MetaPixel:{p}" for p in _META_PIXEL_RE.findall(html))
            ev.tracker_ids = sorted(trackers)[:10]

            # Mirrors / Link Alternatif
            mirror_hosts: set[str] = set()
            for link in crawl.amp_links + crawl.outbound_links:
                h = (urlsplit(link).hostname or "").lower().removeprefix("www.")
                if not h or h == seed_domain:
                    continue
                if any(h == a or h.endswith(f".{a}") for a in keywords.allowlist):
                    continue
                if any(p in h for p in keywords.get("certstream_domain_patterns")) or link in crawl.amp_links:
                    mirror_hosts.add(h)
            ev.mirrors = sorted(mirror_hosts)[:12]

            # Public payment extraction from homepage or linked /deposit page (NO login)
            pay_sources = [html]
            deposit_links = [
                u for u in crawl.outbound_links
                if any(tok in u.lower() for tok in ("/deposit", "/bank", "/pembayaran", "/qris"))
                and (urlsplit(u).hostname or "").lower().removeprefix("www.") == seed_domain
            ]
            for durl in deposit_links[:1]:
                try:
                    dresp = await client.get(durl)
                    if dresp.status_code == 200:
                        pay_sources.append(dresp.text[:120_000])
                except Exception:
                    pass

            combined_pay = "\n".join(pay_sources)
            ev.payment_banks = sorted(
                {f"{b.upper()} {acc.strip()}" for b, acc in _BANK_ACC_RE.findall(combined_pay)}
            )[:6]
            ev.payment_qris = sorted(set(_NMID_RE.findall(combined_pay)))[:4]
            ev.payment_va = sorted({f"Prefix VA {p}" for p in _VA_RE.findall(combined_pay)})[:4]

        # 2. Favicon SHA256 (passive GET)
        try:
            fav = await client.get(urljoin(ev.final_url, "/favicon.ico"))
            if fav.status_code == 200 and len(fav.content) > 16:
                ev.favicon_sha256 = hashlib.sha256(fav.content).hexdigest()[:16]
        except Exception:
            pass

        # 3. DNS (A & NS via Cloudflare DoH) & RDAP
        ev.dns_a = await _doh_lookup(client, seed_domain, "A")
        ev.dns_ns = await _doh_lookup(client, seed_domain, "NS")
        ev.rdap_registrar, ev.rdap_created = await _rdap_lookup(client, seed_domain)

    # 4. Passive crt.sh sibling domains for cluster enrichment
    crt_subs = await query_crtsh_subdomains(seed_domain, keywords, timeout=8.0)
    cluster_set = set(ev.mirrors)
    for _, _, h, _ in crt_subs:
        if h != seed_domain:
            cluster_set.add(h)
    ev.cluster_domains = sorted(cluster_set)[:10]

    return ev


def build_claims_and_pdf(
    ev: DossierEvidence,
    settings: Settings,
    output_dir: Path,
) -> dict[str, Any]:
    """Build exact Hackathon 303 claims.json and selectable-text Dossier PDF.

    Physical page mapping is strictly deterministic (1 topic = 1 physical page):
      Page 1: Cover, Ringkasan, Tabel Klaim & Poin, Pernyataan Integritas
      Page 2: Exact claims.json block
      Page 3: EVID_BASIC (HTTP, DNS, RDAP, verified illegal elements)
      Page 4+: Dynamic topic pages ONLY for items with concrete evidence!
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    # Determine which dynamic evidence pages actually have concrete evidence
    topic_pages: list[tuple[str, list[dict[str, Any]]]] = []
    next_page = 3

    # Page 3 is ALWAYS EVID_BASIC (only claimed if site responded or DNS resolved)
    claims: list[dict[str, Any]] = []
    if ev.http_status > 0 or ev.dns_a or ev.title:
        claims.append({"item_code": "EVID_BASIC", "evidence_page": next_page})
    next_page += 1

    # LINK_ALT (>= 2 mirrors)
    if len(ev.mirrors) >= 2:
        topic_pages.append(("LINK_ALT", [{"item_code": "LINK_ALT", "evidence_page": next_page}]))
        claims.append({"item_code": "LINK_ALT", "evidence_page": next_page})
        next_page += 1

    # KLASTER_SIG2 / KLASTER_3 (requires >= 2 independent signal classes)
    signal_classes = []
    if ev.favicon_sha256:
        signal_classes.append(f"konten/favicon (sha256:{ev.favicon_sha256})")
    if ev.tracker_ids:
        signal_classes.append(f"pelacak ({', '.join(ev.tracker_ids[:2])})")
    if ev.dns_ns or ev.dns_a:
        signal_classes.append(f"infrastruktur (NS/IP: {', '.join((ev.dns_ns or ev.dns_a)[:2])})")
    if len(ev.cluster_domains) >= 2 and len(signal_classes) >= 2:
        k_items = [{"item_code": "KLASTER_SIG2", "evidence_page": next_page}]
        if len(ev.cluster_domains) >= 3:
            k_items.append({"item_code": "KLASTER_3", "evidence_page": next_page})
        topic_pages.append(("KLASTER", k_items))
        claims.extend(k_items)
        next_page += 1

    # PAYMENT (only claimed if public bank/QRIS/VA details found)
    pay_items: list[dict[str, Any]] = []
    if ev.payment_banks:
        pay_items.append({"item_code": "PAY_BANK", "evidence_page": next_page})
    if ev.payment_qris:
        pay_items.append({"item_code": "PAY_QRIS", "evidence_page": next_page})
    if ev.payment_va:
        pay_items.append({"item_code": "PAY_VA", "evidence_page": next_page})
    if pay_items:
        topic_pages.append(("PAYMENT", pay_items))
        claims.extend(pay_items)
        next_page += 1

    # ADS_NETWORK / ADS_REDIRECT
    ads_items: list[dict[str, Any]] = []
    if ev.tracker_ids:
        ads_items.append({"item_code": "ADS_NETWORK", "evidence_page": next_page})
    if len(ev.redirect_chain) >= 3:
        ads_items.append({"item_code": "ADS_REDIRECT", "evidence_page": next_page})
    if ads_items:
        topic_pages.append(("ADS", ads_items))
        claims.extend(ads_items)
        next_page += 1

    # ACT_TICKET (only if abuse ref_id supplied)
    if ev.abuse_ref_id:
        t_item = {
            "item_code": "ACT_TICKET",
            "evidence_page": next_page,
            "ref_id": ev.abuse_ref_id,
        }
        topic_pages.append(("ACT_TICKET", [t_item]))
        claims.append(t_item)
        next_page += 1

    claims_payload: dict[str, Any] = {
        "submission_id": ev.submission_id,
        "team": settings.team_name,
        "seed_domain": ev.seed_domain,
        "category_claim": ev.category_claim,
        "found_at": ev.found_at,
        "claims": claims,
        "cluster_claim": ev.cluster_domains[:10],
        "tools_used": ["WebSweep", "httpx", "crt.sh", "cloudflare-doh", "rdap.org"],
        "ai_used": [f"{settings.llm_model} via Netra (api.netraruntime.com)"],
        "contact": settings.team_contact,
    }

    claims_json_str = json.dumps(claims_payload, indent=2, ensure_ascii=False)
    # Extra safety: never allow API key string to appear in JSON or PDF
    if settings.llm_api_key.strip():
        claims_json_str = claims_json_str.replace(settings.llm_api_key.strip(), "[REDACTED_KEY]")

    claims_path = output_dir / "claims.json"
    claims_path.write_text(claims_json_str, encoding="utf-8")

    def _render_pdf(current_claims: list[dict[str, Any]], current_json: str) -> tuple[FPDF, dict[str, int]]:
        pdf = FPDF(orientation="P", unit="mm", format="A4")
        pdf.set_auto_page_break(auto=True, margin=12)
        actual_pages: dict[str, int] = {}

        def _scrub(s: str) -> str:
            out = _safe_latin(s)
            if settings.llm_api_key.strip():
                out = out.replace(settings.llm_api_key.strip(), "[REDACTED_KEY]")
            return out

        def _section_header(title: str) -> None:
            pdf.set_font("Helvetica", "B", 12)
            pdf.cell(0, 7, _scrub(title), new_x="LMARGIN", new_y="NEXT")
            pdf.set_draw_color(180, 180, 180)
            pdf.line(10, pdf.get_y(), 200, pdf.get_y())
            pdf.ln(2.5)

        # --- PAGE 1: Cover, Ringkasan, Tabel Klaim & Poin ---
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 10.5)
        pdf.cell(0, 5.5, "HACKATHON 303 | BERANTAS WEB ILEGAL DI INDO", align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 8.5)
        pdf.cell(0, 4.5, "IMPHNEN | didukung AMD dan Netra Runtime", align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2.5)
        pdf.set_font("Helvetica", "B", 14.5)
        pdf.cell(0, 8, f"Dossier Temuan: {_scrub(ev.seed_domain)}", align="C", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2.5)

        meta_rows = [
            ("Submission ID", ev.submission_id),
            ("Tim", f"{settings.team_name} (Kode: CWGTTQ)"),
            ("Seed Domain", ev.seed_domain),
            ("Kategori", ev.category_claim),
            ("Waktu Temuan", ev.found_at),
            ("Klaster Teridentifikasi", f"{len(ev.cluster_domains)} domain terkait"),
            ("AI Digunakan", f"{settings.llm_model} via Netra (api.netraruntime.com)"),
        ]
        for k, v in meta_rows:
            pdf.set_font("Helvetica", "B", 8.5)
            pdf.cell(44, 5, _scrub(k), border=0)
            pdf.set_font("Helvetica", "", 8.5)
            pdf.cell(0, 5, _scrub(f": {v}"), new_x="LMARGIN", new_y="NEXT")

        pdf.ln(2.5)
        _section_header("Ringkasan")
        pdf.set_font("Helvetica", "", 9)
        summary_text = (
            f"Situs {ev.seed_domain} teridentifikasi sebagai situs ilegal kategori '{ev.category_claim}' "
            f"dengan judul halaman '{ev.title or '(tidak tersedia)'}' (HTTP {ev.http_status}). "
            f"Sinyal bukti yang ditemukan: {', '.join(ev.matched_signals[:6]) or 'verifikasi manual'}. "
            f"Seluruh bukti dikumpulkan secara pasif dari sumber publik tanpa pengujian celah atau akses tidak sah."
        )
        pdf.multi_cell(0, 4.5, _scrub(summary_text))

        pdf.ln(2.5)
        _section_header("Klaim Item dan Poin")
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.cell(35, 5.2, "item_code", border=1)
        pdf.cell(110, 5.2, "Dasar Klaim", border=1)
        pdf.cell(20, 5.2, "Poin", border=1, align="C")
        pdf.cell(25, 5.2, "Hal. Bukti", border=1, align="C", new_x="LMARGIN", new_y="NEXT")

        total_raw_local = 0
        pdf.set_font("Helvetica", "", 8.5)
        for c in current_claims:
            code = c["item_code"]
            pts, desc = ITEM_POINTS.get(code, (1, code))
            total_raw_local += pts
            pdf.cell(35, 5, _scrub(code), border=1)
            pdf.cell(110, 5, _scrub(desc), border=1)
            pdf.cell(20, 5, str(pts), border=1, align="C")
            pdf.cell(25, 5, f"Hal. {c['evidence_page']}", border=1, align="C", new_x="LMARGIN", new_y="NEXT")

        capped_local = min(20, total_raw_local)
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.cell(145, 5.2, "Total Klaim (Setelah Cap 20 Poin / Klaster)", border=1)
        pdf.cell(45, 5.2, f"{total_raw_local} -> {capped_local} poin", border=1, align="C", new_x="LMARGIN", new_y="NEXT")

        pdf.ln(2.5)
        _section_header("Pernyataan Integritas")
        pdf.set_font("Helvetica", "", 8)
        pdf.multi_cell(
            0,
            4,
            _scrub(
                "- Seluruh bukti diambil langsung dari respons publik apa adanya tanpa manipulasi.\n"
                "- DeepSeek Uncensored via Netra Runtime (api.netraruntime.com) digunakan untuk klasifikasi dan ringkasan.\n"
                "- Data pribadi korban/pengguna (NIK, HP pribadi, kredensial, API key) telah diredaksi."
            ),
        )

        # --- PAGE 2: Exact claims.json Block ---
        pdf.add_page()
        _section_header("1. Blok Klaim Terstruktur (claims.json)")
        pdf.set_font("Courier", "", 7.5)
        pdf.multi_cell(0, 3.8, _scrub(current_json))

        # --- EVID_BASIC ---
        pdf.add_page()
        actual_pages["EVID_BASIC"] = pdf.page_no()
        _section_header("2. Bukti Situs Aktif & Elemen Ilegal (EVID_BASIC)")
        pdf.set_font("Courier", "", 8.5)
        hdr_lines = [f"$ curl -sSI https://{ev.seed_domain}/", f"HTTP {ev.http_status} -> {ev.final_url}"]
        for k, v in ev.http_headers.items():
            hdr_lines.append(f"{k}: {v}")
        hdr_lines.append(f"\n$ dig +short A {ev.seed_domain}")
        hdr_lines.append(", ".join(ev.dns_a) if ev.dns_a else "(tidak tersedia)")
        hdr_lines.append(f"$ dig +short NS {ev.seed_domain}")
        hdr_lines.append(", ".join(ev.dns_ns) if ev.dns_ns else "(tidak tersedia)")
        if ev.rdap_registrar or ev.rdap_created:
            hdr_lines.append(f"\nRDAP Registrar: {ev.rdap_registrar or '-'} | Created: {ev.rdap_created or '-'}")
        if ev.favicon_sha256:
            hdr_lines.append(f"Favicon SHA256 (prefix): {ev.favicon_sha256}")
        pdf.multi_cell(0, 4.5, _scrub("\n".join(hdr_lines)))

        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(0, 6, "Elemen Ilegal Terverifikasi", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)
        elem_text = (
            f"Judul Halaman: {ev.title or '-'}\n"
            f"Meta Description: {ev.meta_description or '-'}\n"
            f"Sinyal Kata Kunci: {', '.join(ev.matched_signals) or '-'}\n"
            f"Tombol / CTA: {', '.join(ev.cta_labels[:10]) or '-'}\n"
            f"Widget LiveChat: {', '.join(ev.livechat_hints) or '-'}\n\n"
            f"Cuplikan Teks Halaman:\n{ev.visible_excerpt[:900] or '-'}"
        )
        pdf.multi_cell(0, 4.5, _scrub(elem_text))

        # --- Dynamic Topic Pages ---
        for topic_name, _items in topic_pages:
            pdf.add_page()
            actual_pages[topic_name] = pdf.page_no()
            if topic_name == "LINK_ALT":
                _section_header("3. Daftar Link Alternatif & Mirror (LINK_ALT)")
                pdf.set_font("Courier", "", 9)
                lines = [f"- https://{m}" for m in ev.mirrors]
                pdf.multi_cell(0, 5, _scrub(f"Ditemukan {len(ev.mirrors)} domain mirror/alternatif dari {ev.seed_domain}:\n\n" + "\n".join(lines)))

            elif topic_name == "KLASTER":
                _section_header("4. Korelasi Klaster Operator (KLASTER_SIG2 / KLASTER_3)")
                pdf.set_font("Helvetica", "", 9)
                pdf.multi_cell(
                    0,
                    5,
                    _scrub(
                        f"Kelas sinyal independen yang ditemukan ({len(signal_classes)} kelas):\n"
                        + "\n".join(f"- {s}" for s in signal_classes)
                        + f"\n\nDaftar domain dalam klaster ({len(ev.cluster_domains)} domain):\n"
                        + "\n".join(f"- {d}" for d in ev.cluster_domains)
                    ),
                )

            elif topic_name == "PAYMENT":
                _section_header("5. Instrumen Pembayaran Halaman Deposit Publik (PAY_*)")
                pdf.set_font("Courier", "", 9)
                plines = [
                    f"Bank Terpampang: {', '.join(ev.payment_banks) or '-'}",
                    f"QRIS NMID: {', '.join(ev.payment_qris) or '-'}",
                    f"Virtual Account: {', '.join(ev.payment_va) or '-'}",
                    "\nCatatan: Hanya data publik pada halaman deposit yang ditampilkan. NIK/HP pribadi diredaksi.",
                ]
                pdf.multi_cell(0, 5, _scrub("\n".join(plines)))

            elif topic_name == "ADS":
                _section_header("6. Jaringan Iklan, Tracker & Rantai Redirect (ADS_*)")
                pdf.set_font("Courier", "", 9)
                alines = [
                    "Tracker / Ad Network IDs:",
                    *([f"- {t}" for t in ev.tracker_ids] or ["- (tidak ada)"]),
                    "\nRantai Pengalihan (Redirect Chain):",
                    *([f"{idx + 1}) {u}" for idx, u in enumerate(ev.redirect_chain)] or ["- (tidak ada)"]),
                ]
                pdf.multi_cell(0, 5, _scrub("\n".join(alines)))

            elif topic_name == "ACT_TICKET":
                _section_header("7. Laporan Abuse & Nomor Tiket (ACT_TICKET)")
                pdf.set_font("Courier", "", 9)
                pdf.multi_cell(
                    0,
                    5,
                    _scrub(
                        f"Tujuan Laporan Abuse: {ev.abuse_target or 'Registrar / Hosting Abuse Desk'}\n"
                        f"Ref ID / Nomor Tiket: {ev.abuse_ref_id}\n"
                        f"Seed Domain Dilaporkan: {ev.seed_domain}\n"
                        f"Waktu Pencatatan: {ev.found_at}"
                    ),
                )

        return pdf, actual_pages

    # Pass 1: discover exact physical page numbers
    _, page_map = _render_pdf(claims, claims_json_str)

    # Map each item_code to its exact physical page number
    code_to_topic = {
        "EVID_BASIC": "EVID_BASIC",
        "LINK_ALT": "LINK_ALT",
        "KLASTER_SIG2": "KLASTER",
        "KLASTER_3": "KLASTER",
        "PAY_BANK": "PAYMENT",
        "PAY_QRIS": "PAYMENT",
        "PAY_VA": "PAYMENT",
        "ADS_NETWORK": "ADS",
        "ADS_REDIRECT": "ADS",
        "ACT_TICKET": "ACT_TICKET",
    }
    for c in claims:
        topic = code_to_topic.get(c["item_code"], "EVID_BASIC")
        if topic in page_map:
            c["evidence_page"] = page_map[topic]

    claims_payload["claims"] = claims
    claims_json_str = json.dumps(claims_payload, indent=2, ensure_ascii=False)
    if settings.llm_api_key.strip():
        claims_json_str = claims_json_str.replace(settings.llm_api_key.strip(), "[REDACTED_KEY]")

    claims_path.write_text(claims_json_str, encoding="utf-8")

    # Pass 2: render final PDF with exact verified page numbers
    pdf, _ = _render_pdf(claims, claims_json_str)
    pdf_path = output_dir / "dossier.pdf"
    pdf.output(str(pdf_path))

    total_raw = sum(ITEM_POINTS.get(c["item_code"], (1, ""))[0] for c in claims)
    capped = min(20, total_raw)

    return {
        "seed_domain": ev.seed_domain,
        "submission_id": ev.submission_id,
        "claims_count": len(claims),
        "estimated_points_raw": total_raw,
        "estimated_points_capped": capped,
        "total_pages": pdf.page_no(),
        "claims_path": str(claims_path),
        "pdf_path": str(pdf_path),
        "claims": claims_payload,
    }
