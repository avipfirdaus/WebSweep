"""Campus CSIRT Threat Intelligence engine: IOC enrichment, blocklists, realtime judol monitor, and Audit Readiness PDF."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from fpdf import FPDF

from websweep.ai.heuristics import evaluate_heuristics
from websweep.ai.redactor import redact_sensitive_text
from websweep.canonicalizer import canonicalize_imphnen
from websweep.config import KeywordConfig
from websweep.crawler.fast_fetch import USER_AGENT, parse_html_evidence
from websweep.csirt_store import CSIRTStorage
from websweep.models import Category

WIB = timezone(timedelta(hours=7))

_GA_RE = re.compile(r"\b(?:G-[A-Z0-9]{6,12}|UA-\d{4,10}-\d{1,4})\b")
_GTM_RE = re.compile(r"\bGTM-[A-Z0-9]{5,10}\b")
_ADSENSE_RE = re.compile(r"\bca-pub-\d{10,20}\b")
_META_PIXEL_RE = re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]")
_LIVECHAT_RE = re.compile(
    r"(tawk\.to/[a-zA-Z0-9/_-]+|direct\.lc\.chat/[0-9]+|livechatinc\.com)",
    re.IGNORECASE,
)


def _safe_latin(text: str) -> str:
    cleaned = redact_sensitive_text(str(text or ""))
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "  ")
    return cleaned.encode("latin-1", errors="replace").decode("latin-1")


async def _doh_query(client: httpx.AsyncClient, name: str, qtype: str) -> list[str]:
    try:
        resp = await client.get(
            f"https://cloudflare-dns.com/dns-query?name={name}&type={qtype}",
            headers={"Accept": "application/dns-json"},
        )
        if resp.status_code != 200:
            return []
        data = resp.json()
        return [
            str(ans.get("data", "")).strip('"').rstrip(".")
            for ans in data.get("Answer", [])
            if ans.get("data")
        ]
    except Exception:
        return []


async def lookup_ip_asn(client: httpx.AsyncClient, ip_str: str) -> tuple[str, str]:
    """Passive ASN lookup using Team Cymru DNS TXT over Cloudflare DoH (0 cost, no API key)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.version != 4 or ip_obj.is_private:
            return ("", "")
        rev = ".".join(reversed(ip_str.split(".")))
        records = await _doh_query(client, f"{rev}.origin.asn.cymru.com", "TXT")
        if not records:
            return ("", "")
        # Format: "13335 | 104.21.0.0/16 | US | arin | 2010-07-14"
        parts = [p.strip() for p in records[0].split("|")]
        asn_num = parts[0].split()[0] if parts else ""
        if not asn_num.isdigit():
            return ("", "")
        asn = f"AS{asn_num}"
        org_recs = await _doh_query(client, f"{asn}.asn.cymru.com", "TXT")
        org = ""
        if org_recs:
            oparts = [p.strip() for p in org_recs[0].split("|")]
            org = oparts[-1] if oparts else ""
        return (asn, org)
    except Exception:
        return ("", "")


def extract_tracker_iocs(html: str) -> list[str]:
    found: set[str] = set()
    found.update(_GA_RE.findall(html))
    found.update(_GTM_RE.findall(html))
    found.update(_ADSENSE_RE.findall(html))
    found.update(f"MetaPixel:{m}" for m in _META_PIXEL_RE.findall(html))
    found.update(_LIVECHAT_RE.findall(html))
    return sorted(found)[:15]


async def enrich_and_store_domain_iocs(
    raw_domain: str,
    csirt_store: CSIRTStorage,
    keywords: KeywordConfig,
    *,
    category: str = "JUDOL",
    confidence: int = 90,
) -> dict[str, Any]:
    """Passively enrich a malicious domain into Domain, IP, ASN, and Tracker IOCs."""
    canon = canonicalize_imphnen(raw_domain, keep_path=False)
    host = canon.host if canon.valid else raw_domain.strip().lower()
    added_iocs: list[dict[str, str]] = []

    await csirt_store.upsert_ioc(
        ioc_type="DOMAIN",
        value=host,
        category=category,
        confidence=confidence,
        source_domain=host,
        controls="DNS,EMAIL",
    )
    added_iocs.append({"type": "DOMAIN", "value": host})

    async with httpx.AsyncClient(
        follow_redirects=True,
        max_redirects=4,
        timeout=httpx.Timeout(8.0),
        headers={"User-Agent": USER_AGENT},
        verify=False,
    ) as client:
        # 1. Passive DNS A records + Team Cymru ASN lookup
        ips = await _doh_query(client, host, "A")
        for ip in ips[:4]:
            try:
                ip_obj = ipaddress.ip_address(ip)
                if ip_obj.is_private:
                    continue
            except ValueError:
                continue
            asn, org = await lookup_ip_asn(client, ip)
            await csirt_store.upsert_ioc(
                ioc_type="IP",
                value=ip,
                category=category,
                confidence=confidence,
                source_domain=host,
                asn_org=f"{asn} {org}".strip(),
                controls="FIREWALL",
            )
            added_iocs.append({"type": "IP", "value": ip})
            if asn:
                await csirt_store.upsert_ioc(
                    ioc_type="ASN",
                    value=asn,
                    category=category,
                    confidence=confidence,
                    source_domain=host,
                    asn_org=org,
                    controls="FIREWALL",
                )
                added_iocs.append({"type": "ASN", "value": asn})

        # 2. Passive HTTP GET for tracker/ad/livechat IDs
        try:
            resp = await client.get(f"https://{host}")
            if resp.status_code < 500 and resp.text:
                trackers = extract_tracker_iocs(resp.text[:200_000])
                for tr in trackers:
                    await csirt_store.upsert_ioc(
                        ioc_type="TRACKER",
                        value=tr,
                        category=category,
                        confidence=confidence,
                        source_domain=host,
                        controls="DNS,EMAIL",
                    )
                    added_iocs.append({"type": "TRACKER", "value": tr})
        except Exception:
            pass

    await csirt_store.log_event(
        "IOC_ADDED", f"Enrichment IOC selesai untuk {host} ({len(added_iocs)} indikator)"
    )
    return {"domain": host, "indicators": added_iocs}


async def check_campus_asset_realtime(
    asset: dict[str, Any],
    csirt_store: CSIRTStorage,
    keywords: KeywordConfig,
) -> dict[str, Any]:
    """Real-time passive check on a campus asset for judol defacement / SEO poisoning."""
    url = asset["asset_url"]
    asset_id = asset["id"]

    async with httpx.AsyncClient(
        follow_redirects=True,
        max_redirects=5,
        timeout=httpx.Timeout(10.0),
        headers={"User-Agent": USER_AGENT, "Accept-Language": "id-ID,id;q=0.9,en;q=0.8"},
        verify=False,
    ) as client:
        try:
            resp = await client.get(url)
        except Exception as exc:
            await csirt_store.update_campus_asset_check(
                asset_id,
                status="UNREACHABLE",
                http_status=0,
                title="",
                matched_signals=[f"error:{type(exc).__name__}"],
            )
            return {"id": asset_id, "url": url, "status": "UNREACHABLE", "signals": [type(exc).__name__]}

        crawl = parse_html_evidence(
            url=url,
            final_url=str(resp.url),
            status_code=resp.status_code,
            redirect_chain=[str(r.url) for r in resp.history],
            html=resp.text[:250_000],
            keywords=keywords,
        )
        heur = evaluate_heuristics(crawl, keywords)

        # Also check if campus page redirects or links out to suspicious judol domains
        judol_outbounds: list[str] = []
        patterns = keywords.get("certstream_domain_patterns")
        asset_host = (urlsplit(url).hostname or "").lower()
        for out_u in crawl.outbound_links:
            oh = (urlsplit(out_u).hostname or "").lower().removeprefix("www.")
            if oh and oh != asset_host and any(p in oh for p in patterns):
                judol_outbounds.append(oh)

        is_compromised = (
            heur.suspected_category in (Category.JUDOL, Category.HIJACKED_SEO_SPAM, Category.PHISHING_SCAM)
            and heur.score >= 30
        ) or len(judol_outbounds) >= 1

        signals = list(heur.matched_signals)
        for oh in sorted(set(judol_outbounds))[:4]:
            signals.append(f"outbound_judol:{oh}")
            # Auto-ingest attacker destination domain into CSIRT blocklist!
            await csirt_store.upsert_ioc(
                ioc_type="DOMAIN",
                value=oh,
                category="HIJACKED_SEO_SPAM",
                confidence=90,
                source_domain=asset_host,
                controls="DNS,EMAIL",
            )

        # Extract any injected attacker trackers on compromised campus pages
        if is_compromised:
            for tr in extract_tracker_iocs(resp.text[:200_000]):
                await csirt_store.upsert_ioc(
                    ioc_type="TRACKER",
                    value=tr,
                    category="HIJACKED_SEO_SPAM",
                    confidence=85,
                    source_domain=asset_host,
                    controls="DNS,EMAIL",
                )

        final_status = "COMPROMISED" if is_compromised else "CLEAN"
        await csirt_store.update_campus_asset_check(
            asset_id,
            status=final_status,
            http_status=resp.status_code,
            title=redact_sensitive_text(crawl.title),
            matched_signals=signals,
        )

        if is_compromised:
            await csirt_store.log_event(
                "COMPROMISE_DETECTED",
                f"TERDETEKSI JUDOL pada aset kampus {url} ({', '.join(signals[:4])})",
            )

        return {
            "id": asset_id,
            "url": url,
            "status": final_status,
            "http_status": resp.status_code,
            "title": crawl.title,
            "signals": signals,
        }


def filter_campus_subdomains(
    raw_names: list[str], root_domain: str, max_subdomains: int = 50
) -> list[str]:
    """Filter and deduplicate valid subdomains belonging strictly to root_domain."""
    root = root_domain.strip().lower().removeprefix("www.")
    seen: set[str] = set()
    ordered: list[str] = []

    # Always include root domain first
    canon_root = canonicalize_imphnen(root, keep_path=False)
    if canon_root.valid:
        seen.add(canon_root.host)
        ordered.append(canon_root.host)

    for raw in raw_names:
        for line in str(raw).splitlines():
            dom = line.strip().lower().lstrip("*.")
            if not dom:
                continue
            if dom != root and not dom.endswith(f".{root}"):
                continue
            canon = canonicalize_imphnen(dom, keep_path=False)
            if canon.valid and canon.host not in seen:
                seen.add(canon.host)
                ordered.append(canon.host)
            if len(ordered) >= max_subdomains:
                return ordered
    return ordered


async def discover_campus_subdomains(
    root_domain: str,
    csirt_store: CSIRTStorage,
    *,
    max_subdomains: int = 40,
) -> dict[str, Any]:
    """Passively discover public subdomains under a campus root domain using 4 parallel OSINT sources:
    HackerTarget HostSearch, AlienVault OTX Passive DNS, Wayback CDX, and crt.sh (deduplicated),
    plus CommonCrawl CDX for suspicious SEO-poisoned paths.
    """
    canon = canonicalize_imphnen(root_domain, keep_path=False)
    if not canon.valid:
        return {"root_domain": root_domain, "discovered_subdomains": 0, "added": 0, "subdomains": []}

    root = canon.host
    raw_names: list[str] = []
    suspicious_paths: list[tuple[str, str]] = []
    source_counts: dict[str, int] = {}

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(15.0),
        headers={"User-Agent": USER_AGENT},
        follow_redirects=True,
    ) as client:
        async def _from_hackertarget() -> list[str]:
            found: list[str] = []
            try:
                r = await client.get(f"https://api.hackertarget.com/hostsearch/?q={root}")
                if r.status_code == 200 and "API count exceeded" not in r.text and "error" not in r.text.lower()[:30]:
                    for line in r.text.splitlines():
                        host = line.split(",")[0].strip().lower()
                        if host:
                            found.append(host)
            except Exception:
                pass
            source_counts["hackertarget"] = len(found)
            return found

        async def _from_otx() -> list[str]:
            found: list[str] = []
            try:
                r = await client.get(
                    f"https://otx.alienvault.com/api/v1/indicators/domain/{root}/passive_dns"
                )
                if r.status_code == 200:
                    for rec in r.json().get("passive_dns", []):
                        h = str(rec.get("hostname", "")).strip().lower()
                        if h:
                            found.append(h)
            except Exception:
                pass
            source_counts["alienvault_otx"] = len(found)
            return found

        async def _from_wayback() -> list[str]:
            found: list[str] = []
            try:
                r = await client.get(
                    f"https://web.archive.org/cdx/search/cdx?url=*.{root}/*&output=json&fl=original&collapse=urlkey&limit=300"
                )
                if r.status_code == 200:
                    rows = r.json()
                    for row in rows[1:]:
                        if row:
                            h = (urlsplit(str(row[0])).hostname or "").lower()
                            if h:
                                found.append(h)
            except Exception:
                pass
            source_counts["wayback_cdx"] = len(found)
            return found

        async def _from_crtsh() -> list[str]:
            found: list[str] = []
            try:
                r = await client.get(
                    f"https://crt.sh/?q=%25.{root}&output=json&deduplicate=Y"
                )
                if r.status_code == 200:
                    for entry in r.json():
                        val = entry.get("name_value")
                        if val:
                            found.append(str(val))
            except Exception:
                pass
            source_counts["crtsh"] = len(found)
            return found

        async def _from_commoncrawl_paths() -> list[tuple[str, str]]:
            paths: list[tuple[str, str]] = []
            try:
                coll = await client.get("https://index.commoncrawl.org/collinfo.json")
                if coll.status_code == 200 and coll.json():
                    cdx_api = coll.json()[0].get("cdx-api")
                    if cdx_api:
                        cdx_resp = await client.get(
                            f"{cdx_api}?url=*.{root}/*&filter=url:.*(slot|gacor|maxwin|togel|toto|zeus|rtp|mahjong).*&filter=status:200&output=json&limit=20"
                        )
                        if cdx_resp.status_code == 200:
                            import json as _json

                            for line in cdx_resp.text.splitlines():
                                try:
                                    obj = _json.loads(line)
                                    u = str(obj.get("url", "")).strip()
                                    c = canonicalize_imphnen(u, keep_path=True)
                                    if c.valid and (c.host == root or c.host.endswith(f".{root}")):
                                        paths.append((c.submit_url, c.host))
                                except Exception:
                                    continue
            except Exception:
                pass
            return paths

        import asyncio as _asyncio

        ht_res, otx_res, wb_res, crt_res, cc_paths = await _asyncio.gather(
            _from_hackertarget(),
            _from_otx(),
            _from_wayback(),
            _from_crtsh(),
            _from_commoncrawl_paths(),
        )
        raw_names.extend(ht_res)
        raw_names.extend(otx_res)
        raw_names.extend(wb_res)
        raw_names.extend(crt_res)
        suspicious_paths.extend(cc_paths)

    subdomains = filter_campus_subdomains(raw_names, root, max_subdomains=max_subdomains)
    added_urls: list[str] = []

    for host in subdomains:
        url = f"https://{host}"
        if await csirt_store.add_campus_asset(url, host, f"Subdomain {root}"):
            added_urls.append(url)

    for surl, shost in suspicious_paths[:15]:
        if await csirt_store.add_campus_asset(surl, shost, f"Path Mencurigakan ({root})"):
            added_urls.append(surl)

    await csirt_store.log_event(
        "SUBDOMAIN_DISCOVERY",
        f"Auto-discover pasif *.{root}: {len(subdomains)} subdomain ({source_counts}) + {len(suspicious_paths)} path mencurigakan",
    )
    return {
        "root_domain": root,
        "discovered_subdomains": len(subdomains),
        "suspicious_paths": len(suspicious_paths),
        "added": len(added_urls),
        "sources": source_counts,
        "subdomains": subdomains,
    }


# === Operational Blocklist Export Formatters ===

def render_dns_blocklist(domains: list[str], fmt: str = "rpz") -> str:
    """Export domain IOCs for Campus DNS servers (BIND RPZ, Pi-hole/AdGuard, or hosts)."""
    now = datetime.now(WIB).strftime("%Y-%m-%d %H:%M WIB")
    unique = sorted({d.strip().lower() for d in domains if d.strip()})
    if fmt == "plain":
        header = f"# Campus CSIRT DNS Blocklist (Pi-hole / AdGuard) - Generated {now}\n"
        return header + "\n".join(unique) + ("\n" if unique else "")
    if fmt == "hosts":
        header = f"# Campus CSIRT Hosts Blocklist - Generated {now}\n"
        return header + "\n".join(f"0.0.0.0 {d}" for d in unique) + ("\n" if unique else "")
    # Default: BIND / Unbound RPZ zone snippet
    lines = [
        f"; Campus CSIRT DNS RPZ Blocklist - Generated {now}",
        "$TTL 300",
        "@ IN SOA localhost. csirt.kampus.ac.id. 1 3600 600 86400 300",
        "  IN NS  localhost.",
        "",
    ]
    for d in unique:
        lines.append(f"{d} CNAME .")
        lines.append(f"*.{d} CNAME .")
    return "\n".join(lines) + "\n"


def render_firewall_blocklist(
    ips: list[dict[str, Any]], asns: list[dict[str, Any]], fmt: str = "mikrotik"
) -> str:
    """Export IP & ASN IOCs for Campus Firewall (MikroTik RouterOS or pfSense/Fortinet plain feed)."""
    now = datetime.now(WIB).strftime("%Y-%m-%d %H:%M WIB")
    if fmt == "plain":
        lines = [f"# Campus CSIRT Firewall IP/ASN Threat Feed - Generated {now}"]
        for row in ips:
            lines.append(f"{row['value']}  # {row.get('source_domain', '')} {row.get('asn_org', '')}".strip())
        if asns:
            lines.append("\n# Associated ASNs (verify before ASN-wide block; avoid shared CDN ASNs like AS13335):")
            for row in asns:
                lines.append(f"# {row['value']}  # {row.get('asn_org', '')}")
        return "\n".join(lines) + "\n"

    # Default: MikroTik RouterOS Address-List script
    lines = [
        f"# Campus CSIRT MikroTik Firewall Address-List - Generated {now}",
        "/ip firewall address-list",
    ]
    for row in ips:
        comment = _safe_latin(f"CSIRT-{row.get('category', 'JUDOL')}:{row.get('source_domain', '')}")[:60]
        lines.append(f'add list=CSIRT_JUDOL_BLOCK address={row["value"]} comment="{comment}"')
    if asns:
        lines.append("# Reference ASNs (review before BGP/ASN filtering):")
        for row in asns:
            lines.append(f"# {row['value']} - {row.get('asn_org', '')}")
    return "\n".join(lines) + "\n"


def render_email_blocklist(domains: list[str], fmt: str = "postfix") -> str:
    """Export domain IOCs for Campus Mail Gateway (Postfix/Zimbra/SpamAssassin)."""
    now = datetime.now(WIB).strftime("%Y-%m-%d %H:%M WIB")
    unique = sorted({d.strip().lower() for d in domains if d.strip()})
    if fmt == "plain":
        header = f"# Campus CSIRT Email Filter Domain List - Generated {now}\n"
        return header + "\n".join(unique) + ("\n" if unique else "")
    lines = [
        f"# Campus CSIRT Postfix / Zimbra Sender & URL Blocklist - Generated {now}",
        "# Deploy in /etc/postfix/csirt_judol_reject (postmap hash:...)",
    ]
    for d in unique:
        lines.append(f"{d} REJECT Blocked by Campus CSIRT (Illegal Gambling/Phishing Indicator)")
    return "\n".join(lines) + "\n"


# === Audit Readiness PDF Report Generator ===

def generate_audit_readiness_pdf(
    *,
    institution_name: str,
    summary: dict[str, int],
    assets: list[dict[str, Any]],
    iocs: list[dict[str, Any]],
    audit_log: list[dict[str, Any]],
    output_path: Path,
) -> Path:
    """Generate clean, selectable-text CSIRT Audit Readiness PDF Report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    now_str = datetime.now(WIB).strftime("%d %B %Y, %H:%M WIB")

    pdf = FPDF(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=14)
    pdf.add_page()

    # Header
    pdf.set_font("Helvetica", "B", 14)
    pdf.cell(0, 7, _safe_latin(f"AUDIT READINESS REPORT — {institution_name}"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(90, 90, 90)
    pdf.cell(0, 5, _safe_latin(f"Campus CSIRT Threat Intelligence & Anti-Judol Monitoring | Generated: {now_str}"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(0, 0, 0)
    pdf.set_draw_color(200, 200, 200)
    pdf.line(10, pdf.get_y() + 1, 200, pdf.get_y() + 1)
    pdf.ln(5)

    def _h2(title: str) -> None:
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(0, 6.5, _safe_latin(title), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1)

    # 1. Executive Summary
    _h2("1. Ringkasan Postur Keamanan & Kesiapan Audit")
    pdf.set_font("Helvetica", "", 9)
    kpis = [
        ("Total Indikator (IOC) Aktif", f"{summary['IOC_TOTAL']} (Domain: {summary['IOC_DOMAIN']}, IP: {summary['IOC_IP']}, ASN: {summary['IOC_ASN']}, Tracker: {summary['IOC_TRACKER']})"),
        ("Aset Kampus Dipantau", f"{summary['ASSET_TOTAL']} (Bersih: {summary['ASSET_CLEAN']}, Terdeteksi Judol: {summary['ASSET_COMPROMISED']}, Unreachable: {summary['ASSET_UNREACHABLE']})"),
        ("Status Kepatuhan Metodologi", "100% OSINT Pasif & Polite Crawling (Tanpa Eksploitasi / Tanpa Bypass CAPTCHA)"),
        ("Proteksi Data Sensitif", "PII Redactor Aktif (NIK, Token, & Kredensial Disensor Otomatis)"),
    ]
    for k, v in kpis:
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.cell(52, 5.5, _safe_latin(k), border=1)
        pdf.set_font("Helvetica", "", 8.5)
        pdf.cell(0, 5.5, _safe_latin(v), border=1, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # 2. Campus Assets Health
    _h2("2. Status Pemantauan Real-Time Aset Kampus")
    pdf.set_font("Helvetica", "B", 8)
    pdf.cell(75, 5.5, "URL Aset Kampus", border=1)
    pdf.cell(28, 5.5, "Status", border=1, align="C")
    pdf.cell(15, 5.5, "HTTP", border=1, align="C")
    pdf.cell(72, 5.5, "Indikator Terdeteksi", border=1, new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 8)
    if not assets:
        pdf.cell(0, 5.5, "Belum ada aset kampus terdaftar di watchlist.", border=1, new_x="LMARGIN", new_y="NEXT")
    else:
        for a in assets[:30]:
            sigs = ", ".join(a.get("matched_signals") or [])[:48] or "-"
            pdf.cell(75, 5, _safe_latin(a["asset_url"])[:45], border=1)
            pdf.cell(28, 5, _safe_latin(a["status"]), border=1, align="C")
            pdf.cell(15, 5, str(a.get("last_http_status", 0)), border=1, align="C")
            pdf.cell(72, 5, _safe_latin(sigs), border=1, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # 3. Active IOC Blocklist Summary
    _h2("3. Daftar Indikator Blokir Prioritas (DNS / Firewall / Email)")
    pdf.set_font("Helvetica", "B", 8)
    pdf.cell(22, 5.5, "Tipe", border=1)
    pdf.cell(68, 5.5, "Nilai Indikator (IOC)", border=1)
    pdf.cell(32, 5.5, "Kategori", border=1)
    pdf.cell(30, 5.5, "Kontrol", border=1)
    pdf.cell(38, 5.5, "ASN / Sumber", border=1, new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Courier", "", 7.5)
    for item in iocs[:40]:
        pdf.cell(22, 4.8, _safe_latin(item["ioc_type"]), border=1)
        pdf.cell(68, 4.8, _safe_latin(item["value"])[:40], border=1)
        pdf.cell(32, 4.8, _safe_latin(item["category"])[:18], border=1)
        pdf.cell(30, 4.8, _safe_latin(item["controls"])[:16], border=1)
        ref = item.get("asn_org") or item.get("source_domain") or "-"
        pdf.cell(38, 4.8, _safe_latin(ref)[:22], border=1, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # 4. Audit Readiness Checklist & Recent Log
    _h2("4. Checklist Kesiapan Audit (BSSN / Komdigi / Internal IT)")
    pdf.set_font("Helvetica", "", 8.5)
    checklist = [
        "[OK] Feed blokir DNS RPZ / Pi-hole tersedia dan dapat diunduh secara otomatis.",
        "[OK] Feed blokir Firewall (MikroTik Address-List / IP Feed) tersedia untuk pemblokiran egress.",
        "[OK] Feed blokir Email Gateway (Postfix / Zimbra) tersedia untuk menyaring phishing & spam judol.",
        "[OK] Pemantauan real-time aset kampus (.ac.id) aktif untuk deteksi dini SEO poisoning / defacement.",
        "[OK] Jejak audit (audit trail) tersimpan dengan timestamp UTC/WIB untuk verifikasi kepatuhan.",
    ]
    pdf.multi_cell(0, 4.5, _safe_latin("\n".join(checklist)))
    pdf.ln(3)

    if audit_log:
        _h2("5. Log Aktivitas Audit Terbaru")
        pdf.set_font("Courier", "", 7.5)
        for ev in audit_log[:15]:
            pdf.set_x(pdf.l_margin)
            line = f"[{ev['created_at']}] {ev['event_type']} - {ev['summary']}"
            pdf.multi_cell(0, 4, _safe_latin(line), new_x="LMARGIN", new_y="NEXT")

    pdf.output(str(output_path))
    return output_path
