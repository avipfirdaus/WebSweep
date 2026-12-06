"""Unit & integration tests for Campus CSIRT Threat Intelligence & Audit Readiness."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from websweep.csirt_intel import (
    extract_tracker_iocs,
    filter_campus_subdomains,
    generate_audit_readiness_pdf,
    render_dns_blocklist,
    render_email_blocklist,
    render_firewall_blocklist,
)
from websweep.csirt_store import CSIRTStorage
from websweep.storage import Storage
from websweep.web import app as web_module


def test_filter_campus_subdomains():
    raw = [
        "*.polinema.ac.id\nsiakad.polinema.ac.id\njti.polinema.ac.id",
        "www.polinema.ac.id",
        "jurnal.polinema.ac.id",
        "evil-polinema.ac.id.com",  # must be rejected!
        "othercampus.ac.id",  # must be rejected!
    ]
    subs = filter_campus_subdomains(raw, "polinema.ac.id", max_subdomains=20)
    assert "polinema.ac.id" in subs
    assert "siakad.polinema.ac.id" in subs
    assert "jti.polinema.ac.id" in subs
    assert "jurnal.polinema.ac.id" in subs
    assert "evil-polinema.ac.id.com" not in subs
    assert "othercampus.ac.id" not in subs


def test_blocklist_formatters_and_tracker_extraction():
    html = """
    <script src="https://www.googletagmanager.com/gtag/js?id=G-7XK9QW2LMP"></script>
    <script>fbq('init', '112233445566778');</script>
    <script data-ad-client="ca-pub-4192837561029384"></script>
    <a href="https://tawk.to/chat/64ab1234/default">CS</a>
    """
    trackers = extract_tracker_iocs(html)
    assert "G-7XK9QW2LMP" in trackers
    assert "ca-pub-4192837561029384" in trackers
    assert "MetaPixel:112233445566778" in trackers
    assert any(t.startswith("tawk.to/") for t in trackers)

    rpz = render_dns_blocklist(["slot88.xyz", "gacor77.com"], fmt="rpz")
    assert "slot88.xyz CNAME ." in rpz
    assert "*.gacor77.com CNAME ." in rpz

    plain_dns = render_dns_blocklist(["slot88.xyz"], fmt="plain")
    assert "slot88.xyz" in plain_dns

    fw = render_firewall_blocklist(
        [{"value": "103.28.14.77", "category": "JUDOL", "source_domain": "slot88.xyz"}],
        [{"value": "AS13335", "asn_org": "Cloudflare, Inc."}],
        fmt="mikrotik",
    )
    assert "/ip firewall address-list" in fw
    assert "address=103.28.14.77" in fw
    assert "AS13335" in fw

    mail = render_email_blocklist(["slot88.xyz"], fmt="postfix")
    assert "slot88.xyz REJECT" in mail


async def test_csirt_storage_and_audit_pdf(tmp_path: Path):
    store = CSIRTStorage(tmp_path / "csirt.db")
    await store.connect()
    try:
        await store.upsert_ioc(ioc_type="DOMAIN", value="zeus88.xyz", source_domain="zeus88.xyz")
        await store.upsert_ioc(ioc_type="IP", value="103.28.14.77", asn_org="AS55666 IDCloudHost")
        await store.upsert_ioc(ioc_type="ASN", value="AS55666", asn_org="IDCloudHost")
        await store.upsert_ioc(ioc_type="TRACKER", value="G-7XK9QW2LMP", source_domain="zeus88.xyz")

        assert await store.add_campus_asset("https://jurnal.kampus.ac.id", "jurnal.kampus.ac.id", "OJS Jurnal")
        assets = await store.list_campus_assets()
        await store.update_campus_asset_check(
            assets[0]["id"],
            status="COMPROMISED",
            http_status=200,
            title="Slot Gacor Maxwin - Jurnal Kampus",
            matched_signals=["judol:slot gacor", "outbound_judol:zeus88.xyz"],
        )

        summary = await store.get_summary_counts()
        assert summary["IOC_DOMAIN"] == 1
        assert summary["IOC_IP"] == 1
        assert summary["IOC_ASN"] == 1
        assert summary["IOC_TRACKER"] == 1
        assert summary["ASSET_COMPROMISED"] == 1

        pdf_out = generate_audit_readiness_pdf(
            institution_name="CSIRT Universitas Contoh",
            summary=summary,
            assets=await store.list_campus_assets(),
            iocs=await store.list_iocs(),
            audit_log=await store.get_recent_audit_log(),
            output_path=tmp_path / "audit.pdf",
        )
        assert pdf_out.exists()
        assert pdf_out.read_bytes().startswith(b"%PDF-")
    finally:
        await store.close()


def test_csirt_web_endpoints(tmp_path: Path, monkeypatch):
    db = tmp_path / "web_csirt.db"
    monkeypatch.setattr(web_module, "_storage", Storage(db))
    monkeypatch.setattr(web_module, "_csirt_store", CSIRTStorage(db))
    monkeypatch.setattr(web_module._settings, "data_dir", tmp_path)

    hdrs = {"X-Team-Pin": web_module._settings.team_access_pin}
    with TestClient(web_module.app) as client:
        page = client.get("/csirt")
        assert page.status_code == 200
        assert "Threat Intelligence" in page.text

        add_res = client.post(
            "/api/csirt/assets",
            headers=hdrs,
            json={"asset_url": "https://siakad.kampus.ac.id", "label": "SIAKAD"},
        )
        assert add_res.status_code == 200
        assert add_res.json()["added"] is True

        ov = client.get("/api/csirt/overview", headers=hdrs)
        assert ov.status_code == 200
        assert ov.json()["summary"]["ASSET_TOTAL"] == 1

        dns = client.get("/api/csirt/blocklist/dns?format=rpz", headers=hdrs)
        assert dns.status_code == 200
        assert "CSIRT DNS RPZ" in dns.text

        fw = client.get("/api/csirt/blocklist/firewall?format=mikrotik", headers=hdrs)
        assert fw.status_code == 200
        assert "/ip firewall address-list" in fw.text

        mail = client.get("/api/csirt/blocklist/email?format=postfix", headers=hdrs)
        assert mail.status_code == 200
        assert "Postfix" in mail.text

        pdf = client.get("/api/csirt/audit-report.pdf", headers=hdrs)
        assert pdf.status_code == 200
        assert pdf.content.startswith(b"%PDF-")
