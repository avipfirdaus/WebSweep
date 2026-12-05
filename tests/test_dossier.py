"""Unit tests for Hackathon 303 automatic claims.json and selectable-text Dossier PDF generator."""

from __future__ import annotations

import json
from pathlib import Path

from websweep.config import Settings
from websweep.dossier import DossierEvidence, build_claims_and_pdf


def test_build_claims_and_selectable_pdf_full_evidence(tmp_path: Path):
    settings = Settings(
        llm_api_key="sk-secret-netra-key-999999999999",
        llm_model="deepseek/deepseek-v4.1-flash:uncensored",
        team_name="Hitogiri",
        team_contact="ketua@hitogiri.id",
    )
    ev = DossierEvidence(
        seed_domain="contoh-slot123.xyz",
        category_claim="judol",
        http_status=200,
        final_url="https://contoh-slot123.xyz/",
        http_headers={"server": "cloudflare", "content-type": "text/html"},
        redirect_chain=[
            "https://l.facebook.com/l.php?u=1",
            "https://go.link/abc",
            "https://contoh-slot123.xyz/",
        ],
        title="SLOT123 - Slot Gacor Maxwin Hari Ini",
        visible_excerpt="Minimal deposit 10rb via QRIS. NIK korban 3201234567890123 dan key sk-secret-netra-key-999999999999.",
        matched_signals=["judol:slot gacor", "judol:maxwin"],
        dns_a=["104.21.44.18"],
        dns_ns=["dana.ns.cloudflare.com"],
        favicon_sha256="abcdef1234567890",
        mirrors=["slot123-login.com", "slot123-rtp.net"],
        cluster_domains=["slot123-login.com", "slot123-rtp.net", "hoki123-slot.com"],
        tracker_ids=["G-7XK9QW2LMP", "ca-pub-4192837561029384"],
        payment_banks=["BCA 7390118842"],
        payment_qris=["ID2024339812001"],
        abuse_target="Namecheap Abuse",
        abuse_ref_id="NC-77120",
    )

    out_dir = tmp_path / "dossier_out"
    res = build_claims_and_pdf(ev, settings, out_dir)

    claims_path = Path(res["claims_path"])
    pdf_path = Path(res["pdf_path"])
    assert claims_path.exists()
    assert pdf_path.exists()

    claims_data = json.loads(claims_path.read_text(encoding="utf-8"))
    assert claims_data["seed_domain"] == "contoh-slot123.xyz"
    assert any("deepseek" in ai.lower() for ai in claims_data["ai_used"])

    item_codes = {c["item_code"]: c for c in claims_data["claims"]}
    assert item_codes["EVID_BASIC"]["evidence_page"] == 3
    assert item_codes["LINK_ALT"]["evidence_page"] == 4
    assert item_codes["KLASTER_SIG2"]["evidence_page"] == 5
    assert item_codes["KLASTER_3"]["evidence_page"] == 5
    assert item_codes["PAY_BANK"]["evidence_page"] == 6
    assert item_codes["PAY_QRIS"]["evidence_page"] == 6
    assert item_codes["ADS_NETWORK"]["evidence_page"] == 7
    assert item_codes["ADS_REDIRECT"]["evidence_page"] == 7
    assert item_codes["ACT_TICKET"]["evidence_page"] == 8
    assert item_codes["ACT_TICKET"]["ref_id"] == "NC-77120"
    assert res["total_pages"] == 8

    # Verify PDF header & no secret/NIK leak
    pdf_bytes = pdf_path.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")
    assert b"sk-secret-netra-key-999999999999" not in pdf_bytes
    assert b"3201234567890123" not in pdf_bytes


def test_build_claims_no_false_claims_when_evidence_minimal(tmp_path: Path):
    settings = Settings(llm_api_key="")
    ev = DossierEvidence(
        seed_domain="minimal-judol.com",
        http_status=200,
        title="Togel Online",
    )
    res = build_claims_and_pdf(ev, settings, tmp_path / "min_out")
    codes = [c["item_code"] for c in res["claims"]["claims"]]
    assert codes == ["EVID_BASIC"]
    assert res["total_pages"] == 3
