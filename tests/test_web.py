"""Integration tests for FastAPI Team Hitogiri Submit Hub."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from websweep.web import app as web_module
from websweep.storage import Storage


def test_dashboard_and_seed_api(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(web_module, "_storage", Storage(tmp_path / "web_test.db"))
    with TestClient(web_module.app) as client:
        # HTML dashboard loads
        resp = client.get("/")
        assert resp.status_code == 200
        assert "Hitogiri" in resp.text

        # API requires Team PIN
        unauth = client.get("/api/stats")
        assert unauth.status_code == 401

        hdrs = {"X-Team-Pin": web_module._settings.team_access_pin}
        stats = client.get("/api/stats", headers=hdrs)
        assert stats.status_code == 200
        assert stats.json()["stats"]["TOTAL"] == 0

        # Seed ingestion with exact IMPHNEN canonicalization + invalid rejection
        seed_resp = client.post(
            "/api/seeds",
            headers=hdrs,
            json={
                "urls_text": "\n".join(
                    [
                        "https://www.TokoBudi.id/?utm=ig#promo",
                        "tokobudi.id",  # duplicate!
                        "http://127.0.0.1:8080/bad",  # invalid!
                        "blog.tokobudi.id",  # valid separate subdomain!
                    ]
                )
            },
        )
        assert seed_resp.status_code == 200
        data = seed_resp.json()
        assert data["added"] == 2
        assert data["duplicates"] == 1
        assert data["invalid_count"] == 1
