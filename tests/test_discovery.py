"""Unit tests for passive discovery harvesters (crt.sh, CommonCrawl CDX, urlscan.io)."""

from __future__ import annotations

import json
from pathlib import Path

from websweep.config import KeywordConfig
from websweep.discovery.commoncrawl import parse_cdx_ndjson
from websweep.discovery.crtsh_poller import parse_crtsh_entries
from websweep.discovery.urlscan import parse_urlscan_results

CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"


def test_parse_crtsh_entries():
    kw = KeywordConfig(CONFIG_DIR)
    sample = [
        {"name_value": "*.zeusgacor88.com\namp.zeusgacor88.com\nwww.zeusgacor88.com"},
        {"name_value": "google.com"},  # allowlisted -> skipped
        {"name_value": "192.168.1.5"},  # IP -> invalid -> skipped
    ]
    parsed = parse_crtsh_entries(sample, kw)
    keys = [p[0] for p in parsed]
    assert "zeusgacor88.com" in keys
    assert "amp.zeusgacor88.com" in keys
    assert "google.com" not in keys
    assert len(keys) == 2


def test_parse_commoncrawl_cdx_preserves_hijacked_and_hub_paths():
    kw = KeywordConfig(CONFIG_DIR)
    lines = [
        json.dumps({"url": "https://dinas.go.id/wp-content/SlotGacor/?ref=1", "status": "200"}),
        json.dumps({"url": "https://heylink.me/bandar88/", "status": "200"}),
        json.dumps({"url": "https://dead.sch.id/slot", "status": "404"}),
        json.dumps({"url": "https://slot88baru.com/promo/bonus", "status": "200"}),
    ]
    parsed = parse_cdx_ndjson("\n".join(lines), kw)
    keys = [p[0] for p in parsed]
    # Hijacked .go.id preserves case-sensitive path!
    assert "dinas.go.id/wp-content/SlotGacor" in keys
    # Link-in-bio hub preserves path!
    assert "heylink.me/bandar88" in keys
    # Standalone judol domain normalizes to root host
    assert "slot88baru.com" in keys
    # 404 skipped
    assert "dead.sch.id/slot" not in keys


def test_parse_urlscan_results():
    kw = KeywordConfig(CONFIG_DIR)
    payload = {
        "results": [
            {"page": {"url": "https://www.Maxwin77.xyz/login?utm=x"}},
            {"page": {"url": "https://kampus.ac.id/berita/TogelHK/"}},
            {"page": {"url": "http://127.0.0.1:8080/bad"}},
            {"page": {"url": "https://kompas.com/berita-judol"}},
        ]
    }
    parsed = parse_urlscan_results(payload, kw)
    keys = [p[0] for p in parsed]
    assert "maxwin77.xyz" in keys
    assert "kampus.ac.id/berita/TogelHK" in keys
    assert "kompas.com" not in keys
    assert len(keys) == 2
