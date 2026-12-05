"""Runtime configuration & automatic VM resource profile detection."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def detect_total_ram_gb() -> float:
    """Read total system RAM in GiB on Linux, falling back to 4.0 GiB."""
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    kb = int(line.split()[1])
                    return kb / (1024 * 1024)
    except OSError:
        pass
    return 4.0


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Netra Runtime / DeepSeek Uncensored (Official Hackathon 303)
    llm_base_url: str = "https://api.netraruntime.com/v1"
    llm_api_key: str = ""
    llm_model: str = "deepseek/deepseek-v4.1-flash:uncensored"
    llm_timeout_seconds: float = 30.0
    llm_max_concurrency: int = 2
    llm_min_interval_seconds: float = 2.1
    team_name: str = "Hitogiri"
    team_contact: str = "ketua@hitogiri.id"

    # Profile: auto | lite | full
    websweep_profile: Literal["auto", "lite", "full"] = "auto"

    # Crawler & Politeness
    crawl_concurrency: int = 12
    host_rate_limit_seconds: float = 1.0
    http_timeout_seconds: float = 8.0
    max_redirects: int = 5
    max_pivot_depth: int = 2
    enable_playwright: bool = True
    playwright_concurrency: int = 2
    save_screenshots: bool = False

    # Discovery
    enable_certstream: bool = True
    enable_crtsh_poller: bool = True
    enable_commoncrawl: bool = True
    enable_urlscan: bool = True
    enable_crt_sh_pivot: bool = True
    enable_link_hub_expansion: bool = True

    # Storage & Web Dashboard
    data_dir: Path = Field(default=Path("./data"))
    db_path: Path = Field(default=Path("./data/websweep.db"))
    config_dir: Path = Field(default=Path("./config"))
    web_host: str = "0.0.0.0"
    web_port: int = 8000
    team_access_pin: str = "CWGTTQ"
    batch_lock_ttl_minutes: int = 15

    @property
    def resolved_profile(self) -> Literal["lite", "full"]:
        if self.websweep_profile != "auto":
            return self.websweep_profile
        return "lite" if detect_total_ram_gb() < 2.5 else "full"

    @property
    def effective_crawl_concurrency(self) -> int:
        if self.resolved_profile == "lite":
            return min(self.crawl_concurrency, 8)
        return self.crawl_concurrency

    @property
    def effective_playwright_concurrency(self) -> int:
        if not self.enable_playwright:
            return 0
        if self.resolved_profile == "lite":
            return 1
        return self.playwright_concurrency

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if self.save_screenshots:
            (self.data_dir / "screenshots").mkdir(parents=True, exist_ok=True)


class KeywordConfig:
    """Loaded keyword & signature lists with dynamic runtime expansion."""

    def __init__(self, config_dir: Path) -> None:
        self.config_dir = config_dir
        self.data: dict[str, list[str]] = {}
        self.allowlist: set[str] = set()
        self.reload()

    def reload(self) -> None:
        kw_path = self.config_dir / "keywords.yaml"
        if kw_path.exists():
            with open(kw_path, "r", encoding="utf-8") as fh:
                raw = yaml.safe_load(fh) or {}
            self.data = {k: [str(x).lower() for x in (v or [])] for k, v in raw.items()}
        else:
            self.data = {}

        allow_path = self.config_dir / "allowlist.txt"
        self.allowlist = set()
        if allow_path.exists():
            for line in allow_path.read_text(encoding="utf-8").splitlines():
                cleaned = line.strip().lower()
                if cleaned and not cleaned.startswith("#"):
                    self.allowlist.add(cleaned)

    def get(self, key: str) -> list[str]:
        return self.data.get(key, [])

    def add_dynamic_keywords(self, terms: list[str]) -> int:
        """Add newly discovered brand/slang terms into runtime CertStream & judol lists."""
        added = 0
        cert_list = self.data.setdefault("certstream_domain_patterns", [])
        judol_list = self.data.setdefault("judol_strong_keywords", [])
        for raw in terms:
            term = raw.strip().lower()
            if len(term) < 4 or len(term) > 32:
                continue
            if " " not in term and term.isalnum() and term not in cert_list:
                cert_list.append(term)
                added += 1
            if term not in judol_list:
                judol_list.append(term)
                added += 1
        return added


def load_settings() -> Settings:
    settings = Settings()
    # Resolve default config_dir relative to repo root if running from elsewhere
    if not settings.config_dir.exists():
        repo_cfg = Path(__file__).resolve().parents[2] / "config"
        if repo_cfg.exists():
            settings.config_dir = repo_cfg
    settings.ensure_dirs()
    return settings
