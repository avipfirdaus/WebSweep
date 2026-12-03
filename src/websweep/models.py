"""Data models for candidates, crawl evidence, and AI verification."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class Category(str, Enum):
    JUDOL = "JUDOL"
    PINJOL_ILEGAL = "PINJOL_ILEGAL"
    PHISHING_SCAM = "PHISHING_SCAM"
    HIJACKED_SEO_SPAM = "HIJACKED_SEO_SPAM"
    BENIGN = "BENIGN"
    BLOCKED_ALREADY = "BLOCKED_ALREADY"
    PARKED_OR_DEAD = "PARKED_OR_DEAD"
    UNKNOWN = "UNKNOWN"


class CandidateStatus(str, Enum):
    PENDING = "PENDING"
    CRAWLING = "CRAWLING"
    READY_BULK_20 = "READY_BULK_20"
    READY_SINGLE_NOTE = "READY_SINGLE_NOTE"
    NEEDS_HUMAN_REVIEW = "NEEDS_HUMAN_REVIEW"
    GATED_MANUAL_CHECK = "GATED_MANUAL_CHECK"
    SUBMITTED = "SUBMITTED"
    CLAIMED_BY_OTHER = "CLAIMED_BY_OTHER"
    REJECTED = "REJECTED"
    BLOCKED_ALREADY = "BLOCKED_ALREADY"
    DEAD = "DEAD"


class SubmitMode(str, Enum):
    BULK_20 = "BULK_20"
    SINGLE_WITH_NOTE = "SINGLE_WITH_NOTE"


class CrawlResult(BaseModel):
    url: str
    final_url: str
    status_code: int = 0
    redirect_chain: list[str] = Field(default_factory=list)
    title: str = ""
    meta_description: str = ""
    visible_text: str = ""
    cta_labels: list[str] = Field(default_factory=list)
    outbound_links: list[str] = Field(default_factory=list)
    amp_links: list[str] = Field(default_factory=list)
    livechat_hints: list[str] = Field(default_factory=list)
    content_hash: str = ""
    used_browser: bool = False
    is_blocked_page: bool = False
    is_parked_page: bool = False
    is_captcha_gated: bool = False
    error: Optional[str] = None
    screenshot_path: Optional[str] = None


class HeuristicResult(BaseModel):
    score: int = 0
    suspected_category: Category = Category.UNKNOWN
    matched_signals: list[str] = Field(default_factory=list)
    is_allowlisted: bool = False
    is_hijacked_candidate: bool = False
    needs_browser: bool = False
    should_call_llm: bool = False


class AIVerificationResult(BaseModel):
    is_illegal: bool = False
    category: Category = Category.UNKNOWN
    confidence: int = Field(default=0, ge=0, le=100)
    submit_mode_recommended: SubmitMode = SubmitMode.BULK_20
    short_note_140: str = ""
    evidence_snippets: list[str] = Field(default_factory=list)
    discovered_alt_domains: list[str] = Field(default_factory=list)
    new_keywords_or_brands: list[str] = Field(default_factory=list)
    reasoning: str = ""
    provider: str = "heuristic"

    @field_validator("short_note_140", mode="before")
    @classmethod
    def enforce_note_length(cls, value: object) -> str:
        text = str(value or "").strip().replace("\n", " ")
        if len(text) <= 140:
            return text
        return text[:137].rstrip() + "..."


class CandidateRecord(BaseModel):
    id: Optional[int] = None
    canonical_key: str
    submit_url: str
    host: str
    source: str = "manual"
    depth: int = 0
    status: CandidateStatus = CandidateStatus.PENDING
    category: Category = Category.UNKNOWN
    confidence: int = 0
    heuristic_score: int = 0
    short_note_140: str = ""
    title: str = ""
    evidence_json: str = "[]"
    locked_by: Optional[str] = None
    locked_until: Optional[str] = None
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    updated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
