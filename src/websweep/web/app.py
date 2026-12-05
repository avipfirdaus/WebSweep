"""FastAPI Team Submit Hub for Team Hitogiri (CWGTTQ)."""

from __future__ import annotations

import csv
import io
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from websweep.canonicalizer import canonicalize_imphnen, should_preserve_path
from websweep.config import KeywordConfig, Settings, load_settings
from websweep.dossier import build_claims_and_pdf, collect_passive_evidence
from websweep.models import CandidateStatus
from websweep.storage import Storage

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

_settings: Settings = load_settings()
_keywords: KeywordConfig = KeywordConfig(_settings.config_dir)
_storage: Storage = Storage(_settings.db_path)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await _storage.connect()
    yield
    await _storage.close()


app = FastAPI(title="WebSweep — Team Hitogiri Submit Hub", lifespan=lifespan)


def verify_pin(request: Request, pin: Optional[str] = Query(default=None)) -> None:
    expected = _settings.team_access_pin.strip()
    if not expected:
        return
    provided = pin or request.headers.get("X-Team-Pin") or request.cookies.get("team_pin")
    if provided != expected:
        raise HTTPException(status_code=401, detail="Invalid Team PIN")


class SeedPayload(BaseModel):
    urls_text: str
    keep_path: Optional[bool] = None


class BatchClaimPayload(BaseModel):
    member: str
    size: int = 20


class StatusUpdatePayload(BaseModel):
    ids: list[int]
    status: CandidateStatus


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "team_name": "Hitogiri",
            "team_code": "CWGTTQ",
            "profile": _settings.resolved_profile,
            "llm_mode": _settings.llm_model
            if _settings.llm_api_key.strip()
            else "HEURISTIC_FALLBACK",
            "pin_required": bool(_settings.team_access_pin.strip()),
        },
    )


@app.get("/api/stats", dependencies=[Depends(verify_pin)])
async def api_stats():
    stats = await _storage.get_stats()
    return {
        "stats": stats,
        "profile": _settings.resolved_profile,
        "llm_enabled": bool(_settings.llm_api_key.strip()),
        "llm_model": _settings.llm_model,
    }


@app.post("/api/seeds", dependencies=[Depends(verify_pin)])
async def api_add_seeds(payload: SeedPayload):
    added = 0
    duplicates = 0
    invalid: list[dict[str, str]] = []
    shared = _keywords.get("shared_hosting_domains")
    hijack_tlds = _keywords.get("hijack_target_tlds")

    for line in payload.urls_text.splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        prelim = canonicalize_imphnen(raw, keep_path=True)
        if not prelim.valid:
            invalid.append({"url": raw, "reason": prelim.reason})
            continue
        keep_p = (
            payload.keep_path
            if payload.keep_path is not None
            else should_preserve_path(prelim.host, shared, hijack_tlds)
        )
        canon = canonicalize_imphnen(raw, keep_path=keep_p)
        if not canon.valid:
            invalid.append({"url": raw, "reason": canon.reason})
            continue
        ok = await _storage.add_candidate(
            canonical_key=canon.canonical_key,
            submit_url=canon.submit_url,
            host=canon.host,
            source="manual_seed",
            depth=0,
        )
        if ok:
            added += 1
        else:
            duplicates += 1

    return {
        "added": added,
        "duplicates": duplicates,
        "invalid_count": len(invalid),
        "invalid_samples": invalid[:10],
    }


@app.post("/api/batch/claim", dependencies=[Depends(verify_pin)])
async def api_claim_batch(payload: BatchClaimPayload):
    member = payload.member.strip()[:40] or "anggota-1"
    size = max(1, min(20, payload.size))
    items = await _storage.claim_bulk_batch(
        member_name=member,
        batch_size=size,
        lock_ttl_minutes=_settings.batch_lock_ttl_minutes,
    )
    return {
        "member": member,
        "count": len(items),
        "bulk_text": "\n".join(item.submit_url for item in items),
        "items": [item.model_dump() for item in items],
    }


@app.post("/api/batch/release", dependencies=[Depends(verify_pin)])
async def api_release_batch(payload: BatchClaimPayload):
    released = await _storage.release_member_locks(payload.member.strip()[:40])
    return {"released": released}


@app.get("/api/queue/{status_name}", dependencies=[Depends(verify_pin)])
async def api_list_queue(status_name: str, limit: int = Query(default=50, le=200)):
    try:
        status = CandidateStatus(status_name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Unknown status") from exc
    items = await _storage.list_by_status(status, limit=limit)
    return {"items": [item.model_dump() for item in items]}


@app.post("/api/status", dependencies=[Depends(verify_pin)])
async def api_update_status(payload: StatusUpdatePayload):
    updated = await _storage.set_status_many(payload.ids, payload.status)
    return {"updated": updated}


@app.post("/api/review/bulk-approve", dependencies=[Depends(verify_pin)])
async def api_bulk_approve_review(min_confidence: int = Query(default=75, ge=60, le=95)):
    promoted = await _storage.bulk_approve_review(min_confidence=min_confidence)
    return {"promoted": promoted}


@app.post("/api/review/requeue", dependencies=[Depends(verify_pin)])
async def api_requeue_review():
    requeued = await _storage.requeue_review_to_pending()
    return {"requeued": requeued}


@app.get("/api/export.csv", dependencies=[Depends(verify_pin)])
async def api_export_csv():
    rows = await _storage.export_all(
        [
            CandidateStatus.READY_BULK_20,
            CandidateStatus.READY_SINGLE_NOTE,
            CandidateStatus.SUBMITTED,
        ]
    )
    buf = io.StringIO()
    fields = [
        "id",
        "canonical_key",
        "submit_url",
        "status",
        "category",
        "confidence",
        "short_note_140",
        "source",
        "title",
        "created_at",
    ]
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=websweep_hitogiri.csv"},
    )


@app.get("/api/export.json", dependencies=[Depends(verify_pin)])
async def api_export_json():
    rows = await _storage.export_all()
    return JSONResponse(content={"team": "Hitogiri (CWGTTQ)", "total": len(rows), "records": rows})


class DossierRequest(BaseModel):
    seed_domain: str
    abuse_target: str = ""
    abuse_ref_id: str = ""


def _safe_dossier_dir(seed_domain: str) -> Path:
    safe = "".join(ch for ch in seed_domain.lower() if ch.isalnum() or ch in ".-_")
    if not safe or ".." in safe:
        raise HTTPException(status_code=400, detail="Invalid seed_domain")
    return _settings.data_dir / "dossiers" / safe


@app.post("/api/dossier/generate", dependencies=[Depends(verify_pin)])
async def api_generate_dossier(payload: DossierRequest):
    canon = canonicalize_imphnen(payload.seed_domain, keep_path=False)
    if not canon.valid:
        raise HTTPException(status_code=400, detail=f"Invalid seed_domain: {canon.reason}")
    ev = await collect_passive_evidence(
        canon.host,
        _settings,
        _keywords,
        abuse_target=payload.abuse_target,
        abuse_ref_id=payload.abuse_ref_id,
    )
    out_dir = _safe_dossier_dir(ev.seed_domain)
    result = build_claims_and_pdf(ev, _settings, out_dir)
    return result


@app.get("/api/dossier/{seed_domain}/claims.json", dependencies=[Depends(verify_pin)])
async def api_download_claims(seed_domain: str):
    path = _safe_dossier_dir(seed_domain) / "claims.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail="claims.json not generated yet")
    return FileResponse(path, media_type="application/json", filename=f"{seed_domain}-claims.json")


@app.get("/api/dossier/{seed_domain}/dossier.pdf", dependencies=[Depends(verify_pin)])
async def api_download_pdf(seed_domain: str):
    path = _safe_dossier_dir(seed_domain) / "dossier.pdf"
    if not path.exists():
        raise HTTPException(status_code=404, detail="dossier.pdf not generated yet")
    return FileResponse(path, media_type="application/pdf", filename=f"{seed_domain}-dossier.pdf")


def cli() -> None:
    uvicorn.run(
        "websweep.web.app:app",
        host=_settings.web_host,
        port=_settings.web_port,
        log_level="info",
    )


if __name__ == "__main__":
    cli()
