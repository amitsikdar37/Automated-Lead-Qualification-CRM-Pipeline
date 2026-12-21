import asyncio
import re
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import LeadAuditLog
from app.schemas.leads import (
    EmailInfo,
    EnrichmentInfo,
    LeadAuditRequest,
    LeadAuditResponse,
    SafeEnrichRequest,
    SafeEnrichResponse,
    ScoreBreakdown,
    ScoreLeadRequest,
    ScoreLeadResponse,
)
from app.services.email_validator import validate_email
from app.services.idempotency import check_and_register_idempotency
from app.services.scoring import calculate_lead_score
from app.services.ssrf_scraper import scrape_url

router = APIRouter(prefix="/v1/leads", tags=["leads"])

MAX_MESSAGE_CHARS = 2_000
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _sanitize_message(raw_message: str) -> str:
    """Strip unsafe control characters, trim, and cap message at 2,000 chars."""
    cleaned = _CONTROL_CHARS_RE.sub("", raw_message).strip()
    return cleaned[:MAX_MESSAGE_CHARS]


def _write_audit_log(
    db: Session,
    *,
    email_domain: str,
    email_type: str,
    submitted_url: str | None,
    scrape_status: str,
    ssrf_blocked: bool,
    prompt_injection_flagged: bool,
    bucket: str,
    reason: str | None,
    score: int | None = None,
    raw_metadata: dict[str, Any] | None = None,
) -> str:
    record = LeadAuditLog(
        email_domain=(email_domain or "unknown").strip().lower(),
        email_type=email_type,
        submitted_url=submitted_url,
        scrape_status=scrape_status,
        ssrf_blocked=ssrf_blocked,
        prompt_injection_flagged=prompt_injection_flagged,
        score=score,
        bucket=bucket,
        reason=reason,
        raw_metadata=raw_metadata or {},
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return str(record.id)


@router.post("/safe-enrich", response_model=SafeEnrichResponse)
async def safe_enrich_lead(
    payload: SafeEnrichRequest,
    db: Session = Depends(get_db),
) -> SafeEnrichResponse:
    """Validate email, deduplicate bursts, and safely scrape company website."""
    sanitized_message = _sanitize_message(payload.message)
    raw_website = (payload.website or "").strip() or None

    # 1. Email validation (off the event loop because dnspython is synchronous).
    email_result = await asyncio.to_thread(validate_email, payload.email)
    email_info = EmailInfo(
        normalized_email=email_result.normalized_email,
        domain=email_result.domain,
        email_type=email_result.email_type,
        has_mx_record=email_result.has_mx_record,
    )

    if (
        email_result.email_type in ("invalid", "disposable")
        or not email_result.has_mx_record
    ):
        reason = email_result.reason or "Email validation failed"
        _write_audit_log(
            db,
            email_domain=email_result.domain,
            email_type=email_result.email_type,
            submitted_url=raw_website,
            scrape_status="skipped",
            ssrf_blocked=False,
            prompt_injection_flagged=False,
            bucket="BLOCKED",
            reason=reason,
        )
        return SafeEnrichResponse(
            status="blocked",
            block_reason=reason,
            is_duplicate=False,
            email_info=email_info,
            enrichment=EnrichmentInfo(target_url=None, scrape_status="skipped"),
            sanitized_message=sanitized_message,
        )

    # 2. Burst deduplication (10-minute SHA-256 window in Postgres).
    idempotency = check_and_register_idempotency(
        db,
        email_result.normalized_email,
        sanitized_message,
    )
    if idempotency.is_duplicate:
        reason = "Duplicate submission within 10-minute window"
        _write_audit_log(
            db,
            email_domain=email_result.domain,
            email_type=email_result.email_type,
            submitted_url=raw_website,
            scrape_status="skipped",
            ssrf_blocked=False,
            prompt_injection_flagged=False,
            bucket="DUPLICATE",
            reason=reason,
        )
        return SafeEnrichResponse(
            status="duplicate",
            block_reason=reason,
            is_duplicate=True,
            email_info=email_info,
            enrichment=EnrichmentInfo(target_url=None, scrape_status="skipped"),
            sanitized_message=sanitized_message,
        )

    # 3. Pick target URL (explicit website OR infer https://{domain} ONLY for business email).
    target_url: str | None = raw_website
    if target_url is None and email_result.email_type == "business":
        target_url = f"https://{email_result.domain}"

    if target_url is None:
        return SafeEnrichResponse(
            status="ok",
            block_reason=None,
            is_duplicate=False,
            email_info=email_info,
            enrichment=EnrichmentInfo(target_url=None, scrape_status="skipped"),
            sanitized_message=sanitized_message,
        )

    # 4. Safe SSRF-guarded fetch + hidden-DOM sanitization.
    scrape_result = await scrape_url(target_url)
    enrichment = EnrichmentInfo(
        target_url=scrape_result.target_url,
        scrape_status=scrape_result.scrape_status,
        ssrf_blocked=scrape_result.ssrf_blocked,
        page_title=scrape_result.page_title,
        company_text=scrape_result.company_text,
        security_warnings=scrape_result.security_warnings,
    )

    if scrape_result.ssrf_blocked:
        reason = scrape_result.error_reason or "SSRF protection blocked target URL"
        _write_audit_log(
            db,
            email_domain=email_result.domain,
            email_type=email_result.email_type,
            submitted_url=raw_website or target_url,
            scrape_status="ssrf_blocked",
            ssrf_blocked=True,
            prompt_injection_flagged=bool(scrape_result.security_warnings),
            bucket="BLOCKED",
            reason=reason,
        )
        return SafeEnrichResponse(
            status="blocked",
            block_reason=reason,
            is_duplicate=False,
            email_info=email_info,
            enrichment=enrichment,
            sanitized_message=sanitized_message,
        )

    return SafeEnrichResponse(
        status="ok",
        block_reason=None,
        is_duplicate=False,
        email_info=email_info,
        enrichment=enrichment,
        sanitized_message=sanitized_message,
    )


@router.post("/score", response_model=ScoreLeadResponse)
def score_lead(payload: ScoreLeadRequest) -> ScoreLeadResponse:
    """Compute a pure deterministic 0-100 lead score from LLM-extracted signals."""
    result = calculate_lead_score(
        email_type=payload.email_type,
        scrape_status=payload.scrape_status,
        intent_type=payload.signals.intent_type,
        pain_clarity=payload.signals.pain_clarity,
        timeline=payload.signals.timeline,
        company_fit=payload.signals.company_fit,
        prompt_injection_suspected=payload.signals.prompt_injection_suspected,
    )
    return ScoreLeadResponse(
        score=result.score,
        bucket=result.bucket,
        breakdown=ScoreBreakdown(**result.breakdown),
        override_applied=result.override_applied,
        recommended_action=result.recommended_action,
    )


@router.post("/audit", response_model=LeadAuditResponse)
def audit_lead(
    payload: LeadAuditRequest,
    db: Session = Depends(get_db),
) -> LeadAuditResponse:
    """Persist the final pipeline outcome (score, bucket, HubSpot IDs) in Postgres."""
    audit_id = _write_audit_log(
        db,
        email_domain=payload.email_domain,
        email_type=payload.email_type,
        submitted_url=payload.submitted_url,
        scrape_status=payload.scrape_status,
        ssrf_blocked=payload.ssrf_blocked,
        prompt_injection_flagged=payload.prompt_injection_flagged,
        score=payload.score,
        bucket=payload.bucket,
        reason=payload.reason,
        raw_metadata=payload.raw_metadata,
    )
    return LeadAuditResponse(logged=True, audit_id=audit_id)