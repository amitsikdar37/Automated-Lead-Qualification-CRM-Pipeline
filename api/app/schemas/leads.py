from typing import Any, Literal

from pydantic import BaseModel, Field

EmailType = Literal["business", "personal", "disposable", "invalid"]
ScrapeStatus = Literal[
    "success", "js_or_blocked", "ssrf_blocked", "timeout", "skipped", "failed"
]
EnrichStatus = Literal["ok", "duplicate", "blocked"]

IntentType = Literal[
    "buyer_inquiry", "general_question", "vendor_pitch", "job_seeker", "spam"
]
PainClarity = Literal["specific", "vague", "none"]
Timeline = Literal["immediate_or_30d", "quarter", "none"]
CompanyFit = Literal["strong_fit", "possible_fit", "poor_fit"]
ScoreBucket = Literal["HOT", "WARM", "DISQUALIFIED"]
AuditBucket = Literal["HOT", "WARM", "DISQUALIFIED", "BLOCKED", "DUPLICATE"]


class SafeEnrichRequest(BaseModel):
    """Input payload sent by n8n right after a form submission."""

    name: str = Field(default="", max_length=200)
    # Intentionally str (NOT EmailStr) so bad emails return 200 status="blocked"
    # and get logged to lead_audit_logs instead of failing with an unlogged 422.
    email: str = Field(max_length=320)
    website: str | None = Field(default=None, max_length=2048)
    message: str = Field(default="", max_length=10000)


class EmailInfo(BaseModel):
    normalized_email: str
    domain: str
    email_type: EmailType
    has_mx_record: bool


class EnrichmentInfo(BaseModel):
    target_url: str | None = None
    scrape_status: ScrapeStatus
    ssrf_blocked: bool = False
    page_title: str | None = None
    company_text: str = ""
    security_warnings: list[str] = Field(default_factory=list)


class SafeEnrichResponse(BaseModel):
    status: EnrichStatus
    block_reason: str | None = None
    is_duplicate: bool = False
    email_info: EmailInfo
    enrichment: EnrichmentInfo
    sanitized_message: str


class LeadSignals(BaseModel):
    """Structured signals extracted by Gemini inside n8n (strictly enum-validated)."""

    intent_type: IntentType
    pain_clarity: PainClarity
    timeline: Timeline
    company_fit: CompanyFit
    prompt_injection_suspected: bool = False


class ScoreLeadRequest(BaseModel):
    email_domain: str = Field(min_length=1, max_length=255)
    email_type: EmailType
    scrape_status: ScrapeStatus
    signals: LeadSignals


class ScoreBreakdown(BaseModel):
    intent_type: int
    pain_clarity: int
    timeline: int
    company_fit: int
    email_type: int
    scrape_status: int


class ScoreLeadResponse(BaseModel):
    score: int = Field(ge=0, le=100)
    bucket: ScoreBucket
    breakdown: ScoreBreakdown
    override_applied: str | None = None
    recommended_action: str


class LeadAuditRequest(BaseModel):
    """Final run outcome sent by n8n to persist in lead_audit_logs."""

    email_domain: str = Field(min_length=1, max_length=255)
    email_type: EmailType
    submitted_url: str | None = Field(default=None, max_length=2048)
    scrape_status: ScrapeStatus
    ssrf_blocked: bool = False
    prompt_injection_flagged: bool = False
    score: int | None = Field(default=None, ge=0, le=100)
    bucket: AuditBucket
    reason: str | None = Field(default=None, max_length=2000)
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class LeadAuditResponse(BaseModel):
    logged: Literal[True] = True
    audit_id: str