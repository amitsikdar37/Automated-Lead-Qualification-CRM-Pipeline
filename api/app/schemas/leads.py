from typing import Literal

from pydantic import BaseModel, Field

EmailType = Literal["business", "personal", "disposable", "invalid"]
ScrapeStatus = Literal[
    "success", "js_or_blocked", "ssrf_blocked", "timeout", "skipped", "failed"
]
EnrichStatus = Literal["ok", "duplicate", "blocked"]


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