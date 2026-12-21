from dataclasses import dataclass
from typing import Literal

IntentType = Literal[
    "buyer_inquiry", "general_question", "vendor_pitch", "job_seeker", "spam"
]
PainClarity = Literal["specific", "vague", "none"]
Timeline = Literal["immediate_or_30d", "quarter", "none"]
CompanyFit = Literal["strong_fit", "possible_fit", "poor_fit"]
EmailType = Literal["business", "personal", "disposable", "invalid"]
ScrapeStatus = Literal[
    "success", "js_or_blocked", "ssrf_blocked", "timeout", "skipped", "failed"
]
BucketType = Literal["HOT", "WARM", "DISQUALIFIED"]

_INTENT_POINTS: dict[IntentType, int] = {
    "buyer_inquiry": 25,
    "general_question": 15,
    "vendor_pitch": 0,
    "job_seeker": 0,
    "spam": 0,
}
_NON_BUYER_INTENTS = frozenset({"vendor_pitch", "job_seeker", "spam"})

_PAIN_POINTS: dict[PainClarity, int] = {
    "specific": 25,
    "vague": 10,
    "none": 0,
}
_TIMELINE_POINTS: dict[Timeline, int] = {
    "immediate_or_30d": 15,
    "quarter": 8,
    "none": 0,
}
_COMPANY_FIT_POINTS: dict[CompanyFit, int] = {
    "strong_fit": 15,
    "possible_fit": 8,
    "poor_fit": 0,
}
_EMAIL_TYPE_POINTS: dict[EmailType, int] = {
    "business": 10,
    # Intentionally non-punitive so Indian SMB founders on Gmail can still hit HOT.
    "personal": 5,
    "disposable": 0,
    "invalid": 0,
}

HOT_THRESHOLD = 75
WARM_THRESHOLD = 40
PROMPT_INJECTION_CAP = 10
NON_BUYER_CAP = 15

_BUCKET_ACTIONS: dict[BucketType, str] = {
    "HOT": "slack_alert_and_gmail_draft",
    "WARM": "hubspot_upsert_and_nurture",
    "DISQUALIFIED": "log_only",
}


@dataclass(frozen=True)
class ScoreResult:
    score: int
    bucket: BucketType
    breakdown: dict[str, int]
    override_applied: str | None
    recommended_action: str


def calculate_lead_score(
    *,
    email_type: EmailType,
    scrape_status: ScrapeStatus,
    intent_type: IntentType,
    pain_clarity: PainClarity,
    timeline: Timeline,
    company_fit: CompanyFit,
    prompt_injection_suspected: bool,
) -> ScoreResult:
    """Pure deterministic 0-100 lead scoring rubric (no LLM, no I/O, no randomness)."""
    breakdown = {
        "intent_type": _INTENT_POINTS[intent_type],
        "pain_clarity": _PAIN_POINTS[pain_clarity],
        "timeline": _TIMELINE_POINTS[timeline],
        "company_fit": _COMPANY_FIT_POINTS[company_fit],
        "email_type": _EMAIL_TYPE_POINTS[email_type],
        # Neutral (0) when blocked/skipped/timeout/failed — never penalize bot-blocked sites.
        "scrape_status": 10 if scrape_status == "success" else 0,
    }

    total_score = sum(breakdown.values())
    override_applied: str | None = None

    # Apply the stricter security cap first so prompt injection ALWAYS wins over intent cap.
    if prompt_injection_suspected:
        total_score = min(total_score, PROMPT_INJECTION_CAP)
        override_applied = "prompt_injection_cap"
        bucket: BucketType = "DISQUALIFIED"
    else:
        if intent_type in _NON_BUYER_INTENTS:
            total_score = min(total_score, NON_BUYER_CAP)
            override_applied = f"non_buyer_intent_cap:{intent_type}"

        if total_score >= HOT_THRESHOLD:
            bucket = "HOT"
        elif total_score >= WARM_THRESHOLD:
            bucket = "WARM"
        else:
            bucket = "DISQUALIFIED"

    return ScoreResult(
        score=total_score,
        bucket=bucket,
        breakdown=breakdown,
        override_applied=override_applied,
        recommended_action=_BUCKET_ACTIONS[bucket],
    )