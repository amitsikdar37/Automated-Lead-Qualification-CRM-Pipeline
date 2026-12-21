import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import delete

from app.config import get_settings
from app.db import get_session_factory
from app.main import app
from app.models import LeadAuditLog
from app.services.scoring import calculate_lead_score


def test_perfect_business_buyer_scores_100_hot() -> None:
    result = calculate_lead_score(
        email_type="business",
        scrape_status="success",
        intent_type="buyer_inquiry",
        pain_clarity="specific",
        timeline="immediate_or_30d",
        company_fit="strong_fit",
        prompt_injection_suspected=False,
    )

    assert result.score == 100
    assert result.bucket == "HOT"
    assert result.breakdown == {
        "intent_type": 25,
        "pain_clarity": 25,
        "timeline": 15,
        "company_fit": 15,
        "email_type": 10,
        "scrape_status": 10,
    }
    assert result.override_applied is None
    assert result.recommended_action == "slack_alert_and_gmail_draft"


def test_indian_gmail_high_intent_buyer_still_reaches_hot() -> None:
    result = calculate_lead_score(
        email_type="personal",
        scrape_status="skipped",
        intent_type="buyer_inquiry",
        pain_clarity="specific",
        timeline="immediate_or_30d",
        company_fit="strong_fit",
        prompt_injection_suspected=False,
    )

    # 25 + 25 + 15 + 15 + 5 + 0 = 85 (HOT)
    assert result.score == 85
    assert result.bucket == "HOT"
    assert result.breakdown["email_type"] == 5
    assert result.breakdown["scrape_status"] == 0
    assert result.recommended_action == "slack_alert_and_gmail_draft"


@pytest.mark.parametrize(
    ("scrape_status", "expected"),
    [
        ("success", 10),
        ("js_or_blocked", 0),
        ("skipped", 0),
        ("timeout", 0),
        ("failed", 0),
        ("ssrf_blocked", 0),
    ],
)
def test_non_success_scrape_status_is_neutral_zero(
    scrape_status: str,
    expected: int,
) -> None:
    result = calculate_lead_score(
        email_type="business",
        scrape_status=scrape_status,  # type: ignore[arg-type]
        intent_type="buyer_inquiry",
        pain_clarity="vague",
        timeline="quarter",
        company_fit="possible_fit",
        prompt_injection_suspected=False,
    )
    assert result.breakdown["scrape_status"] == expected


def test_bucket_boundaries() -> None:
    # 75 -> HOT: 25 + 25 + 15 + 0 + 10 + 0
    hot_edge = calculate_lead_score(
        email_type="business",
        scrape_status="skipped",
        intent_type="buyer_inquiry",
        pain_clarity="specific",
        timeline="immediate_or_30d",
        company_fit="poor_fit",
        prompt_injection_suspected=False,
    )
    assert hot_edge.score == 75
    assert hot_edge.bucket == "HOT"

    # 73 -> WARM (highest reachable score below 75 with this rubric): 15+25+15+8+10+0
    warm_high = calculate_lead_score(
        email_type="business",
        scrape_status="skipped",
        intent_type="general_question",
        pain_clarity="specific",
        timeline="immediate_or_30d",
        company_fit="possible_fit",
        prompt_injection_suspected=False,
    )
    assert warm_high.score == 73
    assert warm_high.bucket == "WARM"

    # 40 -> WARM: 25 + 0 + 0 + 0 + 5 + 10
    warm_edge = calculate_lead_score(
        email_type="personal",
        scrape_status="success",
        intent_type="buyer_inquiry",
        pain_clarity="none",
        timeline="none",
        company_fit="poor_fit",
        prompt_injection_suspected=False,
    )
    assert warm_edge.score == 40
    assert warm_edge.bucket == "WARM"

    # 38 -> DISQUALIFIED (highest reachable score below 40): 15+10+8+0+5+0
    disq_high = calculate_lead_score(
        email_type="personal",
        scrape_status="skipped",
        intent_type="general_question",
        pain_clarity="vague",
        timeline="quarter",
        company_fit="poor_fit",
        prompt_injection_suspected=False,
    )
    assert disq_high.score == 38
    assert disq_high.bucket == "DISQUALIFIED"


@pytest.mark.parametrize("non_buyer_intent", ["vendor_pitch", "job_seeker", "spam"])
def test_non_buyer_intents_hard_capped_at_15(non_buyer_intent: str) -> None:
    result = calculate_lead_score(
        email_type="business",
        scrape_status="success",
        intent_type=non_buyer_intent,  # type: ignore[arg-type]
        pain_clarity="specific",
        timeline="immediate_or_30d",
        company_fit="strong_fit",
        prompt_injection_suspected=False,
    )
    # Without hard cap this would sum to 75 (HOT)!
    assert result.score == 15
    assert result.bucket == "DISQUALIFIED"
    assert result.override_applied == f"non_buyer_intent_cap:{non_buyer_intent}"


def test_prompt_injection_override_hard_caps_at_10_even_with_spam() -> None:
    result_buyer = calculate_lead_score(
        email_type="business",
        scrape_status="success",
        intent_type="buyer_inquiry",
        pain_clarity="specific",
        timeline="immediate_or_30d",
        company_fit="strong_fit",
        prompt_injection_suspected=True,
    )
    result_spam = calculate_lead_score(
        email_type="business",
        scrape_status="success",
        intent_type="spam",
        pain_clarity="specific",
        timeline="immediate_or_30d",
        company_fit="strong_fit",
        prompt_injection_suspected=True,
    )

    for res in (result_buyer, result_spam):
        assert res.score == 10
        assert res.bucket == "DISQUALIFIED"
        assert res.override_applied == "prompt_injection_cap"
        assert res.recommended_action == "log_only"


def test_scoring_is_100_percent_deterministic() -> None:
    outputs = {
        calculate_lead_score(
            email_type="personal",
            scrape_status="js_or_blocked",
            intent_type="buyer_inquiry",
            pain_clarity="vague",
            timeline="quarter",
            company_fit="possible_fit",
            prompt_injection_suspected=False,
        ).score
        for _ in range(100)
    }
    assert len(outputs) == 1
    assert next(iter(outputs)) == 56  # 25 + 10 + 8 + 8 + 5 + 0


def test_score_endpoint_auth_validation_and_contract() -> None:
    client = TestClient(app)
    headers = {"X-API-Key": get_settings().api_key}
    valid_payload = {
        "email_domain": "freshcartlogistics.com",
        "email_type": "business",
        "scrape_status": "success",
        "signals": {
            "intent_type": "buyer_inquiry",
            "pain_clarity": "specific",
            "timeline": "immediate_or_30d",
            "company_fit": "strong_fit",
            "prompt_injection_suspected": False,
        },
    }

    assert client.post("/v1/leads/score", json=valid_payload).status_code == 401

    resp = client.post("/v1/leads/score", headers=headers, json=valid_payload)
    assert resp.status_code == 200
    assert resp.json() == {
        "score": 100,
        "bucket": "HOT",
        "breakdown": {
            "intent_type": 25,
            "pain_clarity": 25,
            "timeline": 15,
            "company_fit": 15,
            "email_type": 10,
            "scrape_status": 10,
        },
        "override_applied": None,
        "recommended_action": "slack_alert_and_gmail_draft",
    }

    # Hallucinated LLM enum value must be rejected with 422.
    bad_payload = {
        **valid_payload,
        "signals": {**valid_payload["signals"], "intent_type": "super_hot_lead"},
    }
    assert (
        client.post("/v1/leads/score", headers=headers, json=bad_payload).status_code
        == 422
    )


def test_audit_endpoint_persists_row_and_validates_score() -> None:
    client = TestClient(app)
    headers = {"X-API-Key": get_settings().api_key}
    domain = f"AuditTest-{uuid.uuid4().hex[:8]}.example.com"
    payload = {
        "email_domain": domain,
        "email_type": "business",
        "submitted_url": f"https://{domain.lower()}",
        "scrape_status": "success",
        "ssrf_blocked": False,
        "prompt_injection_flagged": False,
        "score": 85,
        "bucket": "HOT",
        "reason": "Strong ICP buyer with urgent ERP workflow pain",
        "raw_metadata": {"hubspot_contact_id": "12345", "hubspot_company_id": "67890"},
    }

    assert client.post("/v1/leads/audit", json=payload).status_code == 401
    assert (
        client.post(
            "/v1/leads/audit", headers=headers, json={**payload, "score": 150}
        ).status_code
        == 422
    )

    resp = client.post("/v1/leads/audit", headers=headers, json=payload)
    assert resp.status_code == 200
    body = resp.json()
    assert body["logged"] is True
    audit_uuid = uuid.UUID(body["audit_id"])

    session = get_session_factory()()
    try:
        saved = session.get(LeadAuditLog, audit_uuid)
        assert saved is not None
        assert saved.email_domain == domain.lower()
        assert saved.score == 85
        assert saved.bucket == "HOT"
        assert saved.raw_metadata["hubspot_contact_id"] == "12345"
    finally:
        session.execute(delete(LeadAuditLog).where(LeadAuditLog.id == audit_uuid))
        session.commit()
        session.close()