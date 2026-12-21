from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import uuid

from sqlalchemy import delete

from app.db import get_session_factory
from app.models import IdempotencyKey
from app.services.idempotency import (
    check_and_register_idempotency,
    compute_fingerprint,
)


def _cleanup_fingerprint(fingerprint: str) -> None:
    session = get_session_factory()()
    try:
        session.execute(
            delete(IdempotencyKey).where(IdempotencyKey.fingerprint == fingerprint)
        )
        session.commit()
    finally:
        session.close()


def test_compute_fingerprint_normalizes_and_is_sha256() -> None:
    fp1 = compute_fingerprint("Ananya@FreshCart.COM", "  Need ERP automation  ")
    fp2 = compute_fingerprint("  ananya@freshcart.com ", "Need ERP automation")

    assert fp1 == fp2
    assert len(fp1) == 64


def test_compute_fingerprint_differs_by_email() -> None:
    fp1 = compute_fingerprint("alice@acme.com", "Hi, I need automation")
    fp2 = compute_fingerprint("bob@acme.com", "Hi, I need automation")

    assert fp1 != fp2


def test_compute_fingerprint_truncates_message_at_200_chars() -> None:
    prefix = "A" * 200
    fp1 = compute_fingerprint("ananya@freshcart.com", prefix + " first tail")
    fp2 = compute_fingerprint("ananya@freshcart.com", prefix + " different tail")

    assert fp1 == fp2


def test_duplicate_burst_blocked_within_10_minutes() -> None:
    email = f"burst-{uuid.uuid4().hex}@freshcartlogistics.com"
    message = "We have 45 warehouse staff and need invoice automation."
    fp = compute_fingerprint(email, message)
    base_time = datetime.now(timezone.utc)
    session = get_session_factory()()

    try:
        first = check_and_register_idempotency(session, email, message, now=base_time)
        second = check_and_register_idempotency(
            session,
            f"  {email.upper()}  ",
            message,
            now=base_time + timedelta(minutes=2),
        )
        assert first.is_duplicate is False
        assert second.is_duplicate is True
    finally:
        session.close()
        _cleanup_fingerprint(fp)


def test_same_submission_allowed_after_ttl_expires() -> None:
    email = f"expiry-{uuid.uuid4().hex}@freshcartlogistics.com"
    message = "Checking back in about our ERP integration."
    fp = compute_fingerprint(email, message)
    base_time = datetime.now(timezone.utc)
    session = get_session_factory()()

    try:
        first = check_and_register_idempotency(session, email, message, now=base_time)
        after_ttl = check_and_register_idempotency(
            session,
            email,
            message,
            now=base_time + timedelta(minutes=11),
        )
        assert first.is_duplicate is False
        assert after_ttl.is_duplicate is False
    finally:
        session.close()
        _cleanup_fingerprint(fp)


def test_concurrent_double_submit_allows_only_one_winner() -> None:
    email = f"race-{uuid.uuid4().hex}@freshcartlogistics.com"
    message = "Double click race test message."
    fp = compute_fingerprint(email, message)
    base_time = datetime.now(timezone.utc)

    def _submit() -> bool:
        session = get_session_factory()()
        try:
            return check_and_register_idempotency(
                session, email, message, now=base_time
            ).is_duplicate
        finally:
            session.close()

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: _submit(), range(2)))

        # Exactly one False (accepted) and one True (blocked duplicate)
        assert sorted(results) == [False, True]
    finally:
        _cleanup_fingerprint(fp)
        