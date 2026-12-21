from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib

from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.models import IdempotencyKey

DEFAULT_TTL_MINUTES = 10


@dataclass(frozen=True)
class IdempotencyResult:
    fingerprint: str
    is_duplicate: bool


def compute_fingerprint(email: str, message: str) -> str:
    """Compute SHA-256 of normalized email + first 200 chars of trimmed message."""
    payload = f"{email.lower().strip()}|{message.strip()[:200]}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def check_and_register_idempotency(
    db: Session,
    email: str,
    message: str,
    ttl_minutes: int = DEFAULT_TTL_MINUTES,
    now: datetime | None = None,
) -> IdempotencyResult:
    """Atomically register a submission fingerprint for a 10-minute TTL window.

    Returns is_duplicate=True if an unexpired identical submission already exists.
    """
    current_time = now or datetime.now(timezone.utc)
    expires_at = current_time + timedelta(minutes=ttl_minutes)
    fingerprint = compute_fingerprint(email, message)

    # Remove expired rows first so a genuine re-submission after 10 min is allowed
    # AND the idempotency_keys table stays self-cleaning.
    db.execute(delete(IdempotencyKey).where(IdempotencyKey.expires_at <= current_time))

    # Atomic Postgres UPSERT-skip: guarantees only ONE winner even when two
    # double-click requests arrive at the exact same millisecond.
    stmt = (
        insert(IdempotencyKey)
        .values(
            fingerprint=fingerprint,
            created_at=current_time,
            expires_at=expires_at,
        )
        .on_conflict_do_nothing(index_elements=[IdempotencyKey.fingerprint])
        .returning(IdempotencyKey.id)
    )
    inserted_id = db.execute(stmt).scalar_one_or_none()
    db.commit()

    return IdempotencyResult(
        fingerprint=fingerprint,
        is_duplicate=(inserted_id is None),
    )