from collections.abc import Generator

from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.db import get_db
from app.main import app


class _FailingSession:
    """Minimal fake DB session that raises a SQLAlchemy error on execute()."""

    def execute(self, *_args: object, **_kwargs: object) -> None:
        raise OperationalError("SELECT 1", {}, Exception("connection refused"))


def _override_failing_db() -> Generator[_FailingSession, None, None]:
    yield _FailingSession()


def test_health_is_public_and_ok() -> None:
    """GET /health must work without X-API-Key and verify DB connectivity."""
    client = TestClient(app)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "connected"}


def test_health_returns_503_when_db_down() -> None:
    """GET /health must return 503 without leaking secrets when DB fails."""
    app.dependency_overrides[get_db] = _override_failing_db
    try:
        client = TestClient(app)
        response = client.get("/health")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 503
    assert response.json() == {"status": "error", "database": "unavailable"}


def test_v1_rejects_missing_api_key() -> None:
    client = TestClient(app)
    response = client.post("/v1/leads/safe-enrich", json={})
    assert response.status_code == 401
    assert response.json() == {"detail": "Invalid or missing API key"}


def test_v1_rejects_wrong_api_key() -> None:
    client = TestClient(app)
    response = client.post(
        "/v1/leads/safe-enrich",
        headers={"X-API-Key": "definitely-the-wrong-key"},
        json={},
    )
    assert response.status_code == 401


def test_v1_rejects_empty_api_key() -> None:
    client = TestClient(app)
    response = client.post(
        "/v1/leads/safe-enrich",
        headers={"X-API-Key": ""},
        json={},
    )
    assert response.status_code == 401

def test_v1_rejects_non_ascii_api_key_without_500() -> None:
    client = TestClient(app)
    response = client.post(
        "/v1/leads/safe-enrich",
        # Send raw latin-1 bytes so httpx doesn't block it client-side;
        # Starlette decodes 0xe9 into "é", actually hitting our server middleware.
        headers={"X-API-Key": "héllo-invalid-key".encode("latin-1")},
        json={},
    )
    assert response.status_code == 401


def test_v1_accepts_valid_api_key() -> None:
    """With the valid key, middleware lets the request through to validation (422)."""
    from app.config import get_settings

    client = TestClient(app)
    response = client.post(
        "/v1/leads/safe-enrich",
        headers={"X-API-Key": get_settings().api_key},
        json={},
    )
    # 422 (missing required "email" field) proves auth succeeded and did NOT return 401.
    assert response.status_code == 422