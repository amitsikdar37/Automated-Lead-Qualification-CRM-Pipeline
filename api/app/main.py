import json
import logging
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db, init_db
from app.routers.leads import router as leads_router


class JsonFormatter(logging.Formatter):
    """Formats log records as single-line structured JSON."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra_fields = getattr(record, "extra_fields", None)
        if isinstance(extra_fields, dict):
            payload.update(extra_fields)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload)


def configure_logging() -> logging.Logger:
    """Configure root logger for structured JSON output without duplicate handlers."""
    settings = get_settings()
    root_logger = logging.getLogger()
    root_logger.setLevel(settings.log_level.upper())

    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonFormatter())
        root_logger.addHandler(handler)
    else:
        for handler in root_logger.handlers:
            handler.setFormatter(JsonFormatter())

    return logging.getLogger("lead_guardrails")


logger = configure_logging()


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Initialize database schema on startup."""
    logger.info("Starting Lead Guardrails API")
    init_db()
    logger.info("Database tables verified")
    yield
    logger.info("Shutting down Lead Guardrails API")


app = FastAPI(
    title="Automated Lead Qualification & Guardrails API",
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(leads_router)

def _is_protected_path(path: str) -> bool:
    """All /v1 and /v1/* routes require API key authentication."""
    return path == "/v1" or path.startswith("/v1/")


@app.middleware("http")
async def api_key_auth_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Enforce constant-time X-API-Key verification on /v1/* endpoints."""
    if _is_protected_path(request.url.path):
        expected_key = get_settings().api_key
        provided_key = request.headers.get("X-API-Key")

        # Encode to UTF-8 bytes so non-ASCII headers never trigger a TypeError (500).
        if not provided_key or not secrets.compare_digest(
            provided_key.encode("utf-8"),
            expected_key.encode("utf-8"),
        ):
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid or missing API key"},
            )

    return await call_next(request)


# Registered AFTER api_key_auth_middleware so it runs OUTERMOST and logs 401s too.
# Never logs request headers or raw API keys.
@app.middleware("http")
async def request_logging_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Emit one structured JSON log per request without leaking sensitive headers."""
    start = time.perf_counter()
    response = await call_next(request)
    duration_ms = round((time.perf_counter() - start) * 1000, 2)

    logger.info(
        "http_request",
        extra={
            "extra_fields": {
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
            }
        },
    )
    return response


@app.get("/health", tags=["system"])
def health_check(db: Session = Depends(get_db)) -> JSONResponse:
    """Public health check that verifies live PostgreSQL connectivity."""
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        logger.exception("Database connectivity check failed")
        return JSONResponse(
            status_code=503,
            content={"status": "error", "database": "unavailable"},
        )

    return JSONResponse(
        status_code=200,
        content={"status": "ok", "database": "connected"},
    )