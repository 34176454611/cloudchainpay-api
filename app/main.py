import asyncio
import logging
from collections import defaultdict, deque
from datetime import UTC, datetime
from time import monotonic
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.routes.merchants import router as merchants_router
from app.api.routes.payment_intents import router as payment_intents_router
from app.api.routes.receipts import router as receipts_router
from app.core.config import get_settings
from app.db.session import engine, get_db
from app.models.merchant import Merchant
from app.models.payment_intent import PaymentIntent
from app.models.payment_verification import PaymentVerificationAttempt
from app.models.receipt import Receipt

logger = logging.getLogger("cloudchainpay.api")
settings = get_settings()
app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Merchant payment intent and blockchain payment evidence API.",
)
app.include_router(merchants_router, prefix=settings.api_prefix)
app.include_router(payment_intents_router, prefix=settings.api_prefix)
app.include_router(receipts_router, prefix=settings.api_prefix)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in settings.public_website_origins.split(",") if origin.strip()],
    allow_credentials=False,
    allow_methods=["GET", "OPTIONS"],
    allow_headers=["Accept"],
)

_rate_events: dict[str, deque[float]] = defaultdict(deque)
_rate_lock = asyncio.Lock()
_RATE_WINDOW_SECONDS = 60.0
_UNLIMITED_PATHS = {"/health", "/ready", "/docs", "/openapi.json", "/redoc"}


@app.middleware("http")
async def request_context_and_rate_limit(request: Request, call_next):
    supplied_id = request.headers.get(settings.request_id_header, "")
    request_id = supplied_id if 0 < len(supplied_id) <= 128 and supplied_id.isprintable() else str(uuid4())
    request.state.request_id = request_id

    if request.url.path not in _UNLIMITED_PATHS:
        client_ip = request.client.host if request.client else "unknown"
        now = monotonic()
        async with _rate_lock:
            events = _rate_events[client_ip]
            while events and events[0] <= now - _RATE_WINDOW_SECONDS:
                events.popleft()
            if len(events) >= settings.rate_limit_per_minute:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": {
                            "code": "RATE_LIMIT_EXCEEDED",
                            "message": "Too many requests. Retry after the rate-limit window.",
                            "request_id": request_id,
                        }
                    },
                    headers={
                        settings.request_id_header: request_id,
                        "Retry-After": str(int(_RATE_WINDOW_SECONDS)),
                        "Cache-Control": "no-store",
                        "X-Content-Type-Options": "nosniff",
                    },
                )
            events.append(now)
            if len(_rate_events) > 10000:
                cutoff = now - _RATE_WINDOW_SECONDS
                stale_keys = []
                for key, values in _rate_events.items():
                    while values and values[0] <= cutoff:
                        values.popleft()
                    if not values:
                        stale_keys.append(key)
                for key in stale_keys:
                    _rate_events.pop(key, None)

    response = await call_next(request)
    response.headers[settings.request_id_header] = request_id
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    detail = exc.detail if isinstance(exc.detail, dict) else {}
    code = detail.get("code", "HTTP_ERROR")
    message = detail.get("message", str(exc.detail) if isinstance(exc.detail, str) else "Request failed.")
    body = {"error": {"code": code, "message": message,
                      "request_id": getattr(request.state, "request_id", None)}}
    extra = {key: value for key, value in detail.items() if key not in {"code", "message"}}
    if extra:
        body["error"]["details"] = extra
    return JSONResponse(status_code=exc.status_code, content=body, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def request_validation_exception_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "REQUEST_VALIDATION_FAILED",
                "message": "Request parameters failed validation.",
                "request_id": getattr(request.state, "request_id", None),
                "details": [
                    {"location": error["loc"], "message": error["msg"], "type": error["type"]}
                    for error in exc.errors()
                ],
            }
        },
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    request_id = getattr(request.state, "request_id", None)
    logger.exception("Unhandled API exception", extra={"request_id": request_id})
    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "code": "INTERNAL_SERVER_ERROR",
                "message": "An unexpected error occurred.",
                "request_id": request_id,
            }
        },
    )


@app.get("/health", tags=["operations"])
def health():
    return {"status": "ok", "service": "cloudchainpay-api"}


@app.get(f"{settings.api_prefix}/public/stats", tags=["public analytics"])
def public_stats(db: Session = Depends(get_db)):
    """Return aggregate public counters only; never expose merchant or payment identifiers."""
    return {
        "schema_version": "1",
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "metrics": {
            "verified_merchants": db.scalar(
                select(func.count()).select_from(Merchant).where(Merchant.identity_status == "VERIFIED")
            ) or 0,
            "payment_intents": db.scalar(select(func.count()).select_from(PaymentIntent)) or 0,
            "verification_attempts": db.scalar(
                select(func.count()).select_from(PaymentVerificationAttempt)
            ) or 0,
            "receipts": db.scalar(select(func.count()).select_from(Receipt)) or 0,
        },
        "privacy": "aggregate_counts_only",
    }


@app.get("/ready", tags=["operations"])
def ready():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError:
        return JSONResponse(
            status_code=503,
            content={"status": "not_ready", "dependencies": {"database": "unavailable"}},
        )
    return {"status": "ready", "dependencies": {"database": "available"}}
