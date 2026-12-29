from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.api.routes.merchants import router as merchants_router
from app.api.routes.payment_intents import router as payment_intents_router
from app.api.routes.receipts import router as receipts_router
from app.core.config import get_settings
from app.db.session import engine

settings = get_settings()
app = FastAPI(
    title=settings.app_name,
    version="0.1.0",
    description="Merchant payment intent and blockchain payment evidence API.",
)
app.include_router(merchants_router, prefix=settings.api_prefix)
app.include_router(payment_intents_router, prefix=settings.api_prefix)
app.include_router(receipts_router, prefix=settings.api_prefix)


@app.middleware("http")
async def request_context(request: Request, call_next):
    request_id = request.headers.get(settings.request_id_header) or str(uuid4())
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers[settings.request_id_header] = request_id
    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    request_id = getattr(request.state, "request_id", None)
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
