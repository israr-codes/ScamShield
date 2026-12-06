import logging
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.routes import router

logger = logging.getLogger("scamshield.api")
settings = get_settings()


@asynccontextmanager
async def lifespan(application: FastAPI):
    timeout = httpx.Timeout(settings.request_timeout_seconds)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        application.state.http_client = client
        yield


app = FastAPI(
    title="ScamShield Threat Intelligence API",
    description="Safe URL redirect expansion and threat-intelligence checks, with compatible domain and IP reputation endpoints.",
    version="1.0.0",
    lifespan=lifespan,
)
app.include_router(router)


@app.exception_handler(HTTPException)
async def http_error(_request: Request, exception: HTTPException) -> JSONResponse:
    detail = exception.detail
    if isinstance(detail, dict) and isinstance(detail.get("code"), str):
        error = detail
    else:
        error = {"code": "request_error", "message": "The request could not be completed."}
    return JSONResponse(status_code=exception.status_code, content={"error": error})


@app.exception_handler(RequestValidationError)
async def validation_error(_request: Request, exception: RequestValidationError) -> JSONResponse:
    fields = [".".join(str(part) for part in error["loc"][1:]) for error in exception.errors()]
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "invalid_request",
                "message": "The request body is invalid.",
                "fields": fields,
            }
        },
    )


@app.exception_handler(Exception)
async def unexpected_error(_request: Request, exception: Exception) -> JSONResponse:
    logger.error("Unhandled API error", extra={"error_type": type(exception).__name__})
    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "code": "internal_error",
                "message": "The scan could not be completed.",
            }
        },
    )
