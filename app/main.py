"""Entry point.  Run:  uvicorn app.main:app --reload     OWNER: Husnain

Startup creates the database; every error leaves as {"error": {"code", "message"}} with no stack
trace (CONTRACTS.md section 8); security headers are added to every response; static/ is mounted last.
"""
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from .config import BASE_DIR
from .db import init_db
from .errors import ApiError
from .routers import admin, auth_routes, scans, snapshots

log = logging.getLogger("cloudposture")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="CloudPosture Lite", lifespan=lifespan)


def _error(status: int, code: str, message: str, headers: dict | None = None) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message}}, status_code=status, headers=headers)


@app.exception_handler(ApiError)
async def api_error_handler(request: Request, exc: ApiError):
    return _error(exc.status, exc.code, exc.message, exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    # Deliberately generic: pydantic's detail would echo back what the user sent.
    return _error(400, "INVALID_REQUEST", "The request is missing something or has a wrong value.")


@app.exception_handler(StarletteHTTPException)
async def http_handler(request: Request, exc: StarletteHTTPException):
    if exc.status_code == 404:
        return _error(404, "NOT_FOUND", "Not found.")
    if exc.status_code == 405:
        return _error(405, "METHOD_NOT_ALLOWED", "This method is not allowed here.")
    return _error(exc.status_code, "INTERNAL_ERROR", "Something went wrong.")


@app.exception_handler(Exception)
async def unhandled_handler(request: Request, exc: Exception):
    log.exception("unhandled error on %s %s", request.method, request.url.path)   # details stay in the server log
    return _error(500, "INTERNAL_ERROR", "Something went wrong.")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi.json")):   # Swagger UI needs inline scripts
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


for r in (auth_routes, snapshots, scans, admin):
    app.include_router(r.router)

app.mount("/", StaticFiles(directory=BASE_DIR / "static", html=True), name="static")