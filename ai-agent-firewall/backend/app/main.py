"""FastAPI application entry point."""
import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import router
from app.config import get_settings
from app.core.errors import FirewallError

log = logging.getLogger("firewall")
settings = get_settings()   # fails fast with a clear message if .env is incomplete

app = FastAPI(title="AI Agent Firewall / AI Permission Guardian", version="1.0.0",
              description="Runtime gateway that decides ALLOW / REVIEW / BLOCK for every protected AI-agent tool call. "
                          "Prototype - see README for limitations. Use 'Authorize' for the bearer token (users) "
                          "or the X-Agent-Key header (agents).")
app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origin_list, allow_methods=["GET", "POST", "PATCH"],
                   allow_headers=["Authorization", "Content-Type", "X-Agent-Key"])


@app.exception_handler(FirewallError)
async def firewall_error(_: Request, exc: FirewallError):
    return JSONResponse(status_code=exc.status_code, content={"error": {"code": exc.code, "message": exc.message, "details": exc.details}})


@app.exception_handler(RequestValidationError)
async def validation_error(_: Request, exc: RequestValidationError):
    # Only field paths + messages: never echo the submitted values back.
    fields = [f"{'.'.join(str(p) for p in e['loc'] if p != 'body')}: {e['msg']}" for e in exc.errors()]
    return JSONResponse(status_code=422, content={"error": {"code": "INVALID_REQUEST", "message": "Request validation failed.", "details": {"fields": fields}}})


@app.exception_handler(Exception)
async def unhandled(_: Request, exc: Exception):
    log.exception("Unhandled error")   # full detail stays in the server log only
    return JSONResponse(status_code=500, content={"error": {"code": "INTERNAL_ERROR", "message": "Unexpected server error.", "details": {}}})


app.include_router(router)
