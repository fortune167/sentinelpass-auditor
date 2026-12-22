"""FastAPI entry point for the SentinelPass dashboard and API."""

from typing import Literal

from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.models import AuditRequest, AuditResponse
from app.security import audit_password, generate_passphrase, generate_password

app = FastAPI(title="SentinelPass — Password Security & Breach Auditor", version="1.0.0")
templates = Jinja2Templates(directory="templates")


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def home(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(request=request, name="index.html", context={})


@app.post("/api/audit", response_model=AuditResponse)
async def audit(payload: AuditRequest) -> AuditResponse:
    return await audit_password(payload.password)


@app.get("/api/generate")
async def generate(
    kind: Literal["password", "passphrase"] = Query(default="passphrase"),
    length: int = Query(default=20, ge=12, le=128),
    words: int = Query(default=4, ge=3, le=8),
) -> dict[str, str]:
    value = generate_password(length) if kind == "password" else generate_passphrase(words)
    return {"value": value, "kind": kind}
