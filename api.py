"""FastAPI service for Domain Trust Verifier — B2B email, typosquat & DNS auth evaluation."""

from __future__ import annotations

import os
from collections import Counter
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from verifier import (
    DISPOSABLE_DOMAINS,
    FREE_EMAIL_PROVIDERS,
    assess_email_domain,
    detect_typosquat,
    evaluate_dns_auth_records,
)
from x402_payment import is_x402_enabled, x402_middleware

SERVICE_NAME = "domain-trust-verifier"
SERVICE_VERSION = "1.0.0"

app = FastAPI(
    title="Domain Trust Verifier API",
    version=SERVICE_VERSION,
    description=(
        "Deterministic REST API & zero-dependency MCP server for B2B KYB email/domain "
        "verification, IDN/punycode/homoglyph typosquat scoring, and RFC 7208/7489/7505/9116 "
        "SPF/DMARC/MX/security.txt spoofing-risk grading."
    ),
)

app.middleware("http")(x402_middleware)

_metrics: dict[str, Any] = {
    "total_requests": 0,
    "email_checks": 0,
    "disposable_flagged": 0,
    "free_flagged": 0,
    "typosquat_checks": 0,
    "typosquats_flagged": 0,
    "dns_auth_checks": 0,
    "high_spoof_risk_flagged": 0,
    "endpoint_counts": Counter(),
}


def _track(endpoint: str) -> None:
    _metrics["total_requests"] += 1
    _metrics["endpoint_counts"][endpoint] += 1


def _public_base_url(request: Request) -> str:
    configured = os.getenv("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if configured:
        return configured
    return str(request.base_url).rstrip("/")


def _self_skills() -> list[dict[str, Any]]:
    return [
        {
            "id": "assess-email-domain",
            "name": "Assess Email Domain (B2B KYB)",
            "description": (
                "Checks an email address for free webmail providers, disposable throwaway domains, "
                "role accounts, suspicious TLDs, punycode/IDN labels, and computes a deterministic "
                "b2b_lead_score (0-100)."
            ),
            "tags": ["kyb", "email", "disposable", "b2b", "lead-scoring", "fraud"],
            "inputModes": ["application/json"],
            "outputModes": ["application/json"],
        },
        {
            "id": "detect-typosquat",
            "name": "Detect Typosquat & Homoglyph Spoofs",
            "description": (
                "Scores a candidate domain against trusted reference domains using Levenshtein, "
                "Damerau-Levenshtein, homoglyph/mixed-script folding, QWERTY keyboard-adjacent swaps, "
                "TLD swaps, and brand-prefix/suffix combos."
            ),
            "tags": ["typosquat", "homoglyph", "punycode", "idn", "phishing", "brand-protection"],
            "inputModes": ["application/json"],
            "outputModes": ["application/json"],
        },
        {
            "id": "evaluate-dns-auth",
            "name": "Evaluate SPF / DMARC / MX / security.txt",
            "description": (
                "Deterministically grades SPF, DMARC, MX (including RFC 7505 Null MX), and optional "
                "RFC 9116 security.txt records with spoofing_score (0-100) and exact DNS remediation."
            ),
            "tags": ["spf", "dmarc", "mx", "security-txt", "spoofing", "email-security"],
            "inputModes": ["application/json"],
            "outputModes": ["application/json"],
        },
    ]


class EmailCheckRequest(BaseModel):
    email: str = Field(..., min_length=1, max_length=320, description="Email address to evaluate.")


class TyposquatRequest(BaseModel):
    domain: str = Field(..., min_length=1, max_length=2048, description="Candidate domain or URL to inspect.")
    reference_domains: list[str] = Field(
        ...,
        min_length=1,
        max_length=500,
        description="Trusted brand or reference domains to compare against.",
    )


class DnsAuthRequest(BaseModel):
    spf_txt: Optional[str] = Field(default=None, max_length=4096, description="SPF TXT record (v=spf1 ...).")
    dmarc_txt: Optional[str] = Field(default=None, max_length=4096, description="DMARC TXT record (v=DMARC1; ...).")
    mx_hosts: Optional[list[str]] = Field(default=None, max_length=100, description="List of MX entries (e.g. '10 aspmx.l.google.com').")
    security_txt: Optional[str] = Field(default=None, max_length=16_384, description="Optional /.well-known/security.txt body (RFC 9116).")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": SERVICE_NAME, "version": SERVICE_VERSION}


@app.get("/v1/health")
def v1_health() -> dict[str, str]:
    return {"status": "ok", "service": SERVICE_NAME, "version": SERVICE_VERSION}


@app.get("/v1/metrics")
def v1_metrics() -> dict[str, Any]:
    return {
        "total_requests": _metrics["total_requests"],
        "email_checks": _metrics["email_checks"],
        "disposable_flagged": _metrics["disposable_flagged"],
        "free_flagged": _metrics["free_flagged"],
        "typosquat_checks": _metrics["typosquat_checks"],
        "typosquats_flagged": _metrics["typosquats_flagged"],
        "dns_auth_checks": _metrics["dns_auth_checks"],
        "high_spoof_risk_flagged": _metrics["high_spoof_risk_flagged"],
        "reference_list_sizes": {
            "disposable_domains": len(DISPOSABLE_DOMAINS),
            "free_email_providers": len(FREE_EMAIL_PROVIDERS),
        },
        "endpoint_counts": dict(_metrics["endpoint_counts"]),
    }


@app.post("/v1/email")
def v1_email(payload: EmailCheckRequest) -> dict[str, Any]:
    _track("/v1/email")
    try:
        result = assess_email_domain(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _metrics["email_checks"] += 1
    if result.get("is_disposable"):
        _metrics["disposable_flagged"] += 1
    if result.get("is_free_provider"):
        _metrics["free_flagged"] += 1
    return result


@app.post("/v1/typosquat")
def v1_typosquat(payload: TyposquatRequest) -> dict[str, Any]:
    _track("/v1/typosquat")
    try:
        result = detect_typosquat(payload.domain, payload.reference_domains)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _metrics["typosquat_checks"] += 1
    if result.get("is_typosquat"):
        _metrics["typosquats_flagged"] += 1
    return result


@app.post("/v1/dns-auth")
def v1_dns_auth(payload: DnsAuthRequest) -> dict[str, Any]:
    _track("/v1/dns-auth")
    try:
        result = evaluate_dns_auth_records(
            spf_txt=payload.spf_txt,
            dmarc_txt=payload.dmarc_txt,
            mx_hosts=payload.mx_hosts,
            security_txt=payload.security_txt,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _metrics["dns_auth_checks"] += 1
    if result.get("spoofing_risk_level") in {"high", "critical"}:
        _metrics["high_spoof_risk_flagged"] += 1
    return result


@app.get("/llms.txt", response_class=PlainTextResponse)
def llms_txt(request: Request) -> str:
    base = _public_base_url(request)
    return (
        "# Domain Trust Verifier API\n\n"
        "> Deterministic REST API & zero-dependency MCP server for B2B KYB email/domain\n"
        "> scoring, IDN/punycode/homoglyph typosquat detection, and SPF/DMARC/MX/security.txt\n"
        "> spoofing-risk grading.\n\n"
        "## Endpoints\n"
        f"- POST {base}/v1/email — Assess email domain (corporate vs free vs disposable, role, punycode, b2b_lead_score).\n"
        f"- POST {base}/v1/typosquat — Detect typosquat, homoglyph, mixed-script, keyboard-swap, and brand-combo domains.\n"
        f"- POST {base}/v1/dns-auth — Grade SPF, DMARC, MX, and optional security.txt with spoofing_score and remediation.\n"
        f"- GET  {base}/v1/metrics — Request counts, flag counts, and reference list sizes.\n"
        f"- GET  {base}/v1/health — Health check.\n\n"
        "## Machine-Readable Discovery\n"
        f"- A2A v1.0 Card: {base}/.well-known/agent-card.json\n"
        f"- A2A v0.3 Card: {base}/.well-known/agent.json\n"
        f"- OpenAPI Spec: {base}/openapi.json\n"
        f"- Docs: {base}/docs\n"
    )


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots_txt(request: Request) -> str:
    base = _public_base_url(request)
    return (
        "User-agent: *\n"
        "Allow: /\n"
        "Allow: /llms.txt\n"
        "Allow: /.well-known/agent.json\n"
        "Allow: /.well-known/agent-card.json\n"
        "Allow: /openapi.json\n"
        "Allow: /docs\n\n"
        f"# LLM Guide: {base}/llms.txt\n"
        f"# A2A v1.0 Agent Card: {base}/.well-known/agent-card.json\n"
    )


@app.get("/.well-known/agent-card.json")
def agent_card_v1(request: Request) -> JSONResponse:
    base = _public_base_url(request)
    card: dict[str, Any] = {
        "name": "Domain Trust Verifier",
        "description": (
            "Deterministically evaluates B2B email domains (corporate vs free vs disposable), "
            "detects IDN/punycode/homoglyph/brand-combo typosquats, and grades SPF/DMARC/MX/"
            "security.txt DNS authentication records with exact remediation."
        ),
        "version": SERVICE_VERSION,
        "supportedInterfaces": [
            {
                "url": base,
                "protocolBinding": "HTTP+JSON",
                "protocolVersion": "1.0",
            }
        ],
        "documentationUrl": f"{base}/docs",
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": False,
        },
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "securitySchemes": (
            {"x402": {"type": "apiKey", "in": "header", "name": "X-PAYMENT"}}
            if is_x402_enabled()
            else {}
        ),
        "skills": _self_skills(),
    }
    return JSONResponse(content=card)


@app.get("/.well-known/agent.json")
def agent_card_v03(request: Request) -> JSONResponse:
    base = _public_base_url(request)
    card = {
        "name": "Domain Trust Verifier",
        "description": (
            "Deterministically evaluates B2B email domains (corporate vs free vs disposable), "
            "detects IDN/punycode/homoglyph/brand-combo typosquats, and grades SPF/DMARC/MX/"
            "security.txt DNS authentication records with exact remediation."
        ),
        "url": base,
        "protocolVersion": "0.3.0",
        "version": SERVICE_VERSION,
        "documentationUrl": f"{base}/docs",
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": False,
        },
        "authentication": {
            "schemes": ["x402"] if is_x402_enabled() else ["none"],
        },
        "defaultInputModes": ["application/json"],
        "defaultOutputModes": ["application/json"],
        "skills": _self_skills(),
    }
    return JSONResponse(content=card)
