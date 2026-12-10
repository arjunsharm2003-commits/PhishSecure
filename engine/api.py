"""Local API used by the Chrome extension. Runs on 127.0.0.1:8000 only.

Any web page can try fetch("http://127.0.0.1:8000/..."), so every request is checked:
  1. Host header must be 127.0.0.1:8000 or localhost:8000 (stops DNS-rebinding attacks).
  2. If an Origin header is sent, it must be our extension's origin (websites always
     send Origin on cross-site POSTs, so they are rejected here).
  3. /scan, /check-page, /check-message, /check-email and /pair-check need the secret
     X-PhishSecure-Token header
     (the pairing token, which the user copies from the app's Settings tab into the extension).
"""

import hmac
import logging
from contextlib import asynccontextmanager
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from engine import __version__, config, email_check, message_check, scanner, scoring
from engine.layers import intel

log = logging.getLogger(__name__)


class UTF8JSONResponse(JSONResponse):
    """JSON with an explicit charset so Hindi text displays correctly in PowerShell 5.1."""

    media_type = "application/json; charset=utf-8"


# --- Request / response models (also shown at /docs) -----------------------
class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=2048, examples=["https://sbi.bank.in"])


class ReasonOut(BaseModel):
    code: str
    layer: str
    points: int
    text_en: str
    text_hi: str


class ExplanationOut(BaseModel):
    en: str
    hi: str
    source: Literal["gemini", "template"]


class ScanResponse(BaseModel):
    url: str
    domain: str
    score: int
    verdict: Literal["safe", "suspicious", "dangerous"]
    reasons: list[ReasonOut]
    explanation: ExplanationOut
    checked_layers: list[str]
    cached: bool
    elapsed_ms: float


class CheckPageRequest(BaseModel):
    """What content.js read from a loaded page (Layer 5). Nothing else about the page."""

    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=2048, examples=["http://bdb-netbanking-kyc.test/"])
    title: str = Field(default="", max_length=300, examples=["Bharat Demo Bank - Login"])
    has_password: bool = False
    form_targets: list[Annotated[str, Field(max_length=2048)]] = Field(
        default_factory=list,
        max_length=scoring.MAX_PAGE_FORMS,
        description="Full 'action' addresses of the page's POST forms",
    )


class CheckMessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(
        min_length=1,
        max_length=5000,  # docs/security.md: message <= 5,000 chars
        examples=["Dear customer, your SBI KYC has expired. Update now: http://sbi-kyc.in"],
    )


class LinkOut(BaseModel):
    url: str
    domain: str
    score: int
    verdict: Literal["safe", "suspicious", "dangerous"]
    reasons: list[ReasonOut]


class CheckMessageResponse(BaseModel):
    score: int
    verdict: Literal["safe", "suspicious", "scam"]
    reasons: list[ReasonOut]
    links: list[LinkOut]
    explanation: ExplanationOut
    checked_layers: list[str]
    elapsed_ms: float


class CheckEmailRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    raw: str = Field(
        min_length=1,
        max_length=email_check.MAX_EMAIL_CHARS,  # docs/security.md: email <= 1 MB
        description="The email's headers, or the whole raw email (.eml / Gmail Show original)",
    )


class AuthOut(BaseModel):
    spf: str
    dkim: str
    dmarc: str


class CheckEmailResponse(BaseModel):
    from_domain: str
    score: int
    verdict: Literal["safe", "suspicious", "dangerous"]
    auth: AuthOut
    reasons: list[ReasonOut]
    links: list[LinkOut]
    explanation: ExplanationOut
    checked_layers: list[str]
    elapsed_ms: float


# --- App -------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    config.api_token()  # make sure the pairing token exists (never logged)
    log.info("Pairing token ready in %s", config.data_dir() / "config.json")
    intel.refresh_openphish_async()  # one background download if the copy is old
    yield


app = FastAPI(
    title="PhishSecure engine",
    version=__version__,
    default_response_class=UTF8JSONResponse,
    lifespan=lifespan,
)

# CORS: only our extension may read responses. No wildcard.
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.allowed_origins(),
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", config.TOKEN_HEADER],
)


@app.middleware("http")
async def local_only_guard(request: Request, call_next):
    """Checks 1 and 2 from the module docstring. Added last, so it runs first."""
    host = request.headers.get("host", "").lower()
    if host not in config.ALLOWED_HOSTS:
        return UTF8JSONResponse({"detail": "Forbidden host"}, status_code=403)
    origin = request.headers.get("origin")
    if origin is not None and origin not in config.allowed_origins():
        return UTF8JSONResponse({"detail": "Forbidden origin"}, status_code=403)
    return await call_next(request)


def require_token(
    token: Annotated[str | None, Header(alias=config.TOKEN_HEADER)] = None,
) -> None:
    """Check 3: the pairing token, compared in constant time."""
    expected = config.api_token()
    if not token or not hmac.compare_digest(token.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Missing or wrong pairing token")


# --- Routes ----------------------------------------------------------------
@app.get("/health")
def health() -> dict:
    """Is the engine running, and which optional services are configured? (no secrets)"""
    settings = config.get_settings()
    return {
        "status": "ok",
        "version": __version__,
        "services": {
            "gemini": settings.gemini_enabled,
            "safe_browsing": settings.safe_browsing_enabled,
            "virustotal": settings.virustotal_enabled,
        },
    }


@app.get("/pair-check", dependencies=[Depends(require_token)])
def pair_check() -> dict:
    """Used by the extension's Pair button: 200 means the pasted token is right,
    401 (from require_token) means it is wrong. Checks nothing else and stores nothing."""
    return {"paired": True}


@app.post("/scan", response_model=ScanResponse, dependencies=[Depends(require_token)])
def scan(body: ScanRequest) -> dict:
    """Score a URL 0-100 and explain why. A plain `def` so FastAPI runs it on a worker
    thread: the network checks inside must not block other requests."""
    return scanner.scan_url(body.url)


@app.post("/check-page", response_model=ScanResponse, dependencies=[Depends(require_token)])
def check_page(body: CheckPageRequest) -> dict:
    """Layer 5: the URL verdict plus what the loaded page asks for (password box, brand
    in the title, forms that send data elsewhere). Called by the extension after a page
    has finished loading. The title and form addresses are not stored or sent anywhere."""
    return scanner.scan_page(body.url, body.title, body.has_password, body.form_targets)


@app.post(
    "/check-message",
    response_model=CheckMessageResponse,
    dependencies=[Depends(require_token)],
)
def check_message(body: CheckMessageRequest) -> dict:
    """Check a pasted SMS / WhatsApp message (English, Hinglish or Hindi) for scam signs.
    The text is checked in memory only: it is not stored and not sent to Gemini."""
    return message_check.check_message(body.text)


@app.post(
    "/check-email",
    response_model=CheckEmailResponse,
    dependencies=[Depends(require_token)],
    responses={400: {"description": "The text has no From address (not an email)"}},
)
def check_email(body: CheckEmailRequest) -> dict:
    """Check an email's headers (and links, if the body is included) for spoofing.
    Used by the Gmail "Show original" banner. The email is checked in memory only: it is
    not stored and not sent anywhere; only our reason sentences may go to Gemini."""
    try:
        return email_check.check_email(body.raw)
    except email_check.NotAnEmail:
        raise HTTPException(status_code=400, detail="not_an_email") from None
