"""
TRINETRA-MI — Main FastAPI Application
Modules:
- QR code analysis
- Combined URL phishing, redirection, and obfuscation analysis
- SMS text analysis
- SMS screenshot OCR
- Email phishing analysis
- Health and service-status endpoints
Run from the TRINETRA_APP project root:
    python -m uvicorn backend.main:app --reload
"""
from pathlib import Path
import importlib
import inspect
import ipaddress
import re
from urllib.parse import urlsplit
import joblib
import sklearn
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from backend.redirection_service import analyze_redirection
from backend.qr_service import (
    analyze_qr_url,
    analyze_qr_upload,
)
from backend.sms_service import (
    analyse_sms,
    analyse_sms_image,
    service_status as sms_service_status,
)
# ============================================================
# TRINETRA BACKEND SETUP
# ============================================================
BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"
STATIC_DIR = BASE_DIR / "static"
app = FastAPI(
    title="TRINETRA-MI API",
    description=(
        "Multi-input scam and phishing detection with QR analysis, "
        "combined URL analysis, redirection tracing, SMS/OCR analysis, "
        "and email analysis."
    ),
    version="2.1.0",
)
app.mount(
    "/static",
    StaticFiles(directory=str(STATIC_DIR)),
    name="static",
)
@app.get("/", include_in_schema=False)
def home():
    """Serve the TRINETRA website."""
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(
            status_code=500,
            detail="The frontend index.html file was not found.",
        )
    return FileResponse(index_path)
# ============================================================
# REDIRECTION MODEL METADATA
# ============================================================
MODEL_PATH = MODEL_DIR / "hybrid_redirection_model.pkl"
FEATURES_PATH = MODEL_DIR / "redirection_feature_names.pkl"
INFO_PATH = MODEL_DIR / "redirection_model_info.pkl"
model = None
feature_names = []
model_info = {}
model_load_error = None
try:
    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Redirection model not found: {MODEL_PATH}"
        )
    if not FEATURES_PATH.exists():
        raise FileNotFoundError(
            f"Redirection feature names not found: {FEATURES_PATH}"
        )
    model = joblib.load(MODEL_PATH)
    feature_names = joblib.load(FEATURES_PATH)
    if INFO_PATH.exists():
        model_info = joblib.load(INFO_PATH)
    if len(feature_names) != 111:
        raise ValueError(
            "Expected 111 redirection features, but found "
            f"{len(feature_names)}."
        )
    print("TRINETRA redirection model loaded.")
    print("Model type:", type(model).__name__)
    print("Feature count:", len(feature_names))
    print("scikit-learn:", sklearn.__version__)
except Exception as exc:
    model = None
    feature_names = []
    model_info = {}
    model_load_error = str(exc)
    print("WARNING: Redirection model could not be loaded.")
    print("Reason:", model_load_error)
print("TRINETRA QR service initialized.")
print("TRINETRA SMS/OCR service initialized.")
# ============================================================
# REQUEST MODELS
# ============================================================
class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=4096)
class TextRequest(BaseModel):
    text: str = Field(min_length=1, max_length=100000)
class EmailRequest(BaseModel):
    email: str = Field(min_length=1, max_length=200000)
# ============================================================
# URL OBFUSCATION INDICATORS
# ============================================================
def analyze_url_obfuscation(url: str) -> dict:
    """
    Identify selected URL obfuscation indicators.
    These heuristics provide supporting information only.
    They do not prove that a URL is malicious or safe.
    """
    raw = (url or "").strip()
    lower = raw.lower()
    reasons = []
    if not raw:
        return {
            "module": "URL Obfuscation Indicators",
            "status": "success",
            "indicator_count": 0,
            "indicators": [],
            "assessment": "No URL supplied",
            "note": "No obfuscation assessment was performed.",
        }
    if re.search(r"%[0-9a-fA-F]{2}", raw):
        reasons.append("Percent-encoded characters are present.")
    if re.search(r"\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}", raw):
        reasons.append("Escaped character sequences are present.")
    authority = raw.split("://", 1)[-1].split("/", 1)[0]
    if "@" in authority:
        reasons.append(
            "The authority contains '@', which can obscure the apparent host."
        )
    if lower.count("http") > 1:
        reasons.append("Multiple HTTP-like strings are present.")
    try:
        parsed = urlsplit(
            raw if "://" in raw else "https://" + raw
        )
        hostname = parsed.hostname or ""
        if parsed.username is not None or parsed.password is not None:
            reasons.append(
                "The URL contains user-information fields."
            )
        try:
            ipaddress.ip_address(hostname)
            reasons.append("The URL uses an IP address as its host.")
        except ValueError:
            pass
        if hostname and hostname.count(".") >= 4:
            reasons.append(
                "The hostname contains many subdomain levels."
            )
        if len(parsed.query) > 500:
            reasons.append(
                "The URL has an unusually long query string."
            )
        if re.search(
            r"[^a-zA-Z0-9.-]",
            hostname,
        ):
            reasons.append(
                "The hostname contains unusual characters."
            )
    except (ValueError, UnicodeError):
        reasons.append("The URL could not be parsed normally.")
    return {
        "module": "URL Obfuscation Indicators",
        "status": "success",
        "indicator_count": len(reasons),
        "indicators": reasons,
        "assessment": (
            "Indicators detected"
            if reasons
            else "No listed obfuscation indicators detected"
        ),
        "note": (
            "These heuristics do not prove maliciousness and cannot "
            "detect every form of URL obfuscation."
        ),
    }
# ============================================================
# COMBINED URL ANALYSIS
# ============================================================
def run_url_analysis(url: str) -> dict:
    """
    Run URL classification, redirection analysis, and obfuscation
    analysis. Preserve individual results when a component fails.
    """
    url = (url or "").strip()
    if not url:
        raise ValueError("Please provide a URL.")
    url_result = None
    url_error = None
    redirection_result = None
    redirection_error = None
    # Component 1: Existing QR/URL classification model.
    try:
        url_result = analyze_qr_url(url)
    except Exception as exc:
        print("URL classification warning:", repr(exc))
        url_error = (
            "URL classification could not be completed. "
            "Check the model files and backend logs."
        )
    # Component 2: Existing redirection model and redirect tracing.
    try:
        redirection_result = analyze_redirection(url)
    except Exception as exc:
        print("Redirection analysis warning:", repr(exc))
        redirection_error = (
            "Redirection analysis could not be completed. "
            "This does not by itself mean the URL is malicious."
        )
    # Component 3: Lightweight URL obfuscation indicators.
    obfuscation_result = analyze_url_obfuscation(url)
    if url_result is None and redirection_result is None:
        raise RuntimeError(
            "Neither URL classification nor redirection analysis "
            "could be completed."
        )
    return {
        "module": "TRINETRA Combined URL Analysis",
        "status": "success",
        "url": url,
        "url_analysis": url_result,
        "url_analysis_error": url_error,
        "redirection_analysis": redirection_result,
        "redirection_error": redirection_error,
        "obfuscation_analysis": obfuscation_result,
        "note": (
            "URL classification, redirection tracing, and obfuscation "
            "indicators are separate signals. A low-risk result does "
            "not guarantee safety. Failed analysis components should "
            "be treated as incomplete assessments."
        ),
    }
# ============================================================
# EMAIL SERVICE ADAPTER
# ============================================================
def get_email_service():
    """Import the email service when an email request is received."""
    return importlib.import_module("backend.email_service")
def get_email_service_status() -> dict:
    """Check email model availability without assuming it is loaded."""
    try:
        service = get_email_service()
        status_function = getattr(service, "service_status", None)
        if callable(status_function):
            status = status_function()
            if isinstance(status, dict):
                return status
        model_path = MODEL_DIR / "email_model.joblib"
        info_path = MODEL_DIR / "email_model_info.joblib"
        return {
            "available": model_path.exists(),
            "model_file_exists": model_path.exists(),
            "info_file_exists": info_path.exists(),
        }
    except Exception as exc:
        return {
            "available": False,
            "error": str(exc),
        }
def call_email_analysis(email_text: str):
    """Call the existing public email-analysis function."""
    service = get_email_service()
    candidate_names = (
        "analyse_email",
        "analyze_email",
        "analyse_email_text",
        "analyze_email_text",
    )
    for name in candidate_names:
        function = getattr(service, name, None)
        if callable(function):
            result = function(email_text)
            if inspect.isawaitable(result):
                raise RuntimeError(
                    f"{name} is asynchronous, but the current adapter "
                    "expects a synchronous email-analysis function."
                )
            if not isinstance(result, dict):
                raise RuntimeError(
                    "The email service returned an unexpected result."
                )
            return result
    raise RuntimeError(
        "No supported email-analysis function was found in "
        "backend/email_service.py."
    )
# ============================================================
# HEALTH CHECKS
# ============================================================
@app.get("/health")
@app.get("/api/health")
def health():
    """Report actual model-file and service availability."""
    try:
        sms_status = sms_service_status()
    except Exception as exc:
        sms_status = {
            "available": False,
            "error": str(exc),
        }
    email_status = get_email_service_status()
    qr_available = (
        (MODEL_DIR / "qr_svm_model.joblib").exists()
        and (MODEL_DIR / "qr_rf_model.joblib").exists()
        and (MODEL_DIR / "qr_tfidf_vectorizer.joblib").exists()
    )
    redirection_available = (
        model is not None
        and len(feature_names) == 111
    )
    email_available = bool(email_status.get("available", False))
    sms_available = bool(sms_status.get("available", False))
    overall_available = (
        redirection_available and qr_available and email_available and sms_available
    )
    return {
        "project": "TRINETRA-MI",
        "status": "healthy" if overall_available else "degraded",
        "redirection_model_loaded": redirection_available,
        "redirection_model_type": (
            type(model).__name__ if model is not None else None
        ),
        "redirection_feature_count": len(feature_names),
        "redirection_model_error": model_load_error,
        "sklearn_version": sklearn.__version__,
        "qr_service_available": qr_available,
        "sms_service": sms_status,
        "email_service": email_status,
        "combined_url_analysis_available": True,
    }
# ============================================================
# QR ANALYSIS — TEXT URL
# ============================================================
@app.post("/api/qr/analyze")
def qr_analyze(request: URLRequest):
    """Analyze a supplied URL using the existing QR URL model."""
    try:
        return analyze_qr_url(request.url)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="The QR analysis model is unavailable.",
        ) from exc
    except Exception as exc:
        print("QR analysis error:", repr(exc))
        raise HTTPException(
            status_code=500,
            detail="QR analysis failed. Check the backend terminal.",
        ) from exc
# ============================================================
# QR IMAGE UPLOAD
# ============================================================
@app.post("/api/qr/upload")
async def qr_upload(file: UploadFile = File(...)):
    """Decode and analyze an uploaded QR image."""
    try:
        result = await analyze_qr_upload(file)
        return result
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="A required QR analysis model is unavailable.",
        ) from exc
    except Exception as exc:
        print("QR image analysis error:", repr(exc))
        raise HTTPException(
            status_code=500,
            detail="QR image analysis failed. Check the backend terminal.",
        ) from exc
    finally:
        await file.close()
# ============================================================
# COMBINED URL ANALYSIS
# URL CLASSIFICATION + REDIRECTION + OBFUSCATION
# ============================================================
@app.post("/api/url/analyze")
def url_analyze(request: URLRequest):
    """Run the complete combined URL workflow."""
    try:
        return run_url_analysis(request.url)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="A required URL analysis model is unavailable.",
        ) from exc
    except Exception as exc:
        print("Combined URL analysis error:", repr(exc))
        raise HTTPException(
            status_code=500,
            detail="Combined URL analysis failed. Check the backend terminal.",
        ) from exc
# ============================================================
# LEGACY REDIRECTION ENDPOINT — PRESERVED
# ============================================================
@app.post("/api/redirection/analyze")
def redirection_analyze(request: URLRequest):
    """Compatibility endpoint for existing clients."""
    try:
        return analyze_redirection(request.url)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="The redirection model is unavailable.",
        ) from exc
    except Exception as exc:
        print("Redirection analysis error:", repr(exc))
        raise HTTPException(
            status_code=500,
            detail="Redirection analysis failed. Check the backend terminal.",
        ) from exc
# ============================================================
# SMS TEXT ANALYSIS
# ============================================================
@app.post("/api/sms/analyze")
@app.post("/api/sms/text")
def sms_analyze(request: TextRequest):
    """Analyze SMS text using the trained SMS classifier."""
    try:
        return analyse_sms(request.text)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="The SMS model is unavailable.",
        ) from exc
    except Exception as exc:
        print("SMS analysis error:", repr(exc))
        raise HTTPException(
            status_code=500,
            detail="SMS analysis failed. Check the backend terminal.",
        ) from exc
# ============================================================
# SMS SCREENSHOT OCR — PRESERVED ROUTES
# ============================================================
@app.post("/api/sms/upload")
@app.post("/api/sms/ocr")
async def sms_ocr_upload(file: UploadFile = File(...)):
    """Extract screenshot text and analyze it as an SMS."""
    try:
        contents = await file.read()
        if not contents:
            raise ValueError("The uploaded image is empty.")
        result = analyse_sms_image(contents)
        result["filename"] = file.filename
        return result
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="The SMS model is unavailable.",
        ) from exc
    except Exception as exc:
        print("SMS OCR error:", repr(exc))
        raise HTTPException(
            status_code=500,
            detail="SMS screenshot analysis failed. Check the backend terminal.",
        ) from exc
    finally:
        await file.close()
# ============================================================
# EMAIL ANALYSIS
# ============================================================
@app.post("/api/email/analyze")
def email_analyze(request: EmailRequest):
    """Analyze email content using the existing email classifier."""
    email_text = request.email.strip()
    if not email_text:
        raise HTTPException(
            status_code=400,
            detail="Please enter email content.",
        )
    try:
        result = call_email_analysis(email_text)
        # Preserve the wrapper used by the existing frontend.
        return {
            "module": "TRINETRA Email Phishing Detection",
            "status": "success",
            "result": result,
        }
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail="The email model is unavailable.",
        ) from exc
    except Exception as exc:
        print("Email analysis error:", repr(exc))
        raise HTTPException(
            status_code=500,
            detail=(
                "Email analysis could not be completed. "
                "Check the email service and backend terminal."
            ),
        ) from exc
# ============================================================
# START SERVER
# ============================================================
# Run from the TRINETRA_APP project root:
# python -m uvicorn backend.main:app --reload



'''
# ============================================================
# POLYMORPHISM ANALYSIS — SEPARATE EXPERIMENTAL ENDPOINT
# ============================================================
from backend.polymorphism_service import analyze_polymorphic_url

from fastapi import HTTPException

@app.post("/api/url/polymorphism")
async def analyze_polymorphism_endpoint(payload: dict):
    url = str(payload.get("url", "")).strip()

    if not url:
        raise HTTPException(status_code=400, detail="URL is required.")

    try:
        return analyze_polymorphic_url(url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Polymorphism analysis failed. Check the server terminal.",
        )
'''