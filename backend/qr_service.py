
"""
TRINETRA-MI QR Analysis Service

Decodes QR images and routes their contents to the appropriate analysis:
1. Website URLs -> QR URL phishing model + redirection analysis.
2. Payment/action URIs -> content indicators and review guidance.
3. Ordinary text or other content -> content classification.

The existing trained QR models are loaded once at module initialization.
This service does not explicitly retrain them for each scan.
"""

from pathlib import Path
import ipaddress
import re
import tempfile
from urllib.parse import urlsplit

import cv2
import numpy as np
from fastapi import UploadFile

from backend.models.qr_standalone import (
    analyze_url,
    decode_qr_image,
    load_or_train_models,
)

from backend.redirection_service import analyze_redirection


# ==================================================
# TRINETRA QR SERVICE CONFIGURATION
# ==================================================

MAX_IMAGE_BYTES = 10 * 1024 * 1024
MAX_IMAGE_PIXELS = 25_000_000

# Load existing QR models once.
# force_train=False avoids explicitly requesting a fresh training run.
# The behavior when model files are missing depends on qr_standalone.py.
vectorizer, svm_model, rf_model, model_info = load_or_train_models(
    force_train=False
)


# ==================================================
# CONTENT CLASSIFICATION
# ==================================================

def identify_qr_content(content: str) -> str:
    """Identify URL, payment/action URI, or ordinary QR content."""

    value = (content or "").strip()

    if not value:
        return "empty"

    # Payment, communication, and action URI schemes.
    if re.match(
        r"^(upi|paytm|phonepe|tez|bitcoin|ethereum|mailto|tel|sms):",
        value,
        re.IGNORECASE,
    ):
        return "payment_or_action_uri"

    # Conventional HTTP/HTTPS URLs.
    if re.match(r"^https?://", value, re.IGNORECASE):
        try:
            parsed = urlsplit(value)

            if (
                parsed.hostname
                and parsed.hostname.strip()
                and parsed.username is None
                and parsed.password is None
            ):
                # Accessing port validates malformed port values.
                parsed.port
                return "url"

        except ValueError:
            pass

        return "text_or_other"

    # Recognize domain-like content without a scheme.
    if not re.search(r"\s", value) and not value.startswith("//"):
        candidate = (
            value.split("/", 1)[0]
            .split("?", 1)[0]
            .split("#", 1)[0]
        )

        try:
            parsed = urlsplit("https://" + candidate)
            hostname = parsed.hostname or ""

            # Validate malformed port values.
            parsed.port

            if (
                hostname
                and parsed.username is None
                and parsed.password is None
            ):
                try:
                    ipaddress.ip_address(hostname)
                    is_ip = True
                except ValueError:
                    is_ip = False

                if is_ip:
                    return "url"

                # Avoid treating a single ordinary word as a domain.
                labels = hostname.rstrip(".").split(".")

                valid_labels = all(
                    label
                    and len(label) <= 63
                    and not label.startswith("-")
                    and not label.endswith("-")
                    and re.fullmatch(r"[a-zA-Z0-9-]+", label)
                    for label in labels
                )

                if (
                    len(labels) >= 2
                    and valid_labels
                    and len(labels[-1]) >= 2
                    and re.fullmatch(r"[a-zA-Z]+", labels[-1])
                ):
                    return "url"

        except ValueError:
            pass

    return "text_or_other"


# ==================================================
# EXISTING QR URL MODEL
# ==================================================

def analyze_qr_url(url: str) -> dict:
    """Analyze a decoded URL using the existing QR phishing model."""

    url = (url or "").strip()

    if not url:
        raise ValueError("Please provide a URL.")

    content_type = identify_qr_content(url)

    if content_type != "url":
        raise ValueError(
            "The decoded content is not a valid recognized website URL."
        )

    result = analyze_url(
        url,
        vectorizer,
        svm_model,
        rf_model,
        print_report=False,
    )

    return {
        "module": "TRINETRA QR Detection",
        "status": "success",
        "content_type": "url",
        "url": url,
        "analysis": result,
    }


# ==================================================
# COMBINED URL ANALYSIS FOR QR CONTENT
# ==================================================

def analyze_qr_decoded_url(url: str) -> dict:
    """Run QR URL phishing analysis and attempt redirection analysis."""

    url = (url or "").strip()

    if identify_qr_content(url) != "url":
        raise ValueError(
            "QR redirection analysis requires a recognized website URL."
        )

    # Run the existing QR URL model first.
    # If this fails, do not report the complete analysis as successful.
    qr_url_result = analyze_qr_url(url)

    redirection_result = None
    redirection_error = None

    try:
        redirection_result = analyze_redirection(url)

        # Do not interpret a partial/incomplete trace as a clean result.
        if isinstance(redirection_result, dict):
            status_value = str(
                redirection_result.get("status", "")
            ).lower()

            risk_value = str(
                redirection_result.get("risk_level", "")
            ).upper()

            if (
                status_value in {"partial", "incomplete", "error"}
                or risk_value == "INCOMPLETE"
            ):
                redirection_error = (
                    "Redirection analysis was incomplete. "
                    "The URL's full destination could not be confirmed."
                )

    except Exception:
        # Preserve the QR URL model result if redirection tracing fails.
        redirection_error = (
            "Redirection tracing could not be completed. "
            "This does not by itself mean the URL is malicious or safe."
        )

    return {
        "module": "TRINETRA QR + URL + Redirection Analysis",
        "status": "success",
        "content_type": "url",
        "decoded_content": url,
        "qr_url_analysis": qr_url_result,
        "redirection_analysis": redirection_result,
        "redirection_error": redirection_error,
        "note": (
            "The QR URL model and redirection service provide "
            "separate signals. Review both results together. "
            "An incomplete redirection trace must not be treated "
            "as proof that a URL is safe."
        ),
    }


# ==================================================
# NON-URL QR CONTENT
# ==================================================

def analyze_qr_non_url(content: str) -> dict:
    """Handle payment URIs, contact details, and ordinary text."""

    value = (content or "").strip()
    content_type = identify_qr_content(value)
    indicators = []
    lower_value = value.lower()

    if content_type == "empty":
        raise ValueError("The decoded QR content is empty.")

    if content_type == "payment_or_action_uri":

        if lower_value.startswith(
            ("upi:", "paytm:", "phonepe:", "tez:")
        ):
            indicators.append(
                "Payment-related URI detected. Verify the recipient "
                "and payment amount before authorizing a transaction."
            )

        elif lower_value.startswith(("mailto:", "tel:", "sms:")):
            indicators.append(
                "The QR code contains an email, phone, or messaging action. "
                "Verify the destination before continuing."
            )

        elif lower_value.startswith(("bitcoin:", "ethereum:")):
            indicators.append(
                "Cryptocurrency payment URI detected. Verify the "
                "recipient address and amount independently."
            )

    elif re.search(
        r"\b(?:upi|payment|pay|account|account number|bank|transfer)\b",
        lower_value,
    ):
        indicators.append(
            "Payment-related wording detected. Verify any account "
            "or payment details independently."
        )

    return {
        "module": "TRINETRA QR Content Analysis",
        "status": "success",
        "content_type": content_type,
        "decoded_content": value,
        "analysis": {
            "classification": (
                "PAYMENT OR ACTION URI"
                if content_type == "payment_or_action_uri"
                else "TEXT / NON-URL CONTENT"
            ),
            "indicators": indicators,
            "risk_level": "REVIEW" if indicators else "UNASSESSED",
            "note": (
                "The existing URL phishing model was not applied "
                "because the decoded content is not a website URL. "
                "This result does not certify the content as safe."
            ),
        },
    }


# ==================================================
# QR IMAGE UPLOAD AND CONTENT-AWARE ROUTING
# ==================================================

async def analyze_qr_upload(file: UploadFile) -> dict:
    """Decode an uploaded QR image and route according to its content."""

    # Read at most one byte above the configured limit.
    # This prevents loading an arbitrarily large upload into memory.
    contents = await file.read(MAX_IMAGE_BYTES + 1)

    if not contents:
        raise ValueError("The uploaded image is empty.")

    if len(contents) > MAX_IMAGE_BYTES:
        raise ValueError("Image exceeds the 10 MB upload limit.")

    # Decode image bytes using OpenCV.
    image_array = np.frombuffer(contents, dtype=np.uint8)
    image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)

    if image is None:
        raise ValueError("Please upload a valid image file.")

    # Check decoded image dimensions to reduce excessive image processing.
    height, width = image.shape[:2]

    if height <= 0 or width <= 0:
        raise ValueError("The uploaded image has invalid dimensions.")

    if height * width > MAX_IMAGE_PIXELS:
        raise ValueError(
            "The image dimensions are too large to process safely."
        )

    # Write the image to a temporary path and close it before the
    # existing QR decoder attempts to read it.
    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            suffix=".png",
            delete=False,
        ) as temp:
            temp_path = temp.name

        if not cv2.imwrite(temp_path, image):
            raise ValueError("Could not process the uploaded image.")

        decoded_content = decode_qr_image(temp_path)

    finally:
        if temp_path:
            Path(temp_path).unlink(missing_ok=True)

    if not decoded_content or not decoded_content.strip():
        raise ValueError(
            "No readable QR content was found in the uploaded image."
        )

    decoded_content = decoded_content.strip()
    content_type = identify_qr_content(decoded_content)

    if content_type == "empty":
        raise ValueError("The decoded QR content is empty.")

    if content_type == "url":
        result = analyze_qr_decoded_url(decoded_content)
    else:
        result = analyze_qr_non_url(decoded_content)

    # Preserve the fields expected by the existing backend and website.
    result["decoded_content"] = decoded_content
    result["input_type"] = "qr_image"

    return result
