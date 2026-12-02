
"""
TRINETRA-MI SMS and Screenshot OCR Analysis Service.

Uses the trained SMS classifier and the decision threshold saved by
train_sms_model.py. EasyOCR extracts text from uploaded screenshots.

Class mapping:
    0 = ham / likely legitimate
    1 = spam / potentially unsafe
"""

from functools import lru_cache
from io import BytesIO
from pathlib import Path
import re

import easyocr
import joblib
import numpy as np
from PIL import Image, ImageOps


# ============================================================
# 1. PATHS AND SETTINGS
# ============================================================

ROOT = Path(__file__).resolve().parent

MODEL_PATH = ROOT / "models" / "sms_model.joblib"
INFO_PATH = ROOT / "models" / "sms_model_info.joblib"

MAX_IMAGE_BYTES = 10 * 1024 * 1024
MAX_TEXT_LENGTH = 100_000

DEFAULT_SPAM_THRESHOLD = 0.50


# ============================================================
# 2. LOAD TRAINED MODEL AND METADATA
# ============================================================

@lru_cache(maxsize=1)
def load_sms_model():
    """Load the trained model and metadata once."""

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"SMS model not found: {MODEL_PATH}. "
            "Run: python backend/train_sms_model.py"
        )

    model = joblib.load(MODEL_PATH)

    if INFO_PATH.exists():
        info = joblib.load(INFO_PATH)
    else:
        info = {}

    if not isinstance(info, dict):
        raise ValueError(
            "SMS model metadata is invalid. "
            "Retrain the model using train_sms_model.py."
        )

    classes = list(getattr(model, "classes_", []))

    if 0 not in classes or 1 not in classes:
        raise ValueError(
            "SMS model must contain class 0 (ham) and class 1 (spam). "
            "Check the class mapping in train_sms_model.py."
        )

    if not hasattr(model, "predict_proba"):
        raise ValueError(
            "SMS model must support predict_proba()."
        )

    # Read the threshold selected by the training script.
    # Older metadata safely falls back to 0.50.
    try:
        threshold = float(
            info.get("spam_threshold", DEFAULT_SPAM_THRESHOLD)
        )
    except (TypeError, ValueError):
        threshold = DEFAULT_SPAM_THRESHOLD

    if not 0.0 < threshold < 1.0:
        threshold = DEFAULT_SPAM_THRESHOLD

    return model, info, threshold


@lru_cache(maxsize=1)
def load_ocr_reader():
    """Create and reuse the English OCR reader."""

    return easyocr.Reader(["en"], gpu=False)


# ============================================================
# 3. TEXT CLEANING
# ============================================================

def clean_text(text: str) -> str:
    """Normalize whitespace while preserving message content."""

    if text is None:
        return ""

    text = str(text)
    text = re.sub(r"\s+", " ", text)

    return text.strip()


# ============================================================
# 4. SUPPORTING WARNING INDICATORS
# ============================================================

def _get_sms_indicators(text: str) -> list:
    """
    Identify common warning indicators.

    These indicators provide context only. They do not independently
    determine the model's prediction or risk score.
    """

    lower_text = text.lower()
    indicators = []

    if re.search(
        r"https?://|www\.",
        lower_text,
        flags=re.IGNORECASE,
    ):
        indicators.append("Contains a web link.")

    if re.search(
        r"\b(otp|password|pin|bank details|verification code)\b",
        lower_text,
    ):
        indicators.append(
            "Mentions sensitive credentials or verification."
        )

    if re.search(
        r"\b(urgent|immediately|act now|account blocked|suspended)\b",
        lower_text,
    ):
        indicators.append(
            "Uses urgency or account-pressure language."
        )

    if re.search(
        r"\b(prize|winner|won|claim|free gift|cash reward)\b",
        lower_text,
    ):
        indicators.append(
            "Contains prize or reward-related wording."
        )

    if re.search(
        r"\b(click here|verify your account|payment required)\b",
        lower_text,
    ):
        indicators.append(
            "Contains a request to click, verify, or make a payment."
        )

    return indicators


# ============================================================
# 5. SMS TEXT ANALYSIS
# ============================================================

def analyse_sms(text: str) -> dict:
    """
    Classify an SMS using the saved model and selected spam threshold.

    risk_score:
        Estimated probability of the spam class, expressed as a percentage.

    prediction:
        Determined using the saved spam threshold.

    risk_level:
        LOW, MEDIUM, or HIGH based on the risk score.
    """

    text = clean_text(text)

    if not text:
        raise ValueError("Please enter an SMS message.")

    if len(text) > MAX_TEXT_LENGTH:
        raise ValueError(
            f"SMS text is too long. Maximum length is "
            f"{MAX_TEXT_LENGTH:,} characters."
        )

    model, info, threshold = load_sms_model()

    # Calculate probabilities using the actual saved model.
    probabilities = model.predict_proba([text])[0]
    classes = list(model.classes_)

    spam_index = classes.index(1)
    spam_probability = float(probabilities[spam_index])

    if not 0.0 <= spam_probability <= 1.0:
        raise ValueError(
            "The SMS model returned an invalid spam probability."
        )

    # Risk always means estimated probability of the spam class.
    risk_score = round(spam_probability * 100.0, 2)

    # IMPORTANT:
    # Use the threshold saved by train_sms_model.py.
    # Do not use model.predict() for the final spam/ham decision.
    is_spam = spam_probability >= threshold
    prediction_class = 1 if is_spam else 0

    # Keep the existing website's risk bands.
    if risk_score >= 70:
        risk_level = "HIGH"
    elif risk_score >= 35:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    # Confidence is the probability assigned to the chosen class.
    confidence = round(
        spam_probability * 100.0
        if is_spam
        else (1.0 - spam_probability) * 100.0,
        2,
    )

    indicators = _get_sms_indicators(text)

    if is_spam:
        reasons = [
            "The SMS model classified this message as potentially unsafe."
        ]
    else:
        reasons = [
            "The SMS model classified this message as likely legitimate."
        ]

    reasons.append(
        f"Estimated spam probability: {risk_score:.2f}%. "
        f"Classification threshold: {threshold * 100:.2f}%."
    )

    reasons.extend(indicators)

    if not indicators:
        reasons.append(
            "No common warning indicators were detected. "
            "This does not guarantee that the message is safe."
        )

    return {
        "module": "TRINETRA SMS Detection",
        "status": "success",
        "input_type": "text",
        "prediction": (
            "SPAM / POTENTIALLY UNSAFE"
            if is_spam
            else "HAM / LIKELY LEGITIMATE"
        ),
        "prediction_class": prediction_class,
        "is_spam": is_spam,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "confidence": confidence,
        "message": text,
        "reasons": reasons,
        "model_info": info,
        "disclaimer": (
            "This is an automated screening result, not proof that a "
            "message is safe or malicious. The risk score represents "
            "the model's estimated spam probability; probabilities "
            "may not be perfectly calibrated."
        ),
    }


# ============================================================
# 6. SMS SCREENSHOT OCR ANALYSIS
# ============================================================

def analyse_sms_image(image_bytes: bytes) -> dict:
    """Extract text from an SMS screenshot and analyze that text."""

    if not image_bytes:
        raise ValueError("The uploaded image is empty.")

    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise ValueError("Image exceeds the 10 MB upload limit.")

    try:
        with Image.open(BytesIO(image_bytes)) as image:
            image = ImageOps.exif_transpose(image).convert("RGB")
            image.load()
            image_array = np.array(image)

    except Exception as exc:
        raise ValueError(
            "Please upload a valid PNG, JPEG, or supported image."
        ) from exc

    try:
        reader = load_ocr_reader()

        lines = reader.readtext(
            image_array,
            detail=0,
            paragraph=True,
        )

    except Exception as exc:
        raise RuntimeError(
            "OCR could not process this image. Please try again "
            "with a clearer screenshot."
        ) from exc

    extracted_text = clean_text(" ".join(lines))

    if not extracted_text:
        raise ValueError(
            "No readable text was detected. "
            "Try uploading a clearer screenshot."
        )

    # The same model, threshold, and risk calculation are used
    # for both typed SMS messages and OCR-extracted text.
    result = analyse_sms(extracted_text)

    result["module"] = "TRINETRA SMS Screenshot OCR"
    result["input_type"] = "image"
    result["ocr_text"] = extracted_text

    return result


# ============================================================
# 7. BACKWARD-COMPATIBLE FUNCTION NAMES
# ============================================================

def analyze_sms(text: str) -> dict:
    """American-English alias for existing callers."""

    return analyse_sms(text)


def analyze_sms_image(image_bytes: bytes) -> dict:
    """American-English alias for screenshot analysis."""

    return analyse_sms_image(image_bytes)


# ============================================================
# 8. SERVICE STATUS
# ============================================================

def service_status() -> dict:
    """Report model and OCR availability without forcing OCR initialization."""

    model_exists = MODEL_PATH.exists()
    info_exists = INFO_PATH.exists()

    status = {
        "service": "SMS and OCR Detection",
        "available": model_exists,
        "model_exists": model_exists,
        "model_info_exists": info_exists,
        "model_loaded": load_sms_model.cache_info().currsize > 0,
        "ocr_library": "EasyOCR",
        "ocr_reader_loaded": load_ocr_reader.cache_info().currsize > 0,
        "model_path": str(MODEL_PATH),
        "info_path": str(INFO_PATH),
    }

    if model_exists:
        try:
            _, info, threshold = load_sms_model()
            status["spam_threshold"] = threshold
            status["model_name"] = info.get("model_name")
            status["model_version"] = info.get("version")
        except Exception as exc:
            status["available"] = False
            status["load_error"] = str(exc)

    return status
