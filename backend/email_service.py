
"""
TRINETRA-MI Email Analysis Service

Loads the trained email classifier and predicts whether an email is safe
or unsafe. Returns an unsafe-email probability, risk level, supporting
indicators, and model information.

Training is performed separately by train_email_model.py.
This service does not retrain the model during prediction.
"""

from functools import lru_cache
from pathlib import Path
import re

import joblib


# ------------------------------------------------------------
# 1. MODEL PATHS
# ------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"

MODEL_PATH = MODEL_DIR / "email_model.joblib"
INFO_PATH = MODEL_DIR / "email_model_info.joblib"

MAX_EMAIL_LENGTH = 200_000

HIGH_RISK_THRESHOLD = 70.0
MEDIUM_RISK_THRESHOLD = 35.0


# ------------------------------------------------------------
# 2. LOAD THE TRAINED MODEL
# ------------------------------------------------------------

@lru_cache(maxsize=1)
def load_email_model():
    """Load the trained email model once and reuse it."""

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Email model not found: {MODEL_PATH}. "
            "Run train_email_model.py first."
        )

    model = joblib.load(MODEL_PATH)

    if not hasattr(model, "predict"):
        raise TypeError(
            "The saved email model does not support prediction."
        )

    return model


@lru_cache(maxsize=1)
def load_email_model_info():
    """Load training metadata when available."""

    if not INFO_PATH.exists():
        return {}

    try:
        info = joblib.load(INFO_PATH)
        return info if isinstance(info, dict) else {}
    except Exception:
        # Metadata is optional; prediction can still use the model.
        return {}


# ------------------------------------------------------------
# 3. INPUT VALIDATION AND CLEANING
# ------------------------------------------------------------

def clean_email_text(email_text):
    """Validate and normalize email text without removing meaning."""

    if email_text is None:
        raise ValueError("Please enter email text.")

    text = str(email_text).strip()

    if not text:
        raise ValueError("Please enter email text.")

    if len(text) > MAX_EMAIL_LENGTH:
        raise ValueError(
            "Email text is too long. "
            f"Maximum length is {MAX_EMAIL_LENGTH:,} characters."
        )

    # Preserve punctuation, URLs, and suspicious keywords.
    text = re.sub(r"\s+", " ", text)

    return text


# ------------------------------------------------------------
# 4. UNSAFE-EMAIL PROBABILITY
# ------------------------------------------------------------

def _get_unsafe_probability(model, email_text):
    """
    Return the probability assigned to class 1 (Unsafe Email).

    The training pipeline must map:
        0 = Safe Email
        1 = Unsafe Email

    A model without predict_proba cannot provide the probability required
    by this service, so it must not be given an invented risk score.
    """

    if not hasattr(model, "predict_proba"):
        raise TypeError(
            "The email model does not support predict_proba(). "
            "Check the trained model and training pipeline."
        )

    probabilities = model.predict_proba([email_text])[0]
    classes = list(getattr(model, "classes_", []))

    if 1 not in classes:
        raise ValueError(
            "The email model does not contain class 1 (Unsafe Email). "
            "Check the label mapping in train_email_model.py."
        )

    unsafe_index = classes.index(1)
    probability = float(probabilities[unsafe_index])

    if not 0.0 <= probability <= 1.0:
        raise ValueError(
            "The email model returned an invalid probability."
        )

    return probability * 100.0


# ------------------------------------------------------------
# 5. SUPPORTING EMAIL INDICATORS
# ------------------------------------------------------------

def _get_email_indicators(text):
    """
    Identify simple warning indicators to support the model result.

    These indicators are not independent proof of phishing.
    The model prediction remains the primary classification.
    """

    reasons = []
    lower_text = text.lower()

    # Web links
    if re.search(
        r"https?://|www\.",
        text,
        flags=re.IGNORECASE,
    ):
        reasons.append("The message contains a web link.")

    # Urgency and suspicious wording
    urgency_terms = (
        "urgent",
        "immediately",
        "account suspended",
        "verify your account",
        "act now",
        "password",
        "click here",
        "payment required",
        "limited time",
        "confirm your identity",
        "unusual activity",
        "update your account",
    )

    matched_terms = [
        term for term in urgency_terms
        if term in lower_text
    ]

    if matched_terms:
        reasons.append(
            "Potentially suspicious wording detected: "
            + ", ".join(matched_terms)
            + "."
        )

    # Requests for sensitive information
    sensitive_patterns = (
        r"\b(?:send|share|provide|enter)\b.{0,50}"
        r"\b(?:password|otp|one[- ]time password|pin|"
        r"bank details|card details)\b",
        r"\b(?:password|otp|one[- ]time password|pin|"
        r"bank details|card details)\b.{0,50}"
        r"\b(?:send|share|provide|enter)\b",
    )

    if any(
        re.search(pattern, lower_text)
        for pattern in sensitive_patterns
    ):
        reasons.append(
            "The message may request sensitive or financial information."
        )

    if not reasons:
        reasons.append(
            "No matching warning indicators were found by the "
            "basic indicator checks."
        )

    return reasons


# ------------------------------------------------------------
# 6. MAIN EMAIL ANALYSIS
# ------------------------------------------------------------

def analyse_email(email_text):
    """Analyze email text and return the prediction and risk assessment."""

    text = clean_email_text(email_text)
    model = load_email_model()

    # The model predicts the class.
    prediction = model.predict([text])[0]

    try:
        prediction_class = int(prediction)
    except (TypeError, ValueError):
        raise ValueError(
            f"Unexpected email model prediction: {prediction!r}. "
            "Expected class 0 (Safe) or class 1 (Unsafe)."
        )

    if prediction_class not in (0, 1):
        raise ValueError(
            f"Unexpected email model prediction: {prediction_class}. "
            "Expected class 0 (Safe) or class 1 (Unsafe)."
        )

    # Calculate the unsafe probability independently of the predicted class.
    risk_score = round(
        _get_unsafe_probability(model, text),
        2,
    )

    is_unsafe = prediction_class == 1

    prediction_label = (
        "Unsafe Email" if is_unsafe else "Safe Email"
    )

    # Apply risk bands consistently to the unsafe probability.
    if risk_score >= HIGH_RISK_THRESHOLD:
        risk_level = "HIGH"
        risk_description = "high"
    elif risk_score >= MEDIUM_RISK_THRESHOLD:
        risk_level = "MEDIUM"
        risk_description = "moderate"
    else:
        risk_level = "LOW"
        risk_description = "low"

    reasons = [
        (
            "The email model classified the message as unsafe."
            if is_unsafe
            else "The email model classified the message as safe."
        ),
        (
            f"The model assigned a {risk_description} probability "
            "to the unsafe-email class."
        ),
    ]

    reasons.extend(_get_email_indicators(text))

    # Confidence is the model probability of its predicted class.
    confidence = round(
        risk_score if is_unsafe else 100.0 - risk_score,
        2,
    )

    return {
        "module": "TRINETRA Email Analysis",
        "status": "success",
        "input_type": "email",
        "prediction": prediction_label,
        "prediction_class": prediction_class,
        "is_unsafe": is_unsafe,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "confidence": confidence,
        "reasons": reasons,
        "analyzed_text": text,
        "model_type": type(model).__name__,
        "note": (
            "The risk score is the model's estimated probability "
            "for the unsafe-email class. It is not a guarantee of "
            "maliciousness or safety. Probability calibration and "
            "real-world performance depend on the training data "
            "and model evaluation."
        ),
    }


# ------------------------------------------------------------
# 7. COMPATIBILITY ALIASES
# ------------------------------------------------------------

# Keep these aliases for existing imports and callers in main.py.

def analyze_email(email_text):
    return analyse_email(email_text)


def analyse_email_text(email_text):
    return analyse_email(email_text)


def analyze_email_text(email_text):
    return analyse_email(email_text)


# ------------------------------------------------------------
# 8. SERVICE STATUS
# ------------------------------------------------------------

def service_status():
    """Report whether the model and its training metadata are available."""

    model_exists = MODEL_PATH.exists()
    info_exists = INFO_PATH.exists()

    return {
        "available": model_exists,
        "model_loaded": load_email_model.cache_info().currsize > 0,
        "model_file_exists": model_exists,
        "info_file_exists": info_exists,
        "model_path": str(MODEL_PATH),
        "model_type": (
            type(load_email_model()).__name__
            if model_exists
            else None
        ),
    }
