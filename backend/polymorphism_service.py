
import math
import pickle
import re
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote

import pandas as pd


# ============================================================
# TRINETRA - POLYMORPHISM DETECTION SERVICE
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "polymorphism" / "xgb_polymorphic_model.pkl"

_model = None
_feature_names = None


def load_model():
    """Load the trained XGBoost model once."""
    global _model, _feature_names

    if _model is not None:
        return _model

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Polymorphism model not found: {MODEL_PATH}"
        )

    with open(MODEL_PATH, "rb") as file:
        _model = pickle.load(file)

    _feature_names = _model.get_booster().feature_names

    if not _feature_names:
        _model = None
        raise ValueError(
            "The model does not contain feature names. "
            "Check the model training file."
        )

    return _model


def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0

    entropy = 0.0

    for character in set(text):
        probability = text.count(character) / len(text)
        entropy -= probability * math.log2(probability)

    return entropy


def normalize_url(url: str) -> str:
    url = str(url).strip()

    if not url:
        raise ValueError("Please provide a URL.")

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)

    if not parsed.hostname:
        raise ValueError("The supplied URL is invalid.")

    return url


def extract_polymorphic_features(url: str) -> dict:
    """
    Keep these feature calculations consistent with
    unified_pipeline.py, which trained the model.
    """
    url = normalize_url(url)
    parsed = urlparse(url)

    domain = parsed.netloc
    path = parsed.path
    query = parsed.query

    features = {}

    features["url_length"] = len(url)
    features["url_entropy"] = calculate_entropy(url)
    features["digit_ratio"] = (
        sum(character.isdigit() for character in url) / len(url)
        if url else 0
    )

    features["qty_dots"] = url.count(".")
    features["qty_percent"] = url.count("%")
    features["qty_question"] = url.count("?")
    features["qty_equal"] = url.count("=")
    features["qty_slash"] = url.count("/")
    features["qty_at"] = url.count("@")

    features["domain_length"] = len(domain)
    features["domain_entropy"] = calculate_entropy(domain)
    features["domain_hyphens"] = domain.count("-")
    features["path_hyphens"] = path.count("-")

    domain_parts = domain.split(".")
    features["qty_subdomains"] = max(0, len(domain_parts) - 2)

    features["has_ip"] = int(
        bool(
            re.search(
                r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                parsed.hostname or ""
            )
        )
    )

    # Match the keyword list used during model training.
    keywords = [
        "login", "verify", "secure", "update", "banking",
        "account", "signin", "cgi-bin", "webscr", "auth",
        "paypal", "apple", "netflix", "amazon"
    ]

    subdomain_string = (
        ".".join(domain_parts[:-2]).lower()
        if len(domain_parts) > 2
        else domain.lower()
    )

    features["kw_in_subdomain"] = int(
        any(keyword in subdomain_string for keyword in keywords)
    )

    features["kw_in_path"] = int(
        any(
            keyword in path.lower() or keyword in query.lower()
            for keyword in keywords
        )
    )

    features["has_any_keyword"] = int(
        any(keyword in url.lower() for keyword in keywords)
    )

    return features


def analyze_polymorphism(url: str) -> dict:
    """
    Analyze a URL and return a structured result
    suitable for integration with the TRINETRA backend.
    """
    try:
        normalized_url = normalize_url(url)
        parsed = urlparse(normalized_url)
        hostname = (parsed.hostname or "").lower().rstrip(".")
        decoded_url = unquote(normalized_url).lower()

        model = load_model()

        features = extract_polymorphic_features(normalized_url)

        # Ensure feature order matches the trained XGBoost model.
        input_df = pd.DataFrame(
            [[features.get(name, 0) for name in _feature_names]],
            columns=_feature_names
        )

        probabilities = model.predict_proba(input_df)[0]
        classes = list(model.classes_)

        phishing_index = classes.index(1)
        phishing_probability = float(
            probabilities[phishing_index]
        )
        ml_risk = phishing_probability * 100

        # Heuristic indicators supplement the model.
        reasons = []
        heuristic_risk = 0.0

        trusted_domains = [
            "google.com",
            "wikipedia.org",
            "github.com",
            "microsoft.com",
            "apple.com",
            "amazon.com",
            "netflix.com",
            "paypal.com",
        ]

        is_trusted_domain = any(
            hostname == domain or hostname.endswith("." + domain)
            for domain in trusted_domains
        )

        # Detect misleading brand names in non-official domains.
        monitored_brands = [
            "google", "wikipedia", "microsoft", "paypal",
            "apple", "amazon", "netflix", "github"
        ]

        brand_in_hostname = any(
            brand in hostname for brand in monitored_brands
        )

        if brand_in_hostname and not is_trusted_domain:
            reasons.append(
                "A monitored brand name appears in a non-official domain."
            )
            heuristic_risk = max(heuristic_risk, 65.0)

        # Detect suspicious redirect parameters.
        redirect_parameters = {
            "url", "redirect", "next", "target",
            "link", "location", "destination"
        }

        query_parameters = parse_qs(parsed.query)
        redirect_detected = False

        for key, values in query_parameters.items():
            if key.lower() in redirect_parameters:
                for value in values:
                    destination = unquote(value).lower()

                    if (
                        re.search(
                            r"https?://(?:\d{1,3}\.){3}\d{1,3}",
                            destination
                        )
                        or any(
                            brand in destination
                            for brand in monitored_brands
                        )
                    ):
                        redirect_detected = True
                        break

            if redirect_detected:
                break

        if redirect_detected:
            reasons.append(
                "A redirect parameter contains a potentially suspicious destination."
            )
            heuristic_risk = max(heuristic_risk, 90.0)

        # Do not let the model alone override explicit heuristic evidence.
        risk_score = max(ml_risk, heuristic_risk)

        if risk_score >= 70:
            risk_level = "HIGH"
            verdict = "HIGH RISK - REVIEW BEFORE PROCEEDING"
        elif risk_score >= 35:
            risk_level = "MEDIUM"
            verdict = "SUSPICIOUS - VERIFY THIS DESTINATION"
        else:
            risk_level = "LOW"
            verdict = "LOW RISK - NO STRONG SIGNALS DETECTED"

        if not reasons:
            reasons.append(
                "No additional polymorphism indicators were triggered."
            )

        return {
            "module": "TRINETRA Polymorphism Detection",
            "status": "success",
            "url": normalized_url,
            "hostname": hostname,
            "classification": (
                "PHISHING" if phishing_probability >= 0.5
                else "LEGITIMATE"
            ),
            "phishing_probability": round(ml_risk, 2),
            "heuristic_risk": round(heuristic_risk, 2),
            "risk_score": round(risk_score, 2),
            "risk_level": risk_level,
            "verdict": verdict,
            "reasons": reasons,
            "features_used": len(_feature_names),
        }

    except (ValueError, FileNotFoundError) as error:
        return {
            "module": "TRINETRA Polymorphism Detection",
            "status": "error",
            "url": str(url),
            "error": str(error),
        }

    except Exception as error:
        return {
            "module": "TRINETRA Polymorphism Detection",
            "status": "error",
            "url": str(url),
            "error": f"Polymorphism analysis failed: {error}",
        }

# Optional alias for convenient backend integration.
analyze_polymorphic_url = analyze_polymorphism
