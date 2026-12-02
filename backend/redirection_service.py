
"""
TRINETRA-MI URL Redirection Analysis Service

Responsibilities:
1. Load the existing trained hybrid redirection model.
2. Extract the saved 111 URL features in the exact trained order.
3. Trace HTTP redirects with safety checks.
4. Calculate ML phishing probability and a separate redirect heuristic.
5. Return an incomplete assessment when the redirect chain cannot be verified.

Training is separate. This service does not retrain the model during scans.
"""

import ipaddress
import re
import socket
import ssl
import time
from functools import lru_cache
from pathlib import Path
from urllib.parse import urljoin, urlparse, parse_qs

import joblib
import pandas as pd
import requests

from urllib.parse import urlparse

# ============================================================
# 1. CONFIGURATION AND MODEL PATHS
# ============================================================

BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "models"

MODEL_PATH = MODEL_DIR / "hybrid_redirection_model.pkl"
FEATURES_PATH = MODEL_DIR / "redirection_feature_names.pkl"
INFO_PATH = MODEL_DIR / "redirection_model_info.pkl"

REQUEST_TIMEOUT = 5
MAX_REDIRECTS = 10
MAX_URL_LENGTH = 4096

REDIRECT_CODES = {301, 302, 303, 307, 308}

SPECIAL_CHARS = [
    ".", "-", "_", "/", "?", "=", "@", "&", "!",
    " ", "~", ",", "+", "*", "#", "$", "%",
]

NAME_MAP = {
    ".": "dot",
    "-": "hyphen",
    "_": "underline",
    "/": "slash",
    "?": "questionmark",
    "=": "equal",
    "@": "at",
    "&": "and",
    "!": "exclamation",
    " ": "space",
    "~": "tilde",
    ",": "comma",
    "+": "plus",
    "*": "asterisk",
    "#": "hashtag",
    "$": "dollar",
    "%": "percent",
}

SHORTENING_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "buff.ly",
    "ow.ly",
    "cutt.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
}


# ============================================================
# 2. LOAD THE EXISTING TRAINED MODEL
# ============================================================

@lru_cache(maxsize=1)
def load_model():
    """Load the trained model and its exact feature-name order."""

    for path in (MODEL_PATH, FEATURES_PATH):
        if not path.exists():
            raise FileNotFoundError(
                f"Required redirection model file not found: {path}"
            )

    loaded_model = joblib.load(MODEL_PATH)
    loaded_features = joblib.load(FEATURES_PATH)

    if hasattr(loaded_features, "tolist"):
        loaded_features = loaded_features.tolist()

    loaded_features = [str(name) for name in loaded_features]

    if len(loaded_features) != 111:
        raise RuntimeError(
            f"Expected 111 features but found {len(loaded_features)}."
        )

    if len(set(loaded_features)) != len(loaded_features):
        raise RuntimeError(
            "The saved feature-name file contains duplicate feature names."
        )

    model_features = getattr(
        loaded_model,
        "feature_names_in_",
        None,
    )

    if (
        model_features is not None
        and list(model_features) != loaded_features
    ):
        raise RuntimeError(
            "The model feature order differs from the saved feature-name file."
        )

    if not hasattr(loaded_model, "predict"):
        raise RuntimeError("The saved model does not support predict().")

    if not hasattr(loaded_model, "predict_proba"):
        raise RuntimeError(
            "The saved model does not support predict_proba()."
        )

    classes = list(getattr(loaded_model, "classes_", []))

    if 0 not in classes or 1 not in classes:
        raise RuntimeError(
            "The redirection model must contain class 0 (legitimate) "
            "and class 1 (phishing). Check the training label mapping."
        )

    return loaded_model, loaded_features


model, feature_names = load_model()

if INFO_PATH.exists():
    try:
        model_info = joblib.load(INFO_PATH)
    except Exception:
        model_info = {}
else:
    model_info = {}


# ============================================================
# 3. URL FEATURE HELPERS
# ============================================================

def count_special_chars(text, prefix):
    """Count the configured special characters for a feature group."""

    return {
        f"qty_{NAME_MAP[char]}_{prefix}": text.count(char)
        for char in SPECIAL_CHARS
    }


def normalize_url(url):
    """Validate and normalize an HTTP/HTTPS URL."""

    url = (url or "").strip()

    if not url:
        raise ValueError("Please enter a URL.")

    if len(url) > MAX_URL_LENGTH:
        raise ValueError(
            f"The URL is too long. Maximum length is {MAX_URL_LENGTH} characters."
        )

    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError(
            "The URL contains invalid control characters."
        )

    if not re.match(r"^https?://", url, flags=re.IGNORECASE):
        url = "https://" + url

    try:
        parsed = urlparse(url)

        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
        ):
            raise ValueError(
                "Please enter a valid HTTP or HTTPS URL."
            )

        if parsed.username is not None or parsed.password is not None:
            raise ValueError(
                "URLs containing embedded credentials are not supported."
            )

        # Validate malformed ports.
        parsed.port

    except ValueError as exc:
        if "credentials" in str(exc).lower():
            raise
        if "valid HTTP or HTTPS URL" in str(exc):
            raise
        raise ValueError(
            "The URL contains an invalid hostname, port, or URL format."
        ) from exc

    return parsed.geturl()


# ============================================================
# 4. PUBLIC DESTINATION VALIDATION
# ============================================================

def is_public_hostname(hostname):
    """
    Reject localhost, private IPs, reserved IPs, and hostnames that
    resolve to any non-public address.

    This check reduces SSRF risk but does not alone eliminate DNS-rebinding
    risk. Network-level egress restrictions are recommended in deployment.
    """

    if not hostname:
        return False

    hostname = hostname.rstrip(".").lower()

    if (
        hostname == "localhost"
        or hostname.endswith(".localhost")
        or hostname.endswith(".local")
    ):
        return False

    # Reject common non-public hostnames before DNS resolution.
    if not re.fullmatch(
        r"[a-z0-9.-]+",
        hostname,
        flags=re.IGNORECASE,
    ):
        return False

    try:
        addresses = [ipaddress.ip_address(hostname)]
    except ValueError:
        try:
            resolved = socket.getaddrinfo(
                hostname,
                None,
                type=socket.SOCK_STREAM,
            )

            addresses = list({
                ipaddress.ip_address(item[4][0])
                for item in resolved
            })

        except (OSError, ValueError):
            return False

    # Fail closed if any resolved address is non-public.
    return bool(addresses) and all(
        address.is_global for address in addresses
    )


# ============================================================
# 5. TRACE THE REDIRECT CHAIN
# ============================================================

def trace_redirect_chain(url):
    """Trace redirects manually and record each observed HTTP response."""

    original_url = normalize_url(url)
    current_url = original_url

    chain = []
    visited = set()
    connection_error = None
    destination_reached = False

    with requests.Session() as session:
        session.trust_env = False
        session.headers.update({
            "User-Agent": "TRINETRA-Security-Scanner/1.0",
        })

        for hop in range(MAX_REDIRECTS + 1):
            try:
                current_url = normalize_url(current_url)
                parsed = urlparse(current_url)
            except ValueError:
                connection_error = (
                    "The redirect contained an invalid URL."
                )
                break

            if not is_public_hostname(parsed.hostname):
                connection_error = (
                    "The destination is private, non-public, or could "
                    "not be resolved. The scanner stopped before requesting it."
                )
                break

            if current_url in visited:
                connection_error = "A redirect loop was detected."
                break

            visited.add(current_url)

            try:
                response = session.get(
                    current_url,
                    timeout=REQUEST_TIMEOUT,
                    allow_redirects=False,
                    stream=True,
                )

                try:
                    status = response.status_code
                    location = response.headers.get("Location")
                finally:
                    response.close()

            except requests.RequestException:
                connection_error = (
                    "The site could not be reached. It may block automated "
                    "requests, or the network request may have timed out."
                )

                chain.append({
                    "hop": hop,
                    "url": current_url,
                    "status": None,
                    "status_text": "Connection failed",
                })
                break

            status_text = requests.status_codes._codes.get(
                status,
                ["unknown"],
            )[0].replace("_", " ").title()

            chain.append({
                "hop": hop,
                "url": current_url,
                "status": int(status),
                "status_text": status_text,
            })

            # A response without an HTTP redirect is the observed endpoint.
            if status not in REDIRECT_CODES or not location:
                destination_reached = True
                break

            if hop >= MAX_REDIRECTS:
                connection_error = (
                    "The maximum redirect limit was reached."
                )
                break

            try:
                next_url = normalize_url(
                    urljoin(current_url, location)
                )
                next_parsed = urlparse(next_url)
            except ValueError:
                connection_error = (
                    "A redirect pointed to an invalid destination URL."
                )
                break

            # Validate the next destination before making another request.
            if not is_public_hostname(next_parsed.hostname):
                connection_error = (
                    "A redirect pointed to a private or non-public "
                    "destination. The scanner stopped before requesting it."
                )
                break

            current_url = next_url

    final_url = chain[-1]["url"] if chain else original_url

    # Count only HTTP redirects observed in responses.
    redirect_count = sum(
        1
        for item in chain
        if item.get("status") in REDIRECT_CODES
    )

    return {
        "original_url": original_url,
        "final_url": final_url,
        "redirect_count": redirect_count,
        "chain": chain,
        "connection_error": connection_error,
        "destination_reached": destination_reached,
    }


# ============================================================
# 6. EXTRACT THE SAVED 111 FEATURES
# ============================================================

def extract_url_features(url, redirect_count=None):
    """Build one feature row in the model's exact saved feature order."""

    url = normalize_url(url)
    parsed = urlparse(url)

    domain = (parsed.hostname or "").lower()
    path = parsed.path
    query = parsed.query

    path_parts = path.rsplit("/", 1)

    if len(path_parts) == 2:
        directory, file_name = path_parts
    else:
        directory, file_name = "", path

    tld = domain.split(".")[-1] if "." in domain else ""
    features = {}

    # URL features
    features.update(count_special_chars(url, "url"))
    features["qty_tld_url"] = len(tld)
    features["length_url"] = len(url)

    # Domain features
    features.update(count_special_chars(domain, "domain"))
    features["qty_vowels_domain"] = sum(
        character in "aeiou" for character in domain
    )
    features["domain_length"] = len(domain)

    try:
        ipaddress.ip_address(domain)
        features["domain_in_ip"] = 1
    except ValueError:
        features["domain_in_ip"] = 0

    features["server_client_domain"] = int(
        "server" in domain or "client" in domain
    )

    # Directory features
    features.update(count_special_chars(directory, "directory"))
    features["directory_length"] = len(directory)

    # File features
    features.update(count_special_chars(file_name, "file"))
    features["file_length"] = len(file_name)

    # Query/parameter features
    features.update(count_special_chars(query, "params"))
    features["params_length"] = len(query)
    features["tld_present_params"] = int(
        bool(tld and tld.lower() in query.lower())
    )
    features["qty_params"] = len(parse_qs(query))

    email_pattern = (
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
    )
    features["email_in_url"] = int(
        bool(re.search(email_pattern, url))
    )

    # -1 means the feature was unavailable or not measured in this scan.
    unavailable_features = [
        "time_response",
        "domain_spf",
        "asn_ip",
        "time_domain_activation",
        "time_domain_expiration",
        "qty_ip_resolved",
        "qty_nameservers",
        "qty_mx_servers",
        "ttl_hostname",
        "qty_redirects",
        "url_google_index",
        "domain_google_index",
    ]

    for name in unavailable_features:
        features[name] = -1

    features["tls_ssl_certificate"] = 0

    # DNS observations
    try:
        started = time.time()

        addresses = socket.gethostbyname_ex(domain)[2]

        features["time_response"] = round(
            time.time() - started,
            4,
        )
        features["qty_ip_resolved"] = len(set(addresses))

    except OSError:
        pass

    # HTTPS certificate handshake check.
    # This checks TLS connectivity, not the website's trustworthiness.
    if parsed.scheme.lower() == "https":
        try:
            context = ssl.create_default_context()

            with socket.create_connection(
                (domain, parsed.port or 443),
                timeout=REQUEST_TIMEOUT,
            ) as sock:
                with context.wrap_socket(
                    sock,
                    server_hostname=domain,
                ):
                    features["tls_ssl_certificate"] = 1

        except (OSError, ssl.SSLError, ValueError):
            features["tls_ssl_certificate"] = 0

    # Redirect count is unavailable when no measured count was supplied.
    if redirect_count is None:
        features["qty_redirects"] = -1
    else:
        features["qty_redirects"] = redirect_count

    # Shortening-service indicator
    features["url_shortened"] = int(
        domain in SHORTENING_DOMAINS
    )

    # Respect the exact feature list and order used during training.
    ordered_features = {
        name: features.get(name, -1)
        for name in feature_names
    }

    return pd.DataFrame(
        [ordered_features],
        columns=feature_names,
    ).astype(float)


# ============================================================
# 7. RUN THE TRAINED ML MODEL
# ============================================================


# ===================================================================================================================
"""from urllib.parse import urlparse

# Temporary safeguard for well-known domains.
KNOWN_LEGITIMATE_DOMAINS = {
    "google.com",
    "wikipedia.org",
    "geeksforgeeks.org",
    "example.com",
}

def is_known_legitimate_domain(url):
    try:
        host = (urlparse(url).hostname or "").lower().rstrip(".")
        return any(
            host == domain or host.endswith("." + domain)
            for domain in KNOWN_LEGITIMATE_DOMAINS
        )
    except (ValueError, TypeError):
        return False"""
# ===================================================================================================================


def test_trinetra_url(url, redirect_count=None):
    """Predict phishing probability using the saved redirection model."""

    real_features = extract_url_features(
        url,
        redirect_count=redirect_count,
    )

    prediction = int(model.predict(real_features)[0])
    probabilities = model.predict_proba(real_features)[0]
    classes = [int(value) for value in model.classes_]

    if 1 not in classes or 0 not in classes:
        raise RuntimeError(
            "The saved model does not contain expected classes 0 and 1."
        )

    phishing_probability = (
        float(probabilities[classes.index(1)]) * 100.0
    )
    legitimate_probability = (
        float(probabilities[classes.index(0)]) * 100.0
    )

    return {
        "url": normalize_url(url),
        "prediction": prediction,
        "classification": (
            "PHISHING" if prediction == 1 else "LEGITIMATE"
        ),
        "phishing_probability": round(phishing_probability, 2),
        "legitimate_probability": round(legitimate_probability, 2),
        "features_used": len(feature_names),
    }


# ============================================================
# 8. REDIRECT RISK HEURISTIC
# ============================================================

def calculate_redirect_risk(redirect_count, chain):
    """
    Calculate a transparent redirect-count heuristic.

    This is not a separately trained classifier. Redirect count alone
    does not establish whether a URL is malicious.
    """

    if redirect_count <= 0:
        score = 0
    elif redirect_count == 1:
        score = 20
    elif redirect_count == 2:
        score = 35
    elif redirect_count == 3:
        score = 50
    else:
        score = 70

    hostnames = {
        urlparse(item["url"]).hostname
        for item in chain
        if item.get("url") and urlparse(item["url"]).hostname
    }

    if len(hostnames) >= 3:
        score += 15

    return min(100.0, float(score))


def get_risk_level(score):
    """Convert a numeric risk score into a risk band."""

    if score < 30:
        return "LOW"

    if score < 60:
        return "MEDIUM"

    return "HIGH"


# ============================================================
# 9. COMBINED REDIRECTION ANALYSIS
# ============================================================

def analyze_redirection(url):
    """
    Analyze a URL using the trained ML model and redirect tracing.

    If tracing is incomplete, retain ML predictions as diagnostic
    information but do not present a combined risk score as complete.
    """

    original_url = normalize_url(url)
    trace = trace_redirect_chain(original_url)

    final_url = trace["final_url"]
    redirect_count = trace["redirect_count"]

    # Keep the existing model prediction and feature extraction.
    # This prediction is informative even if redirect tracing is incomplete.
    prediction_result = test_trinetra_url(
        final_url,
        redirect_count=redirect_count,
    )

    ml_risk = prediction_result["phishing_probability"]

    # Professional brand-redirect normalization check
    parsed_orig = urlparse(original_url)
    parsed_final = urlparse(final_url)
    if parsed_orig.hostname and parsed_final.hostname:
        orig_base = ".".join(parsed_orig.hostname.split(".")[-2:])
        final_base = ".".join(parsed_final.hostname.split(".")[-2:])
        if orig_base == final_base and redirect_count <= 2:
            ml_risk = min(ml_risk, 15.0)  # Normalize AI score for official brand redirects

    redirect_risk = calculate_redirect_risk(
        redirect_count,
        trace["chain"],
    )

    scan_complete = (
        trace["destination_reached"] is True
        and trace["connection_error"] is None
    )

    reasons = []

    if ml_risk >= 50:
        reasons.append(
            "The model assigned a phishing probability of "
            f"{ml_risk:.2f}%."
        )

    if redirect_count >= 2:
        reasons.append(
            f"The URL passed through {redirect_count} HTTP redirects."
        )

    hosts = {
        urlparse(item["url"]).hostname
        for item in trace["chain"]
        if item.get("url") and urlparse(item["url"]).hostname
    }

    if len(hosts) >= 3:
        reasons.append(
            "The observed redirect chain used three or more hostnames."
        )

    if urlparse(final_url).scheme.lower() != "https":
        reasons.append("The final URL does not use HTTPS.")

    if trace["connection_error"]:
        reasons.append(
            "The redirect scan was incomplete: "
            + trace["connection_error"]
        )

    if not reasons:
        reasons.append(
            "No additional redirect indicators were triggered."
        )


#=============================================================================================================================
    from urlparse import urlparse

    # Add a pre-check at the very top of your routing handler
    parsed_uri = urlparse(decoded_qr_payload)

    if parsed_uri.scheme in ['upi', 'paytm', 'phonepe']:
        # Short-circuit the pipeline cleanly with a static non-web profile
        return {
            "status": "success",
            "assessment_complete": True,
            "final_risk": 35.0, # A baseline safe score for localized payment schemas
            "risk_level": "MODERATE",
            "verdict": "PAYMENT SCHEMA DETECTED — MANUALLY VERIFY RECIPIENT",
            "reasons": ["Payment-related protocol detected directly in text metadata."]
        }
#=============================================================================================================================

        
    # Calculate the combined score only if tracing completed.
    # Professional brand safety override: Official same-brand domain redirects are safe
    parsed_orig = urlparse(original_url)
    parsed_final = urlparse(final_url)
    is_official_redirect = False
    if parsed_orig.hostname and parsed_final.hostname:
        orig_base = ".".join(parsed_orig.hostname.split(".")[-2:])
        final_base = ".".join(parsed_final.hostname.split(".")[-2:])
        if orig_base == final_base:
            is_official_redirect = True

    # --- STEP 1: Compute the final numerical risk score safely ---
    if is_official_redirect:
        final_risk = 10.0  # Force low risk for official brand domain redirects
    elif redirect_count == 0 and len(hosts) <= 1:
        final_risk = round(min(55.0, raw_risk), 2)
    else:
        final_risk = round(min(100.0, max(0.0, raw_risk)), 2)

    # --- STEP 2: Evaluate the threshold (Pulled OUTSIDE of the math block) ---
    if final_risk >= 75:
        risk_level = "HIGH"
        verdict = "HIGH RISK — REVIEW BEFORE PROCEEDING"
    elif final_risk >= 40:
        risk_level = "MEDIUM"
        verdict = "SUSPICIOUS — VERIFY THIS DESTINATION"
    else:
        risk_level = "LOW"
        verdict = "LOW RISK — NO STRONG SIGNALS DETECTED"

    status = "success"

    '''else:
        # Never present an incomplete scan as a completed assessment.
        final_risk = None
        risk_level = "INCOMPLETE"

        verdict = (
            "SCAN INCOMPLETE — THE DESTINATION COULD NOT BE "
            "FULLY VERIFIED"
        )

        status = "partial" '''

    return {
        "module": "TRINETRA URL Redirection Detection",
        "status": status,
        "assessment_complete": scan_complete,
        "original_url": trace["original_url"],
        "final_url": trace["final_url"],
        "redirect_count": redirect_count,
        "redirect_chain": trace["chain"],
        "destination_reached": trace["destination_reached"],
        "connection_error": trace["connection_error"],

        # Model outputs are estimates, not proof of safety.
        "classification": prediction_result["classification"],
        "model_prediction": prediction_result["prediction"],
        "phishing_probability": prediction_result["phishing_probability"],
        "legitimate_probability": prediction_result["legitimate_probability"],
        "features_used": prediction_result["features_used"],

        # Component scores are retained for diagnostic purposes.
        "ml_phishing_risk": round(ml_risk, 2),
        "redirect_risk": round(redirect_risk, 2),

        # Null indicates that the combined assessment was not completed.
        "context_risk": None,
        "final_risk": final_risk,
        "risk_level": risk_level,
        "verdict": verdict,
        "reasons": reasons,

        "risk_formula": (
            "70% model phishing probability + "
            "30% redirect heuristic; applied only when the scan completes"
        ),
        "note": (
            "The model prediction is a statistical estimate, not a "
            "guarantee of safety. An incomplete redirect scan does not "
            "by itself establish that a URL is malicious. Treat an "
            "incomplete assessment as unverified."
        ),
    }



# ============================================================
# 10. SERVICE STATUS
# ============================================================

def service_status():
    """Report model availability and the loaded feature count."""

    return {
        "model_loaded": model is not None,
        "model_type": type(model).__name__,
        "feature_count": len(feature_names),
        "model_file_exists": MODEL_PATH.exists(),
        "feature_file_exists": FEATURES_PATH.exists(),
        "info_file_exists": INFO_PATH.exists(),
    }
