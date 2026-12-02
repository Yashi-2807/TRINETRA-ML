
# ============================================================
# TRINETRA — STANDALONE QR PHISHING DETECTION MODULE
# Based on the original QR_Risk_Score.ipynb
# ============================================================

from pathlib import Path
from urllib.parse import urlparse
import re
import sys
import warnings

import cv2
import joblib
import numpy as np
import pandas as pd
import sklearn

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import SVC
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

warnings.filterwarnings("ignore", category=UserWarning)

# ------------------------------------------------------------
# 1. PATHS AND SETTINGS
# ------------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
BACKEND_DIR = BASE_DIR.parent
DATASET_PATH = BACKEND_DIR / "data" / "qr" / "phishing_url_dataset_unique.csv"

VECTORIZER_PATH = BASE_DIR / "qr_tfidf_vectorizer.joblib"
SVM_PATH = BASE_DIR / "qr_svm_model.joblib"
RF_PATH = BASE_DIR / "qr_rf_model.joblib"
INFO_PATH = BASE_DIR / "qr_model_info.joblib"

RANDOM_STATE = 42
TEST_SIZE = 0.20

# Label definitions from the original notebook:
# 0 = Legitimate
# 1 = Phishing

print("=" * 68)
print("       TRINETRA — QR PHISHING DETECTION")
print("=" * 68)


# ------------------------------------------------------------
# 2. STRUCTURAL URL FEATURE EXTRACTION
# Keep the same 21 features as the Colab notebook.
# ------------------------------------------------------------

def extract_url_features(url):
    parsed = urlparse(url)
    hostname = parsed.netloc

    return [
        len(url),
        len(hostname),
        url.count("."),
        url.count("-"),
        url.count("_"),
        url.count("/"),
        url.count("?"),
        url.count("="),
        url.count("&"),
        url.count("%"),
        url.count("@"),
        url.count("#"),
        sum(c.isdigit() for c in url),
        sum(c.isalpha() for c in url),
        int(parsed.scheme.lower() == "https"),
        int(bool(re.search(r"\d{1,3}(\.\d{1,3}){3}", hostname))),
        int("@" in url),
        int("-" in hostname),
        int(len(url) > 75),
        url.count("/") - 2,
    ]


# ------------------------------------------------------------
# 3. LOAD SAVED MODELS OR TRAIN THEM ON FIRST RUN
# ------------------------------------------------------------

def train_and_save_models():
    print("\n[1/5] Loading the URL dataset...")

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"\nDataset not found:\n{DATASET_PATH}\n"
            "Make sure phishing_url_dataset_unique.csv is inside "
            "backend/data/qr/"
        )

    df = pd.read_csv(DATASET_PATH)

    required_columns = {"url", "label"}
    if not required_columns.issubset(df.columns):
        raise ValueError(
            f"Dataset must contain columns {required_columns}. "
            f"Found: {df.columns.tolist()}"
        )

    df = df[["url", "label"]].dropna().drop_duplicates().copy()
    df["url"] = df["url"].astype(str).str.strip()
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df.dropna(subset=["label"])
    df["label"] = df["label"].astype(int)
    df = df[df["url"] != ""]

    if not set(df["label"].unique()).issubset({0, 1}):
        raise ValueError("Labels must be 0 (legitimate) or 1 (phishing).")

    if set(df["label"].unique()) != {0, 1}:
        raise ValueError("The dataset must contain both label classes: 0 and 1.")

    print("Dataset shape:", df.shape)
    print("\nLabel distribution:")
    print(df["label"].value_counts().sort_index().rename(
        index={0: "Legitimate (0)", 1: "Phishing (1)"}
    ).to_string())

    X_train, X_test, y_train, y_test = train_test_split(
        df["url"],
        df["label"],
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        stratify=df["label"],
    )

    print("\nTraining samples:", len(X_train))
    print("Testing samples :", len(X_test))

    # TF-IDF + SVM
    print("\n[2/5] Extracting character-level TF-IDF features...")

    vectorizer = TfidfVectorizer(
        analyzer="char",
        ngram_range=(3, 5),
        max_features=10000,
    )

    X_train_tfidf = vectorizer.fit_transform(X_train)
    X_test_tfidf = vectorizer.transform(X_test)

    print("TF-IDF training shape:", X_train_tfidf.shape)
    print("TF-IDF testing shape :", X_test_tfidf.shape)

    print("\n[3/5] Training SVM...")
    svm_model = SVC(
        kernel="linear",
        probability=True,
        random_state=RANDOM_STATE,
    )
    svm_model.fit(X_train_tfidf, y_train)

    svm_pred = svm_model.predict(X_test_tfidf)
    svm_prob = svm_model.predict_proba(X_test_tfidf)[:, 1]

    # Structural features + Random Forest
    print("\n[4/5] Extracting structural URL features...")

    X_train_struct = np.asarray(
        [extract_url_features(u) for u in X_train],
        dtype=np.float32,
    )
    X_test_struct = np.asarray(
        [extract_url_features(u) for u in X_test],
        dtype=np.float32,
    )

    print("Structural feature count:", X_train_struct.shape[1])

    print("\nTraining Random Forest...")
    rf_model = RandomForestClassifier(
        n_estimators=100,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    rf_model.fit(X_train_struct, y_train)

    rf_pred = rf_model.predict(X_test_struct)
    rf_prob = rf_model.predict_proba(X_test_struct)[:, 1]

    # Hybrid performance
    hybrid_prob = 0.60 * svm_prob + 0.40 * rf_prob
    hybrid_pred = (hybrid_prob >= 0.50).astype(int)

    print("\n[5/5] Evaluating models...")

    def show_metrics(name, y_true, y_pred):
        print(f"\n{'-' * 52}\n{name}\n{'-' * 52}")
        print(f"Accuracy  : {accuracy_score(y_true, y_pred) * 100:.2f}%")
        print(f"Precision : {precision_score(y_true, y_pred, zero_division=0) * 100:.2f}%")
        print(f"Recall    : {recall_score(y_true, y_pred, zero_division=0) * 100:.2f}%")
        print(f"F1-Score  : {f1_score(y_true, y_pred, zero_division=0) * 100:.2f}%")

    show_metrics("SVM — TF-IDF", y_test, svm_pred)
    show_metrics("Random Forest — Structural Features", y_test, rf_pred)
    show_metrics("TRINETRA — Hybrid Model", y_test, hybrid_pred)

    print("\nHybrid confusion matrix:")
    print(confusion_matrix(y_test, hybrid_pred, labels=[0, 1]))

    print("\nHybrid classification report:")
    print(classification_report(
        y_test,
        hybrid_pred,
        labels=[0, 1],
        target_names=["Legitimate", "Phishing"],
        zero_division=0,
    ))

    # Save the fitted objects for future runs.
    joblib.dump(vectorizer, VECTORIZER_PATH)
    joblib.dump(svm_model, SVM_PATH)
    joblib.dump(rf_model, RF_PATH)

    info = {
        "dataset_path": str(DATASET_PATH),
        "training_samples": len(X_train),
        "testing_samples": len(X_test),
        "random_state": RANDOM_STATE,
        "test_size": TEST_SIZE,
        "label_meaning": {0: "Legitimate", 1: "Phishing"},
        "hybrid_weights": {"svm": 0.60, "random_forest": 0.40},
        "hybrid_accuracy": float(accuracy_score(y_test, hybrid_pred)),
        "hybrid_precision": float(precision_score(y_test, hybrid_pred, zero_division=0)),
        "hybrid_recall": float(recall_score(y_test, hybrid_pred, zero_division=0)),
        "hybrid_f1": float(f1_score(y_test, hybrid_pred, zero_division=0)),
        "sklearn_version": sklearn.__version__,
    }
    joblib.dump(info, INFO_PATH)

    print("\nSaved model artifacts:")
    print("  ", VECTORIZER_PATH.name)
    print("  ", SVM_PATH.name)
    print("  ", RF_PATH.name)
    print("  ", INFO_PATH.name)

    return vectorizer, svm_model, rf_model, info


def load_or_train_models(force_train=False):
    paths = [VECTORIZER_PATH, SVM_PATH, RF_PATH, INFO_PATH]

    if not force_train and all(p.exists() for p in paths):
        print("\nSaved QR model artifacts found. Loading them...")
        vectorizer = joblib.load(VECTORIZER_PATH)
        svm_model = joblib.load(SVM_PATH)
        rf_model = joblib.load(RF_PATH)
        info = joblib.load(INFO_PATH)
        print("Saved models loaded successfully.")
        print("Hybrid test accuracy from saved run:",
              f"{info['hybrid_accuracy'] * 100:.2f}%")
        return vectorizer, svm_model, rf_model, info

    return train_and_save_models()


# ------------------------------------------------------------
# 4. RULE-BASED URL RISK SCORE
# Same five rules as the final QR risk-score cell.
# ------------------------------------------------------------

def calculate_rule_score(url):
    score = 0
    reasons = []
    parsed = urlparse(url)

    if len(url) > 50:
        score += 20
        reasons.append("URL length is greater than 50 characters")

    if parsed.scheme.lower() != "https":
        score += 20
        reasons.append("URL does not use HTTPS")

    dot_count = url.count(".")
    if dot_count > 3:
        score += 15
        reasons.append(f"URL contains {dot_count} dots")

    suspicious_keywords = [
        "login", "verify", "verification", "secure", "update",
        "account", "password", "bank", "paypal", "confirm",
        "signin", "authentication",
    ]
    found = [word for word in suspicious_keywords if word in url.lower()]

    if found:
        score += 20
        reasons.append("Suspicious keywords detected: " + ", ".join(found))

    if "@" in url:
        score += 25
        reasons.append("URL contains '@' symbol")

    return min(score, 100), reasons


# ------------------------------------------------------------
# 5. ANALYZE AN EXTRACTED URL
# ------------------------------------------------------------

def analyze_url(url, vectorizer, svm_model, rf_model, print_report=True):
    url = str(url).strip()

    if not url:
        raise ValueError("URL is empty.")

    # A URL pasted without a scheme is still classified, but add
    # https:// for parsing and analysis only when it looks like a domain.
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url_for_analysis = "https://" + url
    else:
        url_for_analysis = url

    parsed = urlparse(url_for_analysis)
    if not parsed.netloc:
        raise ValueError("This input does not look like a valid URL.")

    svm_probability = float(
        svm_model.predict_proba(vectorizer.transform([url_for_analysis]))[0][1]
    )

    structural_input = np.asarray(
        [extract_url_features(url_for_analysis)],
        dtype=np.float32,
    )
    rf_probability = float(rf_model.predict_proba(structural_input)[0][1])

    hybrid_probability = 0.60 * svm_probability + 0.40 * rf_probability
    ml_score = hybrid_probability * 100

    rule_score, rule_reasons = calculate_rule_score(url_for_analysis)

    # QR-stage score: normalize Rule (25%) + ML (40%) over available
    # evidence only, matching the original notebook.
    qr_risk_score = ((0.25 * rule_score) + (0.40 * ml_score)) / 0.65
    qr_risk_score = min(max(qr_risk_score, 0), 100)

    if qr_risk_score <= 30:
        risk_level = "LOW RISK"
        prediction = "LIKELY LEGITIMATE"
    elif qr_risk_score <= 60:
        risk_level = "MEDIUM RISK"
        prediction = "SUSPICIOUS"
    else:
        risk_level = "HIGH RISK"
        prediction = "PHISHING / HIGH RISK"

    result = {
        "input_url": url,
        "analyzed_url": url_for_analysis,
        "svm_phishing_probability": round(svm_probability * 100, 2),
        "random_forest_phishing_probability": round(rf_probability * 100, 2),
        "ml_phishing_score": round(ml_score, 2),
        "rule_score": round(rule_score, 2),
        "qr_risk_score": round(qr_risk_score, 2),
        "risk_level": risk_level,
        "prediction": prediction,
        "rule_reasons": rule_reasons,
        "context_analysis": "NOT IMPLEMENTED",
        "redirection_analysis": "NOT IMPLEMENTED",
    }

    if print_report:
        print("\n" + "=" * 68)
        print("             TRINETRA — QR SECURITY RESULT")
        print("=" * 68)
        print("\nExtracted / entered URL:")
        print(url)

        print("\nMODEL SCORES")
        print("-" * 68)
        print(f"SVM phishing probability       : {svm_probability * 100:.2f}%")
        print(f"Random Forest probability      : {rf_probability * 100:.2f}%")
        print(f"Hybrid ML phishing score       : {ml_score:.2f}/100")
        print(f"Rule-based URL score           : {rule_score:.2f}/100")

        print("\nQR-STAGE RESULT")
        print("-" * 68)
        print(f"QR Risk Score                  : {qr_risk_score:.2f}/100")
        print(f"Risk Level                     : {risk_level}")
        print(f"Prediction                     : {prediction}")
        print("Scam context analysis          : NOT IMPLEMENTED")
        print("Redirection analysis           : NOT IMPLEMENTED")

        print("\nWHY THIS RESULT?")
        print("-" * 68)
        if rule_reasons:
            for reason in rule_reasons:
                print("•", reason)
        else:
            print("• No rule-based warning from the five configured rules.")

        print("\nNote: A low score does not guarantee that a URL is safe.")
        print("Do not enter passwords, OTPs, or payment details on an untrusted site.")
        print("=" * 68)

    return result


# ------------------------------------------------------------
# 6. DECODE A QR IMAGE USING OPENCV
# ------------------------------------------------------------

def decode_qr_image(image_path):
    path = Path(image_path).expanduser()

    if not path.is_file():
        raise FileNotFoundError(f"QR image file not found: {path}")

    image = cv2.imread(str(path))
    if image is None:
        raise ValueError("Could not read this image file.")

    detector = cv2.QRCodeDetector()
    decoded_text, points, _ = detector.detectAndDecode(image)

    if not decoded_text:
        raise ValueError(
            "No readable QR code was detected. Try a clearer image."
        )

    print("\nQR code decoded successfully.")
    print("Decoded content:", decoded_text)
    return decoded_text


# ------------------------------------------------------------
# 7. INTERACTIVE TERMINAL TESTING
# ------------------------------------------------------------

def main():
    force_train = "--retrain" in sys.argv

    vectorizer, svm_model, rf_model, info = load_or_train_models(
        force_train=force_train
    )

    print("\n" + "=" * 68)
    print("QR MODEL READY")
    print("Enter a URL, or enter the path to a QR image.")
    print("Type 'exit' to stop.")
    print("=" * 68)

    while True:
        try:
            user_input = input("\nURL or QR image path: ").strip()

            if user_input.lower() in {"exit", "quit", "q"}:
                print("\nTRINETRA QR module closed.")
                break

            if not user_input:
                print("Please enter a URL or image path.")
                continue

            # If it names an existing file, treat it as a QR image.
            candidate_path = Path(user_input).expanduser()
            if candidate_path.is_file():
                extracted = decode_qr_image(candidate_path)
                analyze_url(extracted, vectorizer, svm_model, rf_model)
            else:
                analyze_url(user_input, vectorizer, svm_model, rf_model)

        except (ValueError, FileNotFoundError) as exc:
            print("\nInput error:", exc)
        except KeyboardInterrupt:
            print("\n\nTRINETRA QR module stopped.")
            break


if __name__ == "__main__":
    main()





# To deliberately retrain later, use:
# python backend/models/qr_standalone.py --retrain
# To stop the loop : Ctrl + C