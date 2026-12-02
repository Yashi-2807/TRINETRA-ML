
from pathlib import Path
import sys

import joblib
import pandas as pd

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline, FeatureUnion
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    brier_score_loss,
    classification_report,
    confusion_matrix,
    f1_score,
    fbeta_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split


# ============================================================
# 1. PATHS AND SETTINGS
# ============================================================

ROOT = Path(__file__).resolve().parent
DATA_DIR = ROOT / "data" / "sms"
MODEL_DIR = ROOT / "models"

CSV_PATH = DATA_DIR / "SMSSmishCollection.csv"
EXCEL_PATH = DATA_DIR / "Spam_SMS.xlsx"

MODEL_PATH = MODEL_DIR / "sms_model.joblib"
INFO_PATH = MODEL_DIR / "sms_model_info.joblib"

RANDOM_STATE = 42
TEST_SIZE = 0.20
VALIDATION_SIZE = 0.20
MIN_SPAM_PRECISION = 0.90


# ============================================================
# 2. DATA CLEANING
# ============================================================

def normalize_message(message):
    return " ".join(str(message).lower().split())


def find_column(columns, accepted_names):
    normalized = {
        str(column).strip().lower(): column
        for column in columns
    }

    for name in accepted_names:
        if name in normalized:
            return normalized[name]

    return None


def load_sms_dataset():
    frames = []

    if CSV_PATH.exists():
        try:
            df = pd.read_csv(CSV_PATH, low_memory=False)

            label_col = find_column(
                df.columns,
                {"label", "class", "category", "type"},
            )
            message_col = find_column(
                df.columns,
                {"message", "text", "sms", "content"},
            )

            if label_col is not None and message_col is not None:
                frames.append(
                    df[[label_col, message_col]].rename(
                        columns={
                            label_col: "label",
                            message_col: "message",
                        }
                    )
                )
            else:
                print(f"Warning: unusable columns in {CSV_PATH.name}")

        except Exception as exc:
            print(f"Warning reading CSV: {exc}")

    if EXCEL_PATH.exists():
        try:
            df = pd.read_excel(EXCEL_PATH)

            label_col = find_column(
                df.columns,
                {"label", "lable", "class", "category", "type"},
            )
            message_col = find_column(
                df.columns,
                {"message", "text", "sms", "content"},
            )

            if label_col is not None and message_col is not None:
                frames.append(
                    df[[label_col, message_col]].rename(
                        columns={
                            label_col: "label",
                            message_col: "message",
                        }
                    )
                )
            else:
                print(f"Warning: unusable columns in {EXCEL_PATH.name}")

        except Exception as exc:
            print(f"Warning reading Excel: {exc}")

    if not frames:
        raise FileNotFoundError(
            f"No usable SMS dataset found in {DATA_DIR}"
        )

    data = pd.concat(frames, ignore_index=True)

    data["message"] = (
        data["message"].fillna("").astype(str).str.strip()
    )
    data["label"] = (
        data["label"].fillna("").astype(str).str.strip().str.lower()
    )

    print(f"\nCombined dataset rows: {len(data):,}")

    data = data[
        data["message"].ne("")
        & data["label"].isin({"ham", "spam"})
    ].copy()

    print(f"Rows with valid labels: {len(data):,}")

    if data.empty:
        raise ValueError("No valid ham/spam messages were found.")

    data["target"] = data["label"].map({"ham": 0, "spam": 1})
    data["message_key"] = data["message"].map(normalize_message)

    label_counts = data.groupby("message_key")["target"].nunique()
    conflicting_keys = label_counts[label_counts > 1].index

    if len(conflicting_keys):
        print(
            "Conflicting messages removed:",
            f"{len(conflicting_keys):,}",
        )
        data = data[
            ~data["message_key"].isin(conflicting_keys)
        ].copy()

    before = len(data)
    data = data.drop_duplicates("message_key", keep="first")

    print(f"Duplicate messages removed: {before - len(data):,}")

    data = data[["message", "target"]].reset_index(drop=True)
    data["target"] = data["target"].astype(int)

    counts = data["target"].value_counts()

    if data["target"].nunique() != 2 or counts.min() < 5:
        raise ValueError(
            "Both ham and spam classes need sufficient samples."
        )

    return data


# ============================================================
# 3. BUILD THE SMS MODEL
# ============================================================

def build_model():
    features = FeatureUnion([
        (
            "word_tfidf",
            TfidfVectorizer(
                analyzer="word",
                lowercase=True,
                strip_accents="unicode",
                ngram_range=(1, 2),
                max_features=20000,
                sublinear_tf=True,
            ),
        ),
        (
            "character_tfidf",
            TfidfVectorizer(
                analyzer="char_wb",
                lowercase=True,
                ngram_range=(3, 5),
                max_features=30000,
                sublinear_tf=True,
            ),
        ),
    ])

    return Pipeline([
        ("features", features),
        (
            "classifier",
            LogisticRegression(
                max_iter=2000,
                random_state=RANDOM_STATE,
            ),
        ),
    ])


def get_spam_probabilities(model, messages):
    classes = list(model.classes_)

    if 1 not in classes:
        raise ValueError("The model does not contain spam class 1.")

    probabilities = model.predict_proba(messages)
    return probabilities[:, classes.index(1)]


# ============================================================
# 4. SELECT THE THRESHOLD USING VALIDATION DATA
# ============================================================

def select_threshold(y_true, probabilities):
    thresholds = [
        0.05, 0.10, 0.15, 0.20, 0.25,
        0.30, 0.35, 0.40, 0.45, 0.50,
        0.55, 0.60, 0.65, 0.70, 0.75,
    ]

    results = []

    for threshold in thresholds:
        predictions = (probabilities >= threshold).astype(int)

        precision = precision_score(
            y_true, predictions, zero_division=0
        )
        recall = recall_score(
            y_true, predictions, zero_division=0
        )
        f2 = fbeta_score(
            y_true, predictions, beta=2, zero_division=0
        )

        results.append({
            "threshold": threshold,
            "precision": float(precision),
            "recall": float(recall),
            "f2": float(f2),
        })

    eligible = [
        result for result in results
        if result["precision"] >= MIN_SPAM_PRECISION
    ]

    if eligible:
        chosen = max(
            eligible,
            key=lambda result: (result["f2"], result["precision"]),
        )
        precision_target_met = True
    else:
        chosen = max(
            results,
            key=lambda result: (result["f2"], result["precision"]),
        )
        precision_target_met = False

    return chosen, precision_target_met, results


# ============================================================
# 5. EVALUATE THE MODEL
# ============================================================

def evaluate_model(y_true, probabilities, threshold):
    predictions = (probabilities >= threshold).astype(int)

    matrix = confusion_matrix(
        y_true, predictions, labels=[0, 1]
    )

    report = classification_report(
        y_true,
        predictions,
        labels=[0, 1],
        target_names=["ham", "spam"],
        zero_division=0,
        output_dict=True,
    )

    metrics = {
        "accuracy": float(accuracy_score(y_true, predictions)),
        "spam_precision": float(
            precision_score(y_true, predictions, zero_division=0)
        ),
        "spam_recall": float(
            recall_score(y_true, predictions, zero_division=0)
        ),
        "spam_f1_score": float(
            f1_score(y_true, predictions, zero_division=0)
        ),
        "spam_f2_score": float(
            fbeta_score(y_true, predictions, beta=2, zero_division=0)
        ),
        "roc_auc": (
            float(roc_auc_score(y_true, probabilities))
            if len(set(y_true)) == 2 else None
        ),
        "average_precision": (
            float(average_precision_score(y_true, probabilities))
            if len(set(y_true)) == 2 else None
        ),
        "brier_score": float(
            brier_score_loss(y_true, probabilities)
        ),
        "confusion_matrix": matrix.tolist(),
        "classification_report": report,
    }

    return metrics


# ============================================================
# 6. TRAIN, TEST, AND SAVE
# ============================================================

def main():
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    print("=" * 60)
    print("TRINETRA-MI SMS SPAM DETECTION TRAINING")
    print("=" * 60)

    data = load_sms_dataset()

    print(f"\nUnique messages: {len(data):,}")
    print("\nClass distribution:")
    print(
        data["target"]
        .map({0: "ham", 1: "spam"})
        .value_counts()
        .to_string()
    )

    # Reserve the final test set first.
    X_development, X_test, y_development, y_test = train_test_split(
        data["message"],
        data["target"],
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        stratify=data["target"],
    )

    # Split the development data into training and validation sets.
    validation_fraction = VALIDATION_SIZE / (1 - TEST_SIZE)

    X_train, X_validation, y_train, y_validation = train_test_split(
        X_development,
        y_development,
        test_size=validation_fraction,
        random_state=RANDOM_STATE,
        stratify=y_development,
    )

    print(f"\nTraining samples: {len(X_train):,}")
    print(f"Validation samples: {len(X_validation):,}")
    print(f"Final test samples: {len(X_test):,}")

    # Train the model used for validation and threshold selection.
    selection_model = build_model()

    print("\nTraining evaluation model...")
    selection_model.fit(X_train, y_train)

    validation_probabilities = get_spam_probabilities(
        selection_model, X_validation
    )

    chosen, precision_target_met, threshold_results = select_threshold(
        y_validation,
        validation_probabilities,
    )

    threshold = float(chosen["threshold"])

    print("\nSelected spam threshold:", threshold)
    print(
        "Validation precision:",
        f"{chosen['precision'] * 100:.2f}%",
    )
    print(
        "Validation recall:",
        f"{chosen['recall'] * 100:.2f}%",
    )
    print(
        "Validation F2-score:",
        f"{chosen['f2'] * 100:.2f}%",
    )

    if not precision_target_met:
        print(
            "WARNING: the target spam precision of "
            f"{MIN_SPAM_PRECISION * 100:.0f}% was not reached "
            "at any tested threshold."
        )

    # Evaluate on the untouched test set.
    test_probabilities = get_spam_probabilities(
        selection_model, X_test
    )

    metrics = evaluate_model(
        y_test, test_probabilities, threshold
    )

    print("\n========== FINAL TEST RESULTS ==========")
    print(f"Accuracy: {metrics['accuracy'] * 100:.2f}%")
    print(
        f"Spam precision: {metrics['spam_precision'] * 100:.2f}%"
    )
    print(f"Spam recall: {metrics['spam_recall'] * 100:.2f}%")
    print(
        f"Spam F1-score: {metrics['spam_f1_score'] * 100:.2f}%"
    )
    print(
        f"Spam F2-score: {metrics['spam_f2_score'] * 100:.2f}%"
    )

    if metrics["roc_auc"] is not None:
        print(f"ROC-AUC: {metrics['roc_auc']:.4f}")

    if metrics["average_precision"] is not None:
        print(
            "Average precision:",
            f"{metrics['average_precision']:.4f}",
        )

    print(f"Brier score: {metrics['brier_score']:.4f}")

    print("\nClassification report:")
    print(
        pd.DataFrame(metrics["classification_report"]).T.round(3)
    )

    print("\nConfusion matrix (rows=true, columns=predicted):")
    print(pd.DataFrame(
        metrics["confusion_matrix"],
        index=["Actual ham", "Actual spam"],
        columns=["Predicted ham", "Predicted spam"],
    ))

    # Train the production model on all cleaned data.
    # Keep the threshold chosen using validation data.
    print("\nTraining final production model...")
    final_model = build_model()
    final_model.fit(data["message"], data["target"])

    joblib.dump(final_model, MODEL_PATH)

    class_counts = data["target"].value_counts()

    info = {
        "model_name": (
            "TRINETRA SMS Word and Character TF-IDF Logistic Regression"
        ),
        "version": 4,
        "classes": {"ham": 0, "spam": 1},
        "training_rows": int(len(data)),
        "unique_messages": int(len(data)),
        "training_class_counts": {
            "ham": int(class_counts.get(0, 0)),
            "spam": int(class_counts.get(1, 0)),
        },
        "train_rows": int(len(X_train)),
        "validation_rows": int(len(X_validation)),
        "test_rows": int(len(X_test)),
        "random_state": RANDOM_STATE,
        "test_size": TEST_SIZE,
        "validation_size": VALIDATION_SIZE,
        "features": "Word unigrams/bigrams and character n-grams 3-5",
        "max_word_features": 20000,
        "max_char_features": 30000,
        "spam_threshold": threshold,
        "minimum_validation_precision_target": MIN_SPAM_PRECISION,
        "validation_precision_target_met": bool(precision_target_met),
        "validation_threshold_results": threshold_results,
        "test_metrics": metrics,
        "accuracy": round(metrics["accuracy"], 6),
        "spam_precision": round(metrics["spam_precision"], 6),
        "spam_recall": round(metrics["spam_recall"], 6),
        "spam_f1_score": round(metrics["spam_f1_score"], 6),
        "roc_auc": metrics["roc_auc"],
        "average_precision": metrics["average_precision"],
        "brier_score": metrics["brier_score"],
        "confusion_matrix": metrics["confusion_matrix"],
        "classification_report": metrics["classification_report"],
        "model_file": MODEL_PATH.name,
        "input_column": "message",
        "evaluation_note": (
            "The threshold was selected using validation data. "
            "Test metrics were calculated on a separate holdout set. "
            "The final production model was fitted on all cleaned data. "
            "Real-world performance may differ."
        ),
    }

    joblib.dump(info, INFO_PATH)

    print("\nFinal SMS model saved:", MODEL_PATH)
    print("Model information saved:", INFO_PATH)
    print("\nSMS model training completed successfully.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"\nTRAINING FAILED: {exc}", file=sys.stderr)
        raise
