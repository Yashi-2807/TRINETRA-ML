
from pathlib import Path

import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
)


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data" / "email"
MODEL_DIR = BASE_DIR / "models"

MODEL_PATH = MODEL_DIR / "email_model.joblib"
INFO_PATH = MODEL_DIR / "email_model_info.joblib"

RANDOM_STATE = 42
TEST_SIZE = 0.20

LABEL_MAPPING = {
    "safe email": 0,
    "safe": 0,
    "ham": 0,
    "legitimate": 0,
    "legitimate email": 0,
    "0": 0,
    "unsafe email": 1,
    "unsafe": 1,
    "spam": 1,
    "phishing": 1,
    "phishing email": 1,
    "malicious": 1,
    "1": 1,
}


def normalize_text(text):
    """Normalize text for duplicate detection."""

    return " ".join(str(text).lower().split())


def prepare_dataset(data, text_column, label_column, source_name):
    """Standardize dataset columns and map labels to 0/1."""

    if not {text_column, label_column}.issubset(data.columns):
        raise ValueError(
            f"{source_name} must contain columns "
            f"'{text_column}' and '{label_column}'. "
            f"Found: {list(data.columns)}"
        )

    prepared = data[[text_column, label_column]].copy()
    prepared.columns = ["text", "label"]

    prepared["text"] = prepared["text"].fillna("").astype(str).str.strip()
    prepared["label"] = (
        prepared["label"].fillna("").astype(str).str.strip().str.lower()
    )

    prepared["label"] = prepared["label"].map(LABEL_MAPPING)

    unknown_count = int(prepared["label"].isna().sum())

    if unknown_count:
        print(
            f"Warning: ignoring {unknown_count:,} rows with "
            f"unrecognized labels in {source_name}."
        )

    prepared = prepared.dropna(subset=["label"])
    prepared = prepared[prepared["text"] != ""].copy()
    prepared["label"] = prepared["label"].astype(int)

    prepared["normalized_text"] = prepared["text"].map(normalize_text)
    prepared = prepared.drop_duplicates(subset=["normalized_text"])
    prepared = prepared.drop(columns=["normalized_text"])

    return prepared.reset_index(drop=True)


def load_training_datasets():
    """Load training datasets only; keep valid.xlsx independent."""

    datasets = []

    train_path = DATA_DIR / "train.csv"

    if train_path.exists():
        raw = pd.read_csv(train_path)
        datasets.append(
            prepare_dataset(
                raw,
                "Email Text",
                "Email Type",
                train_path.name,
            )
        )
    else:
        raise FileNotFoundError(
            f"Required training dataset not found: {train_path}"
        )

    additional_path = DATA_DIR / "email_classification_dataset.csv"

    if additional_path.exists():
        raw = pd.read_csv(additional_path)

        # Support the known email/text column variations.
        text_column = next(
            (
                name for name in ("email", "Email Text", "text", "message")
                if name in raw.columns
            ),
            None,
        )
        label_column = next(
            (
                name for name in ("label", "Email Type", "type")
                if name in raw.columns
            ),
            None,
        )

        if text_column is None or label_column is None:
            print(
                f"Warning: skipping {additional_path.name}; "
                f"could not identify text and label columns. "
                f"Found: {list(raw.columns)}"
            )
        else:
            datasets.append(
                prepare_dataset(
                    raw,
                    text_column,
                    label_column,
                    additional_path.name,
                )
            )

    data = pd.concat(datasets, ignore_index=True)

    # Remove exact normalized duplicates across training datasets.
    data["normalized_text"] = data["text"].map(normalize_text)
    data = data.drop_duplicates(subset=["normalized_text"])
    data = data.drop(columns=["normalized_text"])
    data = data.reset_index(drop=True)

    if data["label"].nunique() != 2:
        raise ValueError(
            "Training data must contain both safe and unsafe emails. "
            f"Found: {data['label'].value_counts().to_dict()}"
        )

    return data


def load_validation_dataset(training_data):
    """Load valid.xlsx separately and remove exact training overlaps."""

    validation_path = DATA_DIR / "valid.xlsx"

    if not validation_path.exists():
        print(
            "\nWarning: valid.xlsx was not found. "
            "Only the stratified holdout test split will be evaluated."
        )
        return None, 0

    raw = pd.read_excel(validation_path)

    validation = prepare_dataset(
        raw,
        "Email Text",
        "Email Type",
        validation_path.name,
    )

    training_texts = set(training_data["text"].map(normalize_text))
    validation["normalized_text"] = validation["text"].map(normalize_text)

    overlap_mask = validation["normalized_text"].isin(training_texts)
    overlap_count = int(overlap_mask.sum())

    validation = validation.loc[~overlap_mask].drop(
        columns=["normalized_text"]
    )
    validation = validation.reset_index(drop=True)

    if validation.empty:
        print(
            "\nWarning: no independent validation examples remain "
            "after removing exact overlaps."
        )
        return None, overlap_count

    if validation["label"].nunique() != 2:
        print(
            "\nWarning: the independent validation data does not contain "
            "both classes. External metrics may be incomplete."
        )

    return validation, overlap_count


def build_model():
    """Create the existing TF-IDF and Logistic Regression pipeline."""

    return Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                lowercase=True,
                stop_words="english",
                max_features=50000,
                ngram_range=(1, 2),
                sublinear_tf=True,
            ),
        ),
        (
            "classifier",
            LogisticRegression(
                max_iter=1000,
                class_weight="balanced",
                random_state=RANDOM_STATE,
            ),
        ),
    ])


def evaluate_model(model, X, y, title):
    """Print and return standard classification metrics."""

    predictions = model.predict(X)

    accuracy = accuracy_score(y, predictions)
    matrix = confusion_matrix(y, predictions, labels=[0, 1])

    report = classification_report(
        y,
        predictions,
        labels=[0, 1],
        target_names=["Safe Email", "Unsafe Email"],
        zero_division=0,
        output_dict=True,
    )

    print(f"\n{title}")
    print("-" * len(title))
    print(f"Samples: {len(y):,}")
    print(f"Accuracy: {accuracy * 100:.2f}%")
    print("Confusion matrix (rows=true, columns=predicted):")
    print(matrix)
    print(
        classification_report(
            y,
            predictions,
            labels=[0, 1],
            target_names=["Safe Email", "Unsafe Email"],
            zero_division=0,
        )
    )

    return {
        "samples": int(len(y)),
        "accuracy": round(float(accuracy), 4),
        "confusion_matrix": matrix.tolist(),
        "classification_report": report,
    }


def train_email_model():
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    data = load_training_datasets()
    validation, validation_overlap_count = load_validation_dataset(data)

    X = data["text"]
    y = data["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=TEST_SIZE,
        random_state=RANDOM_STATE,
        stratify=y,
    )

    print("\nTraining TRINETRA Email Detection Model...")
    print(f"Unique training-pool emails: {len(data):,}")
    print(f"Training split: {len(X_train):,}")
    print(f"Holdout test split: {len(X_test):,}")

    print("\nTraining-pool class distribution:")
    print(
        data["label"].value_counts().rename(
            index={0: "Safe Email", 1: "Unsafe Email"}
        )
    )

    # Evaluate using a model that has not seen the holdout test split.
    evaluation_model = build_model()
    evaluation_model.fit(X_train, y_train)

    holdout_metrics = evaluate_model(
        evaluation_model,
        X_test,
        y_test,
        "Stratified Holdout Test Results",
    )

    validation_metrics = None

    if validation is not None:
        validation_metrics = evaluate_model(
            evaluation_model,
            validation["text"],
            validation["label"],
            "Independent Validation Results",
        )

    # Train the final production model on the complete training pool.
    # The independent validation data is not included in this fit.
    final_model = build_model()
    final_model.fit(X, y)

    joblib.dump(final_model, MODEL_PATH)

    info = {
        "model_name": "TF-IDF + Logistic Regression",
        "dataset_count": int(len(data)),
        "training_samples": int(len(X)),
        "holdout_training_samples": int(len(X_train)),
        "holdout_testing_samples": int(len(X_test)),
        "holdout_test_accuracy": holdout_metrics["accuracy"],
        "holdout_confusion_matrix": holdout_metrics["confusion_matrix"],
        "holdout_classification_report": (
            holdout_metrics["classification_report"]
        ),
        "independent_validation_samples": (
            validation_metrics["samples"]
            if validation_metrics else 0
        ),
        "independent_validation_accuracy": (
            validation_metrics["accuracy"]
            if validation_metrics else None
        ),
        "independent_validation_confusion_matrix": (
            validation_metrics["confusion_matrix"]
            if validation_metrics else None
        ),
        "independent_validation_classification_report": (
            validation_metrics["classification_report"]
            if validation_metrics else None
        ),
        "validation_exact_overlaps_removed": validation_overlap_count,
        "class_mapping": {
            "0": "Safe Email",
            "1": "Unsafe Email",
        },
        "random_state": RANDOM_STATE,
        "test_size": TEST_SIZE,
        "training_datasets": [
            "train.csv",
            "email_classification_dataset.csv",
        ],
        "validation_dataset": "valid.xlsx",
        "evaluation_note": (
            "The holdout test split is drawn from the training pool. "
            "The independent validation set is evaluated separately "
            "and is not used to fit the final saved model. Exact text "
            "overlaps are removed; semantic or near-duplicate overlap "
            "may still exist."
        ),
    }

    joblib.dump(info, INFO_PATH)

    print("\nFinal model training completed!")
    print(f"Model saved to: {MODEL_PATH}")
    print(f"Model information saved to: {INFO_PATH}")
    print(
        "\nHoldout test accuracy: "
        f"{holdout_metrics['accuracy'] * 100:.2f}%"
    )

    if validation_metrics:
        print(
            "Independent validation accuracy: "
            f"{validation_metrics['accuracy'] * 100:.2f}%"
        )

    print(
        "\nNote: these metrics are estimates on the available datasets, "
        "not a guarantee of real-world performance."
    )


if __name__ == "__main__":
    train_email_model()
