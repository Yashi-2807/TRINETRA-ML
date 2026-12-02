
from pathlib import Path
import joblib
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix

BASE = Path(__file__).resolve().parent
df = pd.read_csv(BASE / "data" / "urldata.csv")[["url", "label"]].dropna()

df["url"] = df["url"].astype(str).str.strip()
df["label"] = df["label"].astype(str).str.strip().str.lower()
# Normalize URLs and labels; remove exact URL conflicts only.
df["url"] = df["url"].str.strip()
df = df[df["label"].isin(["good", "bad"]) & df["url"].ne("")]

# If the exact same URL has both labels, exclude that URL
# rather than arbitrarily choosing one label.
label_counts = df.groupby("url")["label"].nunique()
conflicting_urls = label_counts[label_counts > 1].index
print("Exact URLs with conflicting labels:", len(conflicting_urls))

df = df[~df["url"].isin(conflicting_urls)]
df = df.drop_duplicates(subset=["url"])
df = df[df["url"] != ""]

X = df["url"]
y = df["label"].map({"good": 0, "bad": 1})

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

model = Pipeline([
    ("tfidf", TfidfVectorizer(
        analyzer="char", ngram_range=(3, 5),
        max_features=100000, sublinear_tf=True
    )),
    ("classifier", LogisticRegression(max_iter=3000, random_state=42))
])

model.fit(X_train, y_train)
pred = model.predict(X_test)

print(confusion_matrix(y_test, pred, labels=[0, 1]))
print(classification_report(
    y_test, pred, labels=[0, 1],
    target_names=["Legitimate", "Phishing"]
))

test_urls = [
    ("https://www.google.com", "Legitimate"),
    ("https://www.wikipedia.org", "Legitimate"),
    ("https://www.geeksforgeeks.org", "Legitimate"),
    ("https://example.com", "Legitimate"),
]

print("\nCandidate model sanity check:")
for url, expected in test_urls:
    probs = model.predict_proba([url])[0]
    prediction = model.predict([url])[0]
    label = "Phishing" if prediction == 1 else "Legitimate"

    print(
        f"{url} | Predicted: {label} | "
        f"Phishing probability: {probs[1] * 100:.2f}%"
    )
    probability = model.predict_proba([url])[0][1]
    print(f"{url} -> phishing probability: {probability * 100:.2f}%")

# Save to a NEW file; do not overwrite the production model.
joblib.dump(model, BASE / "models" / "redirection_text_model_v2.joblib")
print("Saved separate candidate model.")
