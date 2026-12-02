
from backend.sms_service import load_sms_model, analyse_sms

model, info, threshold = load_sms_model()

print("=" * 60)
print("TRINETRA-MI SMS MODEL INSPECTION")
print("=" * 60)

print("Model:", type(model).__name__)
print("Threshold:", threshold)
print("Pipeline steps:", list(model.named_steps.keys()))

# Your saved model uses the "features" step.
feature_union = model.named_steps["features"]
classifier = model.named_steps["classifier"]

messages = {
    "Bank transaction":
        "Rs. 500 debited from your account for your purchase.",

    "Fake bank warning":
        "URGENT! Your bank account will be blocked. "
        "Click here to verify your password.",

    "Prize scam":
        "Congratulations! You won a free gift. "
        "Claim your cash reward now.",
}

for name, message in messages.items():
    result = analyse_sms(message)

    print("\n" + "-" * 55)
    print("Test:", name)
    print("Prediction:", result["prediction"])
    print(f'Service spam risk: {result["risk_score"]:.2f}%')
    print("Risk level:", result["risk_level"])

    # Get contributions from the actual word and character features.
    transformed = feature_union.transform([message])
    probabilities = classifier.predict_proba(transformed)[0]
    classes = list(classifier.classes_)
    spam_index = classes.index(1)

    print(
        "Classifier spam probability:",
        f"{probabilities[spam_index] * 100:.2f}%"
    )

    feature_names = feature_union.get_feature_names_out()
    row = transformed.tocsr()

    contributions = []
    for index, value in zip(row.indices, row.data):
        contribution = float(value * classifier.coef_[0][index])
        contributions.append((feature_names[index], contribution))

    contributions.sort(
        key=lambda item: abs(item[1]),
        reverse=True,
    )

    print("Strongest active feature contributions:")
    for feature, contribution in contributions[:10]:
        print(f"  {feature}: {contribution:+.4f}")

print("\n" + "=" * 60)
