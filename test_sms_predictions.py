
from backend.sms_service import analyse_sms, service_status

print("=" * 55)
print("TRINETRA-MI SMS SERVICE TEST")
print("=" * 55)

status = service_status()
print("\nService status:", status)

messages = {
    "Normal greeting": "Good morning! How are you? See you tomorrow.",
    "College message": "Your class starts at 9 AM in room 204.",
    "Delivery message": "Your parcel has been dispatched and will arrive tomorrow.",
    "Bank transaction": "Rs. 500 debited from your account for your purchase.",
    "Fake bank warning": "URGENT! Your bank account will be blocked. Click here to verify your password.",
    "Prize scam": "Congratulations! You won a free gift. Claim your cash reward now.",
    "OTP message": "Your verification code is 482913. Do not share it with anyone.",
}

print("\n" + "=" * 55)

for name, message in messages.items():
    try:
        result = analyse_sms(message)

        print("\nTest:", name)
        print("Prediction:", result["prediction"])
        print("Spam risk:", f'{result["risk_score"]:.2f}%')
        print("Risk level:", result["risk_level"])
        print("Confidence:", f'{result["confidence"]:.2f}%')

    except Exception as exc:
        print("\nTest failed:", name)
        print(type(exc).__name__ + ":", exc)

    print("-" * 55)
