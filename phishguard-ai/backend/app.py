from flask import Flask, request, jsonify
from flask_cors import CORS
import re

app = Flask(__name__)
CORS(app)

def basic_check(text):
    suspicious_keywords = ["free", "jackpot", "win", "earn","urgent", "click", "offer", "otp", "bank"]
    reasons = []
    score = 0

    text_lower = text.lower()

    # Keyword detection
    for word in suspicious_keywords:
        if word in text_lower:
            score += 1
            reasons.append(f"Contains suspicious word: {word}")

    # URL checks
    if "http" in text_lower:
        if "@" in text:
            score += 2
            reasons.append("URL contains '@' (common phishing trick)")
        if "-" in text:
            score += 1
            reasons.append("URL contains '-' (can indicate fake domain)")

    # UPI scam detection (INDIA-specific 🔥)
    if "upi" in text_lower or "paytm" in text_lower or "gpay" in text_lower:
        score += 1
        reasons.append("Possible UPI/payment scam detected")

    # Final result
    if score >= 3:
        return "Scam", reasons
    elif score == 2:
        return "Suspicious", reasons
    else:
        return "Safe", ["No major threats detected"]

@app.route("/")
def home():
    return "PhishGuard AI Backend Running 🚀"

@app.route("/check", methods=["POST"])
def check():
    data = request.json
    text = data.get("text", "")

    result, reasons = basic_check(text)

    return jsonify({
        "result": result,
        "reasons": reasons
    })

if __name__ == "__main__":
    app.run(debug=True)