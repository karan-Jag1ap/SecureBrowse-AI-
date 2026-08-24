timefrom flask import Flask, render_template, request
import joblib
import numpy as np
import whois
from urllib.parse import urlparse
from predict import extract_features
import ssl
import socket
import requests
import base64
import time
import os

app = Flask(__name__)

# Load trained model
model = joblib.load("model/phishing_model.pkl")
VT_API_KEY = os.getenv("e8ff38f14983107db64ead569c2b1474f7da5608450a06f5570f0bc7ced29207")
def get_domain_info(url):
    try:
        domain = urlparse(url).netloc
        w = whois.whois(domain)

        created = w.creation_date

        if isinstance(created, list):
            created = created[0]

        return {
            "registrar": str(w.registrar),
            "created": created.strftime("%d-%m-%Y") if created else "Unknown"
        }

    except Exception:
        return {
            "registrar": "Unknown",
            "created": "Unknown"
        }


def check_ssl(url):
    
    try:
        hostname = urlparse(url).hostname

        context = ssl.create_default_context()

        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname):
                return "✅ Valid SSL Certificate"

    except Exception:
        return "❌ Invalid / No SSL"
def check_virustotal(url):
    try:
        headers = {
            "x-apikey": VT_API_KEY
        }

        # Step 1: Submit URL
        submit = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            data={"url": url}
        )

        if submit.status_code != 200:
            return {
                "malicious": "N/A",
                "suspicious": "N/A",
                "harmless": "N/A"
            }

        analysis_id = submit.json()["data"]["id"]
        time.sleep(2)

        # Step 2: Get Analysis
        result = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers=headers
        )

        if result.status_code != 200:
            return {
                "malicious": "N/A",
                "suspicious": "N/A",
                "harmless": "N/A"
            }

        stats = result.json()["data"]["attributes"]["stats"]

        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0)
        }

    except Exception:
        return {
            "malicious": "N/A",
            "suspicious": "N/A",
            "harmless": "N/A"
        }
@app.route("/")
def home():
    return render_template("index.html")


@app.route("/predict", methods=["POST"])
def predict():

    url = request.form["url"]

    # Extract features
    features = extract_features(url)
    features = np.array(features).reshape(1, -1)

    # Predict
    prediction = model.predict(features)
    probability = model.predict_proba(features)

    confidence = max(probability[0]) * 100
    domain_info = get_domain_info(url)
    ssl_status = check_ssl(url)
    vt_result = check_virustotal(url)  
    # Prediction Result
    if prediction[0] == 1:
        result = "❌ Phishing Website"
        color = "red"
    else:
        result = "✅ Legitimate Website"
        color = "green"

    # Risk Level
    if confidence <= 40:
        risk = "🟢 LOW RISK"
        risk_color = "green"
    elif confidence <= 70:
        risk = "🟡 MEDIUM RISK"
        risk_color = "orange"
    else:
        risk = "🔴 HIGH RISK"
        risk_color = "red"

    return render_template(
        "index.html",
        prediction=result,
        confidence=round(confidence, 2),
        risk=risk,
        risk_color=risk_color,
        url=url,
        color=color,
        domain_info=domain_info,
        ssl_status=ssl_status,
        vt_result=vt_result
    )


if __name__ == "__main__":
    app.run(debug=True)