import joblib
import re
import math
import tldextract
from collections import Counter
from urllib.parse import urlparse

# Load trained model
model = joblib.load("model/phishing_model.pkl")


def calculate_entropy(text):
    if not text:
        return 0

    counter = Counter(text)
    length = len(text)

    entropy = 0

    for count in counter.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy



SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "work",
    "click",
    "zip"
}

# ----------------------------
# Feature Extraction Function
# ----------------------------
def extract_features(url):

    parsed = urlparse(url)
    ext = tldextract.extract(url)

    hostname = parsed.netloc.lower()
    path = parsed.path.lower()

    # Existing Features
    special_chars = sum(not c.isalnum() for c in url)
    entropy = calculate_entropy(url)
    subdomain_count = len(ext.subdomain.split(".")) if ext.subdomain else 0

    ip_flag = int(
        re.match(
            r"^\d{1,3}(\.\d{1,3}){3}$",
            hostname
        ) is not None
    )

    shortener = int(any(x in hostname for x in [
        "bit.ly",
        "tinyurl",
        "goo.gl",
        "t.co",
        "ow.ly"
    ]))

    # New Features
    query_length = len(parsed.query)

    path_depth = len([p for p in path.split("/") if p])

    domain_length = len(hostname)

    slash_count = url.count("/")

    double_slash = int("//" in path)

    suspicious_tld = int(ext.suffix.lower() in SUSPICIOUS_TLDS)

    special_ratio = special_chars / len(url) if len(url) > 0 else 0

    account_keyword = int("account" in url.lower())

    signin_keyword = int("signin" in url.lower())

    password_keyword = int("password" in url.lower())

    features = [

        # Old Features
        len(url),
        int(url.startswith("https")),
        url.count("."),
        url.count("-"),
        sum(c.isdigit() for c in url),
        int("@" in url),
        url.count("?"),
        url.count("="),
        url.count("&"),
        url.count("%"),
        len(path),
        len(ext.domain),
        len(ext.suffix),
        int("login" in url.lower()),
        int("verify" in url.lower()),
        int("secure" in url.lower()),
        int("update" in url.lower()),
        int("bank" in url.lower()),
        int("paypal" in url.lower()),

        # Version 2 Features
        special_chars,
        entropy,
        subdomain_count,
        ip_flag,
        shortener,

        # Version 3 Features
        query_length,
        path_depth,
        domain_length,
        slash_count,
        double_slash,
        suspicious_tld,
        special_ratio,
        account_keyword,
        signin_keyword,
        password_keyword

    ]

    return features


# -------------------------
# Test Mode
# -------------------------

if __name__ == "__main__":

    url = input("Enter URL: ")

    features = extract_features(url)

    prediction = model.predict([features])[0]
    probability = model.predict_proba([features])[0]

    confidence = max(probability) * 100

    print("\n-----------------------------")

    if prediction == 1:
        print("Prediction : PHISHING")
    else:
        print("Prediction : LEGITIMATE")

    print(f"Confidence : {confidence:.2f}%")
    print("-----------------------------")