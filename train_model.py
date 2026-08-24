import pandas as pd
import numpy as np
import re
import tldextract
import joblib
import math
from collections import Counter
import tldextract
from urllib.parse import urlparse
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

# ----------------------------
# Load Dataset
# ----------------------------
print("Loading dataset...")

df = pd.read_csv("dataset/phishing_site_urls.csv")

print("Dataset Loaded Successfully!")
print(df.head())

# ----------------------------
# Rename Columns
# ----------------------------
df.columns = ["url", "label"]

# ----------------------------
# Convert Labels
# good = 0
# bad = 1
# ----------------------------
df["label"] = df["label"].map({
    "good": 0,
    "bad": 1
})

# Remove missing values
df.dropna(inplace=True)

# Remove duplicate URLs
df.drop_duplicates(subset="url", inplace=True)

print("Total URLs :", len(df))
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
# ----------------------------
# Create Feature Matrix
# ----------------------------
print("Extracting Features...")

X = np.array([extract_features(url) for url in df["url"]])
y = df["label"].values

print("Feature Shape :", X.shape)
print("Labels Shape  :", y.shape)

# ----------------------------
# Train/Test Split
# ----------------------------
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("Training Samples :", len(X_train))
print("Testing Samples  :", len(X_test))

# ----------------------------
# Train Model
# ----------------------------
print("Training Random Forest Model...")

model = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    n_jobs=-1
)

model.fit(X_train, y_train)

print("Model Training Completed.")
# ----------------------------
# Model Evaluation
# ----------------------------
print("\nEvaluating Model...")

y_pred = model.predict(X_test)

accuracy = accuracy_score(y_test, y_pred)

print(f"\nModel Accuracy: {accuracy * 100:.2f}%")

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

# ----------------------------
# Save Model
# ----------------------------
joblib.dump(model, "model/phishing_model.pkl")

print("\nModel saved successfully!")
print("Location: model/phishing_model.pkl")

print("\nTraining Completed Successfully!")