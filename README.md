# 🛡️ SecureBrowse AI – Intelligent URL Threat Analysis System

### Think Before You Click. Scan Before You Trust.

SecureBrowse AI is a Machine Learning-based web application designed to detect potentially malicious and phishing URLs. It combines URL feature extraction, a Random Forest classification model, domain information analysis, SSL/TLS certificate validation and VirusTotal threat intelligence to provide a layered assessment of website URLs.

The system helps users identify suspicious websites before interacting with them through a simple and user-friendly web dashboard.

---

## 📌 Table of Contents

1. [Project Overview](#-project-overview)
2. [Problem Statement](#-problem-statement)
3. [Project Objectives](#-project-objectives)
4. [Key Features](#-key-features)
5. [System Architecture](#-system-architecture)
6. [Project Workflow](#-project-workflow)
7. [Machine Learning Model](#-machine-learning-model)
8. [Security Analysis Components](#-security-analysis-components)
9. [Technology Stack](#-technology-stack)
10. [Project Structure](#-project-structure)
11. [Installation and Setup](#-installation-and-setup)
12. [VirusTotal API Configuration](#-virustotal-api-configuration)
13. [Run the Application](#-run-the-application)
14. [Testing](#-testing)
15. [Expected Output](#-expected-output)
16. [Advantages](#-advantages)
17. [Limitations](#-limitations)
18. [Future Scope](#-future-scope)
19. [Team Members](#-team-members)
20. [Disclaimer](#-disclaimer)

---

## 🚀 Project Overview

Phishing attacks are a common cybersecurity threat in which attackers create fraudulent websites to steal sensitive information such as usernames, passwords and financial details.

SecureBrowse AI aims to reduce this risk by analyzing submitted URLs using multiple security techniques.

The application uses a trained Machine Learning model to classify URLs as potentially phishing or legitimate. Additional security checks provide domain information, SSL/TLS certificate status and external threat intelligence.

The results are presented through a Flask-based web dashboard.

## 🎯 Problem Statement

Traditional phishing detection methods may depend on manually checking URLs or comparing them against known malicious URL databases. These approaches may not identify every newly created or previously unknown suspicious website.

Therefore, a centralized system is needed to analyze URL characteristics and combine Machine Learning with additional security information to help users assess potential phishing threats.

## 🎯 Project Objectives

- Develop a Machine Learning-based phishing URL detection system.
- Extract important features from submitted URLs.
- Classify URLs as phishing or legitimate.
- Display prediction confidence and risk information.
- Retrieve domain registration information using WHOIS.
- Validate SSL/TLS certificate information.
- Integrate VirusTotal API for additional threat intelligence.
- Develop a simple and responsive web dashboard.
- Improve awareness about phishing websites and suspicious links.

## ✨ Key Features

### 1. Machine Learning-Based Detection
Uses a Random Forest classifier to analyze URL characteristics and predict whether a URL is potentially phishing or legitimate.

### 2. URL Feature Extraction
Extracts relevant characteristics from submitted URLs for Machine Learning analysis.

### 3. Confidence Score
Displays the model's prediction confidence to help users understand the classification result.

### 4. Risk Assessment
Provides a risk indication based on the implemented URL analysis logic.

### 5. WHOIS Domain Information
Retrieves available domain registration information, such as domain creation and expiration details.

### 6. SSL/TLS Certificate Validation
Checks the website's SSL/TLS connection and certificate information.

### 7. VirusTotal Integration
Uses the VirusTotal API to retrieve additional threat intelligence about submitted URLs.

### 8. Web-Based Dashboard
Provides a user-friendly interface to submit URLs and view analysis results.

---

## 🏗️ System Architecture

The system follows a layered URL threat analysis approach.

```text
              USER
                |
                v
       Enter Website URL
                |
                v
        Flask Web Application
                |
                v
         URL Feature Extraction
                |
                v
       Random Forest ML Model
                |
                v
       Phishing Classification
                |
        +-------+-------+
        |       |       |
        v       v       v
      WHOIS   SSL/TLS  VirusTotal
        |       |       |
        +-------+-------+
                |
                v
       Risk Assessment
                |
                v
       Web Dashboard Result
```

## 🔄 Project Workflow

1. The user enters a website URL into the dashboard.
2. The Flask application receives the submitted URL.
3. URL feature extraction processes the URL.
4. The trained Random Forest model analyzes the extracted features.
5. The system generates a phishing or legitimate prediction.
6. WHOIS retrieves available domain information.
7. SSL/TLS validation checks the secure connection and certificate.
8. VirusTotal provides additional threat intelligence when available.
9. The application displays the prediction, confidence and security analysis results.

## 🤖 Machine Learning Model

The project uses the **Random Forest Classifier**, a supervised Machine Learning algorithm.

### Dataset Information

| Parameter | Details |
|---|---|
| Dataset | Phishing Website Dataset |
| Records | 11,055 |
| Features | 30 |
| Algorithm | Random Forest |
| Framework | Scikit-learn |
| Model Format | Pickle (`.pkl`) |

### Model Training Process

1. Load the phishing URL dataset.
2. Preprocess the dataset.
3. Separate input features and target labels.
4. Divide the data into training and testing sets.
5. Train the Random Forest classifier.
6. Evaluate model performance.
7. Save the trained model for prediction.

**Previously recorded model accuracy:** 96.70% on the reported dataset experiment. This is an experimental result and should not be interpreted as guaranteed real-world detection accuracy.

## 🔐 Security Analysis Components

| Component | Purpose |
|---|---|
| Random Forest | Classifies URL characteristics |
| URL Feature Extraction | Extracts relevant URL properties |
| WHOIS | Retrieves domain registration information |
| SSL/TLS | Checks secure connection and certificate information |
| VirusTotal API | Retrieves external threat intelligence |
| Risk Assessment | Presents an overall risk indication |

These components provide additional information for preliminary URL security analysis. They do not guarantee that a website is safe.

## 💻 Technology Stack

**Programming Languages**
- Python
- HTML
- CSS

**Machine Learning**
- Scikit-learn
- Random Forest
- NumPy
- Pandas
- Joblib / Pickle

**Backend**
- Flask
- Python

**Cybersecurity and Threat Intelligence**
- WHOIS
- SSL/TLS
- Socket
- VirusTotal API
- URL Feature Extraction

**Development Tools**
- Visual Studio Code
- Git
- GitHub
- Kali Linux (security learning and testing environment)

## 📂 Project Structure

```text
SecureBrowse-AI/
│
├── dataset/
│   ├── phishing_site_urls.csv
│   └── uci-ml-phishing-dataset.csv
│
├── static/
│   ├── css/
│   ├── js/
│   └── images/
│
├── templates/
│   └── index.html
│
├── app.py
├── predict.py
├── train_model.py
├── requirements.txt
├── .gitignore
├── README.md
└── LICENSE
```

Note: The exact contents of the `static/` directory may vary depending on your implementation.

The trained model file is not included in this repository because of its large file size.

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.10
- pip
- Git
- Internet connection for external API integration

### Step 1: Clone the Repository

```bash
git clone https://github.com/karan-Jag1ap/SecureBrowse-AI-.git
```

### Step 2: Navigate to the Project

```bash
cd SecureBrowse-AI-
```

### Step 3: Create a Virtual Environment

```bash
python -m venv venv
```

### Step 4: Activate the Environment

**Windows:**

```bash
venv\Scripts\activate
```

**Linux / macOS:**

```bash
source venv/bin/activate
```

### Step 5: Install Dependencies

```bash
pip install -r requirements.txt
```

### Step 6: Train the Machine Learning Model

The trained model is excluded from GitHub due to its large size. Generate it locally using the training script:

```bash
python train_model.py
```

Make sure the dataset is available in the expected location and the training script saves the model to the path expected by the application.

## 🔑 VirusTotal API Configuration

SecureBrowse AI uses the VirusTotal API for additional URL threat intelligence.

### Step 1: Obtain an API Key

Create an account on VirusTotal and obtain an API key.

Website: https://www.virustotal.com/

### Step 2: Create a `.env` File

Create a file named `.env` in the project root.

```env
VT_API_KEY=your_virustotal_api_key
```

### Step 3: Load the Environment Variable

The application should load the API key securely using environment variables.

```python
import os
from dotenv import load_dotenv

load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")
```

**Security Note:** Never upload your `.env` file or expose your API key publicly. Keep `.env` in `.gitignore`.

## ▶️ Run the Application

After installing dependencies, configuring the API key and generating the trained model, execute:

```bash
python app.py
```

Open the local Flask application in your browser using the address displayed in the terminal, typically:

```text
http://127.0.0.1:5000/
```

Enter a URL and start the analysis.

## 🧪 Testing

The application can be tested using known legitimate websites and controlled security test URLs.

### Legitimate URL Examples

- https://www.google.com
- https://github.com
- https://www.wikipedia.org
- https://www.microsoft.com

### Controlled Phishing Test

Google Safe Browsing test page:

https://testsafebrowsing.appspot.com/s/phishing.html

Use this only as a test URL for analysis. Do not enter credentials or interact with suspicious websites.

### Testing Parameters

- URL input validation
- Machine Learning prediction
- Confidence score display
- WHOIS information retrieval
- SSL/TLS certificate validation
- VirusTotal API response handling
- Dashboard output
- Invalid URL handling
- API error handling

## 📊 Expected Output

After submitting a URL, the dashboard presents the available analysis information, including:

- Submitted URL
- Classification result
- Prediction confidence
- Risk assessment
- Domain information
- SSL/TLS status
- VirusTotal threat intelligence results

The available information depends on the URL, API response and network connectivity.

## 🌟 Advantages

- Helps identify potentially phishing URLs.
- Combines Machine Learning with additional security checks.
- Provides a centralized URL analysis interface.
- Displays results in an understandable format.
- Helps improve cybersecurity awareness.
- Can be extended with additional threat intelligence services.

## ⚠️ Limitations

- Machine Learning predictions are not always 100% accurate.
- External API availability and usage limits may affect results.
- WHOIS information may be incomplete or unavailable.
- SSL/TLS validation alone cannot prove that a website is legitimate.
- The system should not replace professional security tools or human investigation.
- The trained model must be generated locally because it is not stored in this repository.

## 🔮 Future Scope

- Integrate additional threat intelligence services.
- Improve the Machine Learning model with updated datasets.
- Add more advanced URL and domain analysis techniques.
- Develop browser extension support.
- Add URL scanning history and reporting.
- Introduce advanced phishing detection and monitoring.
- Deploy the application on a secure cloud platform.

## 👨‍💻 Project Developer

**Karan Jagtap**

Computer Engineering Graduate | Cybersecurity Enthusiast

Developed SecureBrowse AI as an academic cybersecurity project, focusing on Machine Learning-based phishing URL detection, Flask development, URL feature extraction, and security API integration.

## 🎥 Project Demo

Watch the SecureBrowse AI project demonstration:

[![SecureBrowse AI Demo](https://img.youtube.com/vi/CNS-bAk-Ws0/0.jpg)](https://youtu.be/CNS-bAk-Ws0)

## 🎓 Project Information

| Detail | Information |
|---|---|
| Project Name | SecureBrowse AI |
| Project Domain | Cybersecurity and Machine Learning |
| Project Type | Academic / Major Project |
| Training Organization | Tata STRIVE |
| Programming Language | Python |
| ML Algorithm | Random Forest |
| Web Framework | Flask |

## ⚠️ Disclaimer

SecureBrowse AI is an educational and research-oriented project developed to demonstrate Machine Learning-based phishing URL detection and preliminary threat analysis.

The results are provided for awareness and educational purposes. A legitimate classification does not guarantee that a website is safe, and a phishing classification should be investigated further.

Users should avoid entering sensitive information on suspicious websites.

## 📄 License

This project is intended to be released under the MIT License if the repository includes an MIT `LICENSE` file.

See the [LICENSE](LICENSE) file for details.

---

## 🔗 GitHub Repository

**SecureBrowse AI:**

https://github.com/karan-Jag1ap/SecureBrowse-AI-

### Think Before You Click. Scan Before You Trust.

**Stay Alert. Stay Secure.**
