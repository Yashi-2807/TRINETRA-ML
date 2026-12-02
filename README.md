# TRINETRA-ML — Tri-Layer Intelligent Network Engine for Threat Recognition & Analysis

> *"Three Eyes Watching Every Link."*

**TRINETRA-ML** is a multi-input phishing and scam detection web application that analyzes **URLs, QR codes, Emails, SMS messages, and screenshots** through a unified three-layer machine learning framework. Unlike single-input detectors, TRINETRA-ML tracks multi-stage URL redirections, decodes embedded QR payloads, extracts text via OCR, and detects polymorphic URL mutations to output a **0–100 Risk Score** alongside a **SAFE / SUSPICIOUS / PHISHING** verdict.

---

## System Architecture

1. **Input Layer:** Accepts raw URLs, QR code images, email text, and SMS text/screenshots via a lightweight web interface (`backend/static/`).
2. **Analysis Layer:**
   * **URL & Redirection Engine (`redirection_service.py`):** Extracts 111 lexical, structural, behavioral, and WHOIS features while tracing shortened links and hidden redirection chains.
   * **Polymorphic URL Detector (`polymorphism_service.py`):** Identifies dynamically morphing URL patterns and obfuscation techniques.
   * **QR Code Decoder (`qr_service.py`):** Decodes QR matrices using OpenCV/PyZbar and routes extracted URLs through the threat pipeline.
   * **Email & SMS OCR Engine (`email_service.py`, `sms_service.py`):** Uses Pytesseract OCR and NLP/TF-IDF models to flag fraudulent text and embedded links.
3. **Decision Layer (`main.py`):** Combines ML model probabilities with rule-based threat indicators to compute a severity level, risk score (0–100), and safe navigation recommendations.

---

## Tech Stack
* **Backend & API:** Python (`backend/main.py`)
* **Machine Learning & NLP:** Scikit-learn, XGBoost, Random Forest, SVM, TF-IDF + Naive Bayes, Logistic Regression
* **Computer Vision & OCR:** OpenCV, PyZbar, Pytesseract
* **Frontend:** HTML5, CSS3, Vanilla JavaScript (`backend/static/`)

---

## Project Structure
```text
TRINETRA_APP/
├── backend/
│   ├── main.py                     # Application entry point & risk scoring engine
│   ├── email_service.py            # Email phishing classification module
│   ├── sms_service.py              # SMS & OCR scam detection module
│   ├── qr_service.py               # QR code decoding & URL extraction
│   ├── redirection_service.py      # 111-feature extraction & redirect chain tracker
│   ├── polymorphism_service.py     # Polymorphic URL mutation analyzer
│   ├── train_*.py                  # Model training scripts
│   ├── models/                     # Pre-trained lightweight ML models (.joblib / .pkl)
│   ├── polymorphism/               # Unified polymorphic testing pipeline
│   ├── data/                       # Sample datasets & labels
│   ├── static/                     # Frontend UI (index.html, style.css, script.js)
│   └── requirements.txt            # Python dependencies
├── inspect_sms_model.py
└── test_sms_predictions.py
```

---

## Quick Start (Run Locally or in GitHub Codespaces)

1. **Clone the repository:**
   ```bash
   git clone https://github.com<your-username>/TRINETRA-ML.git
   cd TRINETRA-ML
   ```
2. **Create a virtual environment & install dependencies:**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r backend/requirements.txt
   ```
3. **Start the application:**
   ```bash
   python backend/main.py
   ```
   *(Note: Large raw training CSVs and >100 MB model binaries are excluded via `.gitignore` and hosted externally on Google Drive.)*

---

## Team & Credits
* **Developers:** Yashi Sharma, Harini S, O R Vyshnavi, Pallavi N (Dept. of Industrial IoT, MVJ College of Engineering)
* **Project Guide:** Prof. Varsha P Hotur, Assistant Professor, Dept. of IIOT
