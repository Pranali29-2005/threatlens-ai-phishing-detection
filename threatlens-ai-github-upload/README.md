# ThreatLens AI - AI-Powered URL Phishing Detection System

ThreatLens AI is a Flask-based cybersecurity web application that classifies URLs as **Safe**, **Suspicious**, or **Phishing** using a Random Forest machine learning model, URL heuristics, and OSINT enrichment.

## Project Abstract

Phishing attacks remain one of the most common ways attackers steal credentials, deliver malware, and impersonate trusted brands. ThreatLens AI provides an internship-level threat intelligence dashboard that analyzes suspicious URLs, extracts security-focused features, enriches results with OSINT data, and produces explainable reports for users and analysts.

## Problem Statement

Users often cannot identify whether a URL is legitimate, suspicious, or malicious from visual inspection alone. Attackers exploit shortened URLs, misleading domains, suspicious keywords, IP-based hosting, and recently registered domains. This project solves the problem by combining machine learning, cybersecurity heuristics, and OSINT signals in a single explainable platform.

## Objectives

- Detect phishing URLs using a Random Forest classifier.
- Extract cybersecurity-relevant URL features.
- Enrich analysis with WHOIS, DNS, IP, hosting, and SSL data.
- Explain why a URL is classified as safe, suspicious, or phishing.
- Store scan history in SQLite.
- Generate PDF and JSON reports.
- Provide a modern dashboard UI suitable for portfolio and internship demos.

## Features

- URL scanner with loading states.
- Safe, Suspicious, and Phishing classification.
- Risk score and confidence percentage.
- Explainable AI reasons.
- OSINT lookup:
  - WHOIS registrar
  - Domain creation and age
  - IP address
  - Country and hosting provider approximation
  - SSL certificate status
- Scan history table.
- PDF and JSON report downloads.
- Random Forest training pipeline.
- Model metrics:
  - Accuracy
  - Precision
  - Recall
  - Confusion matrix
- Responsive dark cybersecurity dashboard.

## Architecture

```text
Browser UI
   |
   v
Flask routes
   |
   +--> URL feature extractor
   +--> Random Forest phishing model
   +--> Heuristic risk engine
   +--> OSINT enrichment
   +--> SQLite scan history
   +--> Report generator
```

## Folder Structure

```text
ThreatLens AI/
|-- app.py
|-- config.py
|-- database.py
|-- requirements.txt
|-- README.md
|-- .gitignore
|-- datasets/
|   |-- README.md
|   `-- sample_phishing_urls.csv
|-- models/
|   |-- train_model.py
|   `-- model_metrics.json
|-- reports/
|   `-- .gitkeep
|-- static/
|   |-- css/
|   |   `-- style.css
|   `-- js/
|       `-- main.js
|-- templates/
|   |-- about.html
|   |-- dashboard.html
|   |-- landing.html
|   |-- reports.html
|   |-- result.html
|   `-- layout.html
`-- utils/
    |-- feature_extractor.py
    |-- ml_engine.py
    |-- osint.py
    |-- report_generator.py
    `-- risk_engine.py
```

## Dataset Integration

The project includes a small sample dataset so the app can train immediately. For a stronger final-year or portfolio project, download a phishing URL dataset from Kaggle, such as:

- Phishing Site URLs
- Malicious URLs Dataset
- PhiUSIIL Phishing URL Dataset

Place the CSV in `datasets/` and make sure it contains either:

- `url,label`
- `URL,Label`
- `url,type`

Supported label values include `safe`, `legitimate`, `benign`, `0`, `phishing`, `malicious`, and `1`.

## Setup

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python models/train_model.py
python app.py
```

Open:

```text
http://127.0.0.1:5000
```

## Deployment

### Render

1. Push the project to GitHub.
2. Create a new Render Web Service.
3. Set build command:

```bash
pip install -r requirements.txt && python models/train_model.py
```

4. Set start command:

```bash
gunicorn app:app
```

### Railway

1. Connect the GitHub repository.
2. Add environment variable:

```text
FLASK_ENV=production
```

3. Railway will use the `Procfile`.

### Replit

1. Import from GitHub.
2. Install dependencies.
3. Run:

```bash
python models/train_model.py && python app.py
```

## Advantages

- Combines ML and cybersecurity heuristics.
- Explainable results instead of black-box predictions.
- Real OSINT enrichment.
- Clean modular architecture.
- Suitable for internships, college demos, and resume projects.

## Limitations

- WHOIS data can be rate-limited or unavailable for some TLDs.
- Hosting provider lookup uses public IP metadata and may not always be exact.
- A small dataset is included only for demonstration.
- Real phishing detection requires frequent retraining on fresh threat data.

## Future Scope

- Integrate VirusTotal, Google Safe Browsing, and URLScan.io APIs.
- Add user authentication and role-based dashboards.
- Add async background scan jobs.
- Add browser extension integration.
- Improve model with lexical, DNS, content, and screenshot-based features.
- Add SHAP explainability for feature-level ML interpretation.
