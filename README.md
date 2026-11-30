
# 🛡️ PhishGuard – Email Threat Analyzer

PhishGuard is a Python-based cybersecurity project designed to analyze suspicious email content and identify potential phishing indicators.

The application uses heuristic-based detection techniques to assess email content, calculate a risk score, classify threat levels, and provide security recommendations.

## 🚀 Features

- Suspicious keyword detection
- URL extraction and inspection
- Detection of shortened URLs
- Identification of insecure HTTP links
- Suspicious sender pattern checks
- Detection of requests for sensitive information
- Risk scoring and threat classification
- Security recommendations
- Downloadable CSV incident reports

## 🛠️ Technologies Used

- Python
- Flask
- HTML5
- CSS3
- Regular Expressions
- Git and GitHub

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/DanMugambi42/Phishing-email-detector.git
```

### 2. Navigate into the project folder

```bash
cd Phishing-email-detector
```

### 3. Install dependencies

```bash
pip install Flask
```

### 4. Run the application

```bash
python app.py
```

### 5. Open in your browser

Visit:

```text
http://127.0.0.1:5000
```

## 🔍 How It Works

1. Paste suspicious email content into the analyzer.
2. PhishGuard examines the content for potential phishing indicators.
3. The system calculates a risk score.
4. A threat level is assigned: Low, Medium, or High.
5. Security recommendations are displayed.
6. A downloadable CSV incident report can be generated.

## 📊 Risk Classification

| Score | Threat Level |
|---|---|
| 0–29 | Low |
| 30–59 | Medium |
| 60–100 | High |

## 🎯 Project Objective

This project was developed to strengthen practical cybersecurity skills in threat detection, email security, Python programming, and security incident reporting.

## ⚠️ Disclaimer

PhishGuard is an educational cybersecurity tool that uses heuristic-based analysis. It does not guarantee accurate phishing detection and does not replace professional email security solutions.

A low-risk result does not guarantee that an email is safe.

## 🔮 Future Improvements

- Email header analysis
- SPF, DKIM, and DMARC checks
- Threat intelligence API integration
- Analysis history and incident tracking
- Enhanced URL reputation checks

## 👨‍💻 Author

**Dan Mugambi**

GitHub: [@DanMugambi42](https://github.com/DanMugambi42)
# Phishing-email-detector
Python-based phishing email detection application
## 📸 Screenshots

### PhishGuard Dashboard
![Dashboard](screenshots/dashboard.png)

### Email Analysis Report
![Analysis Report](screenshots/analysis-report.png)

### Incident Reporting
![Incident Report](screenshots/incident-report.png)

### Security Recommendations
![Security Recommendations](screenshots/security-recommendations.png)