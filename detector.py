
import re
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "urgent",
    "verify your account",
    "password",
    "suspended",
    "click immediately",
    "claim your prize",
    "account blocked",
    "limited time",
    "unusual activity",
    "confirm your identity",
    "payment failed"
]

SHORTENED_DOMAINS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly"
]

def analyze_email(email):
    findings = []
    recommendations = []
    score = 0

    email_lower = email.lower()

    # 1. Detect suspicious language
    for word in SUSPICIOUS_WORDS:
        if word in email_lower:
            findings.append(f"Suspicious language detected: {word}")
            score += 10

    # 2. Extract URLs
    urls = re.findall(r'https?://[^\s<>"\']+', email, re.I)

    for url in urls:
        cleaned_url = url.rstrip(".,!?;:)")
        parsed = urlparse(cleaned_url)
        domain = parsed.netloc.lower()

        if parsed.scheme == "http":
            findings.append("Insecure HTTP link detected.")
            score += 15

        if any(domain == short or domain.endswith("." + short)
               for short in SHORTENED_DOMAINS):
            findings.append(f"Shortened URL detected: {domain}")
            score += 20

        if "@" in parsed.netloc:
            findings.append("URL contains an unusual @ symbol.")
            score += 20

    # 3. Detect suspicious sender patterns
    sender_match = re.search(
        r'(?im)^from:\s*(.+)$',
        email
    )

    if sender_match:
        sender = sender_match.group(1).strip().lower()

        if any(word in sender for word in
               ["support", "security", "admin", "bank"]):
            if not re.search(r'@(paypal|google|microsoft)\.com\b', sender):
                findings.append(
                    "Sender uses a trusted-sounding name. Verify its actual domain."
                )
                score += 15

    # 4. Detect requests for sensitive information
    sensitive_phrases = [
        "send your password",
        "enter your password",
        "share your pin",
        "provide your credit card",
        "send your otp"
    ]

    for phrase in sensitive_phrases:
        if phrase in email_lower:
            findings.append("Request for sensitive information detected.")
            score += 20
            break

    # 5. Generate recommendations
    if findings:
        recommendations.append("Do not click suspicious links.")
        recommendations.append("Verify the sender through an official channel.")
        recommendations.append("Never share passwords, PINs or OTPs by email.")
    else:
        recommendations.append(
            "No obvious suspicious indicators found. "
            "Remain cautious with unexpected emails."
        )

    score = min(score, 100)

    if score >= 60:
        risk = "High"
    elif score >= 30:
        risk = "Medium"
    else:
        risk = "Low"

    if not findings:
        findings.append("No obvious suspicious indicators detected.")

    return {
        "score": score,
        "risk": risk,
        "findings": findings,
        "recommendations": recommendations
    }
