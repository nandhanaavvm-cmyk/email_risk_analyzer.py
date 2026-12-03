import re


def analyze_email(subject: str, sender: str, body: str):
    risk_score = 0
    flags = []

    full_text = f"{subject} {body}".lower()

    # 1. Check for Urgent / High-Pressure Language
    urgent_keywords = [
        "urgent", "immediately", "action required", "account suspended",
        "verify now", "within 24 hours", "final warning", "unauthorized access",
        "act now", "limited time"
    ]
    matched_urgency = [word for word in urgent_keywords if word in full_text]
    if matched_urgency:
        risk_score += 2
        flags.append(f"Urgent/pressure language detected: {', '.join(matched_urgency)}")

    # 2. Check for Sensitive Data Prompts
    sensitive_keywords = [
        "password", "otp", "one-time password", "credit card", "debit card",
        "cvv", "bank account", "social security", "ssn", "pin", "login credentials"
    ]
    matched_sensitive = [word for word in sensitive_keywords if word in full_text]
    if matched_sensitive:
        risk_score += 3
        flags.append(f"Requests sensitive information: {', '.join(matched_sensitive)}")

    # 3. Check for Links & Suspicious URL Patterns
    urls = re.findall(r"https?://[^\s]+", body)
    if urls:
        risk_score += 1
        flags.append(f"Contains {len(urls)} link(s): {', '.join(urls)}")

        suspicious_url_signs = ["bit.ly", "tinyurl", "@", "login", "verify", "update-"]
        for url in urls:
            if any(sign in url.lower() for sign in suspicious_url_signs):
                risk_score += 2
                flags.append(f"Potentially suspicious or shortened URL detected: {url}")
                break

    # 4. Check Sender Address Anomalies
    free_domains = ["gmail.com", "yahoo.com", "hotmail.com", "outlook.com"]
    corporate_terms = ["bank", "support", "security", "paypal", "admin", "service"]
    if "@" in sender:
        domain = sender.split("@")[-1].lower()
        if domain in free_domains and any(term in sender.lower() for term in corporate_terms):
            risk_score += 2
            flags.append(f"Official-sounding sender using a free email domain ({domain}).")
    else:
        risk_score += 1
        flags.append("Invalid or incomplete sender email format.")

    # Classify Risk Level
    if risk_score == 0:
        risk_level = "Low Risk (Safe)"
    elif risk_score <= 3:
        risk_level = "Moderate Risk (Caution)"
    else:
        risk_level = "High Risk (Likely Phishing)"

    return risk_level, risk_score, flags


def main():
    print("=== Email Risk Analyzer ===")
    sender = input("Enter sender email address: ").strip()
    subject = input("Enter email subject: ").strip()
    print("Enter email body (type 'END' on a new line when finished):")

    lines = []
    while True:
        line = input()
        if line.strip().upper() == "END":
            break
        lines.append(line)

    body = "\n".join(lines)

    if not body.strip() and not subject.strip():
        print("Error: Email content cannot be empty.")
        return

    risk_level, score, flags = analyze_email(subject, sender, body)

    print(f"\n--- Analysis Result ---")
    print(f"Risk Classification : {risk_level} (Score: {score})")
    if flags:
        print("Detected Warning Signs:")
        for flag in flags:
            print(f" - {flag}")
    else:
        print("No suspicious indicators found.")


if __name__ == "__main__":
    main()
